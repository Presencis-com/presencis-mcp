import {
  ACTIONS, BLOCKING, CHANGES, COMMITMENTS, COUNTS, FALSE_FIELDS, FINDINGS, HONESTY, KIND, LEGACY, LIMIT,
  MODES, POLICY, PROFILE, RECEIPT_FIELDS, SCHEMA, budget, bytes, closed, codesHold, count, digest, enforcementSchema, grade, publicName, sorted,
} from './mcp-pin-contract.mjs';
import { candidateIndex, checkManifest } from './mcp-pin-manifest.mjs';
import { aggregate, patchFor, replayMcpPin, summarize } from './mcp-pin-replay.mjs';

export function integersHold(receipt) {
  const { action_counts } = receipt;
  return Object.entries(COUNTS).every(([key, max]) => count(receipt[key], max)) &&
    closed(action_counts, ACTIONS) && ACTIONS.every(key => count(action_counts[key], LIMIT.union));
}

const fields = [...RECEIPT_FIELDS, 'observed_at', 'attestation_tier', 'production_audit_eligible'];
export function receiptHolds(receipt, { canonicalize }) {
  const { key_id, receipt_sha256, signatures, ...body } = receipt;
  const { kind, schema, profile, mode, verdict, action_counts: c, baseline_sha256: baselineHash,
    baseline_server_count: oldServers, candidate_server_count: newServers,
    baseline_tool_count: before, candidate_tool_count: after, union_tool_count: union,
    changed_tool_count: changed, poisoned_tool_count: poisoned, finding_count: findings } = body;
  if (!closed(body, fields, ['tenant_id']) || kind !== KIND || schema !== SCHEMA || profile !== PROFILE ||
      !MODES.includes(mode) || !COMMITMENTS.every(key => digest(body[key])) ||
      !digest(key_id) || !digest(receipt_sha256) || !Object.hasOwn(receipt, 'signatures') ||
      !FALSE_FIELDS.every(key => body[key] === false) || body.honesty_boundary !== HONESTY ||
      !grade(body) || !integersHold(body) || bytes(canonicalize(body)) > LIMIT.receipt) return false;
  const shared = before + after - union, removed = union - after, added = union - before;
  if (Object.values(c).reduce((sum, value) => sum + value, 0) !== union ||
      removed < 0 || added < 0 || c.allow_pinned + c.require_reapproval > shared ||
      c.quarantine_new_tool > added || c.block_rug_pull < removed ||
      changed > union - c.allow_pinned ||
      changed < c.require_reapproval + Math.max(removed + added, c.block_rug_pull + c.quarantine_new_tool) ||
      poisoned !== c.block_poisoned || findings < poisoned || findings > 12 * poisoned ||
      (!oldServers && before) || (!newServers && after)) return false;
  if ((oldServers === 1 || newServers === 1) &&
      (changed < union || c.require_reapproval > 0 || (oldServers === newServers && c.quarantine_new_tool)) &&
      added > removed + changed - c.require_reapproval - c.block_rug_pull) return false;
  if (mode === 'snapshot' ? baselineHash !== null || oldServers || !after || c.block_rug_pull : !digest(baselineHash)) return false;
  const complete = baselineHash === receipt.mcp_pin_manifest_sha256;
  return (!complete || (oldServers === newServers && c.allow_pinned === union)) &&
    (verdict === (oldServers > newServers ? 'blocked' : aggregate(c, complete)) ||
      (verdict === 'blocked' && !complete && oldServers > Number(before > 0)));
}

const mismatch = 'The signed assessment disagrees with the inventory.';
export function bindMcpToolPin(document, body, { canonicalize, sha256Hex, maxBodyBytes }) {
  return receipt => {
    if (bytes(body) > Math.min(LIMIT.request, maxBodyBytes ?? LIMIT.request)) return mismatch;
    try {
      const replayed = replayMcpPin(document, { canonicalize, sha256Hex }).body;
      return replayed.doc_sha256 === sha256Hex(body) &&
        RECEIPT_FIELDS.every(key => canonicalize(receipt[key]) === canonicalize(replayed[key])) ? null : mismatch;
    } catch { return mismatch; }
  };
}

export function manifestMatches(receipt, { mcp_pin_manifest: manifest }, { canonicalize, sha256Hex }) {
  try {
    const work = budget(canonicalize, sha256Hex);
    const { servers, tools, poisoned, findings } = checkManifest(manifest, work);
    return servers === receipt.candidate_server_count && tools === receipt.candidate_tool_count &&
      poisoned === receipt.poisoned_tool_count && findings === receipt.finding_count &&
      work.wire(manifest, LIMIT.manifest) === receipt.mcp_pin_manifest_sha256 &&
      work.wire(candidateIndex(manifest)) === receipt.candidate_index_sha256;
  } catch { return false; }
}

const nullableHash = value => value === null || digest(value);

const { required: serverFields, properties: { entries: entryShape, guard_pins: guardShape } } =
  enforcementSchema.properties.servers.items;
const entryFields = entryShape.items.required, guardFields = guardShape.anyOf[0].required;
const policyFields = ['mode', 'baseline_sha256', 'mcp_pin_manifest_sha256', 'verdict'];
function entryHolds(row, approved, candidate) {
  if (!closed(row, entryFields)) return false;
  const { name, baseline_tool_sha256: left, candidate_tool_sha256: right,
    finding_codes, change_codes: codes, renamed_from } = row;
  if (!publicName(name) || !nullableHash(left) || !nullableHash(right) ||
      (renamed_from !== null && (!publicName(renamed_from) || renamed_from === name)) ||
      !codesHold(codes, CHANGES) || !codesHold(finding_codes, FINDINGS)) return false;
  const before = left !== null, after = right !== null;
  if (!(before || after) || (before && !approved) || (after && !candidate) ||
      (!after && finding_codes.length) || (!codes.length && !finding_codes.length && left !== right) ||
      codes.includes('server_added') !== !approved || codes.includes('server_removed') !== !candidate ||
      codes.includes('server_identity_changed') !== !!(approved && candidate && approved !== candidate) ||
      codes.includes('tool_added') === before || codes.includes('tool_removed') === after) return false;
  if (codes.includes('tool_renamed') ?
    !approved || approved !== candidate || before === after || (renamed_from !== null) !== after : renamed_from !== null) return false;
  const action = finding_codes.length ? 'block_poisoned' : codes.some(code => BLOCKING.includes(code)) ? 'block_rug_pull' :
    !before ? 'quarantine_new_tool' : codes.length ? 'require_reapproval' : 'allow_pinned';
  return row.action === action;
}

export function policyMatches(receipt, { enforcement_policy: policy }, { canonicalize, sha256Hex }) {
  try {
    if (!closed(policy, enforcementSchema.required)) return false;
    const { schema, profile, default_action, policy_applied, servers, verdict } = policy;
    if (schema !== POLICY || profile !== PROFILE || default_action !== 'deny' || policy_applied !== false ||
        !policyFields.every(key => policy[key] === receipt[key]) ||
        !Array.isArray(servers) || servers.length > LIMIT.serverUnion) return false;
    const { wire } = budget(canonicalize, sha256Hex);
    let union = 0, complete = policy.mode === 'verify';
    for (const server of servers) {
      if (!closed(server, serverFields)) return false;
      const { server_id, approved_identity_sha256: before, candidate_identity_sha256: after, entries, patch, guard_pins: guard } = server;
      if (!publicName(server_id) || !nullableHash(before) || !nullableHash(after) ||
          !(before || after) || !Array.isArray(entries)) return false;
      complete &&= !!before && before === after;
      union += entries.length;
      if (union > LIMIT.union || !entries.every(row => entryHolds(row, before, after)) ||
          !sorted(entries, row => row.name)) return false;
      const expected = patchFor(entries);
      if (canonicalize(patch) !== canonicalize(expected)) return false;
      const renamed = entries.flatMap(row => row.renamed_from ?? []).sort();
      const removed = entries.flatMap(row => row.candidate_tool_sha256 === null && row.change_codes.includes('tool_renamed') ? row.name : []);
      if (canonicalize(renamed) !== canonicalize(removed)) return false;
      if (verdict === 'pinned' ? !(
        closed(guard, guardFields) && guard.schema === LEGACY &&
        closed(guard.tools, expected.allowed_tools) && Object.values(guard.tools).every(digest) &&
        wire(guard.tools) === guard.manifest_sha256
      ) : guard !== null) return false;
    }
    const counts = summarize(servers, wire);
    return sorted(servers, server => server.server_id) &&
      Object.keys(counts).every(key => canonicalize(counts[key]) === canonicalize(receipt[key])) &&
      aggregate(counts.action_counts, complete, servers) === verdict &&
      wire(policy, LIMIT.policy) === receipt.enforcement_policy_sha256;
  } catch { return false; }
}
