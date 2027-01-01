import { createHash } from 'node:crypto';
import { canonicalJson } from './airlock-json.mjs';
import {
  ACTIONS, FALSE_FIELDS, HONESTY, KIND, LEGACY, LIMIT, POLICY, PROFILE, SCHEMA, budget,
} from './mcp-pin-contract.mjs';
import { classifyInventory, classifyServer, sortedPairs } from './mcp-pin-events.mjs';
import { validateDocument } from './mcp-pin-input.mjs';
import { approvedManifest, projectInventory } from './mcp-pin-manifest.mjs';
import { withKernel } from './mcp-pin-wasm.mjs';

export const localPrimitives = Object.freeze({
  canonicalize: canonicalJson, sha256Hex: input => createHash('sha256').update(input).digest('hex'),
});
export function aggregate({ block_poisoned, block_rug_pull, allow_pinned, require_reapproval, quarantine_new_tool }, complete, servers) {
  if (block_poisoned || block_rug_pull || servers?.some(emptyIdentityDrift)) return 'blocked';
  return complete && allow_pinned && !require_reapproval && !quarantine_new_tool ? 'pinned' : 'review_required';
}
const emptyIdentityDrift = ({ approved_identity_sha256: before, candidate_identity_sha256: after, entries }) =>
  !entries.length && before !== null && before !== after;

export function patchFor(entries) {
  const allowed_tools = [], blocked_tools = [];
  for (const { action, name } of entries) (action === 'allow_pinned' ? allowed_tools : blocked_tools).push(name);
  return { strict_tools: true, allowed_tools, blocked_tools };
}

export function summarize(servers, wire) {
  const index = servers.flatMap(({ server_id, candidate_identity_sha256: identity_sha256, entries }) =>
    identity_sha256 === null ? [] : [{ server_id, identity_sha256, tools: entries.flatMap(({ name, candidate_tool_sha256 }) =>
      candidate_tool_sha256 === null ? [] : [[name, candidate_tool_sha256]]) }]);
  const rows = servers.flatMap(server => server.entries);
  const action_counts = Object.fromEntries(ACTIONS.map(action => [action, 0]));
  for (const row of rows) action_counts[row.action]++;
  return {
    baseline_server_count: servers.filter(server => server.approved_identity_sha256 !== null).length,
    baseline_tool_count: rows.filter(row => row.baseline_tool_sha256 !== null).length,
    candidate_server_count: index.length,
    candidate_tool_count: index.reduce((total, server) => total + server.tools.length, 0),
    union_tool_count: rows.length, changed_tool_count: rows.filter(row => row.change_codes.length).length,
    poisoned_tool_count: action_counts.block_poisoned, action_counts,
    finding_count: rows.reduce((total, row) => total + row.finding_codes.length, 0),
    candidate_index_sha256: wire(index),
  };
}

function guardPins(records, { wire }) {
  const tools = Object.fromEntries(records.map(({ name, legacy_pin_sha256 }) => [name, legacy_pin_sha256]));
  return { schema: LEGACY, manifest_sha256: wire(tools), tools };
}

export function replayMcpPin(doc, { canonicalize, sha256Hex } = localPrimitives) {
  const work = budget(canonicalize, sha256Hex);
  validateDocument(doc, canonicalize, work);
  const { candidate, baseline, mode } = doc;
  const approved = approvedManifest(baseline, work);
  return withKernel(kernel => {
    const observations = classifyInventory(candidate.servers, work, kernel);
    const manifest = projectInventory(candidate, tool => observations.get(tool), work);
    const manifestHash = work.wire(manifest, LIMIT.manifest);
    work.absentOutput = work.tagged('output_schema', ['absent']);
    work.rootPaths = new Set(['input', 'output'].map(kind => work.tagged('schema_path', [[kind]])));
    const servers = [];
    for (const [baseline, candidate] of sortedPairs(approved.servers, manifest.servers, server => server.server_id)) {
      work.spend('serverUnion');
      const entries = classifyServer(baseline, candidate, kernel, work);
      servers.push({
        server_id: (baseline ?? candidate).server_id,
        approved_identity_sha256: baseline?.identity_sha256 ?? null,
        candidate_identity_sha256: candidate?.identity_sha256 ?? null,
        entries, patch: patchFor(entries), guard_pins: null,
      });
    }
    const counts = summarize(servers, work.wire);
    const baseline_sha256 = baseline?.approved_sha256 ?? null;
    const verdict = aggregate(counts.action_counts, baseline_sha256 === manifestHash, servers);
    if (verdict === 'pinned') servers.forEach((server, i) => { server.guard_pins = guardPins(manifest.servers[i].tools, work); });
    const shared = { mode, profile: PROFILE, baseline_sha256, mcp_pin_manifest_sha256: manifestHash, verdict };
    const policy = { schema: POLICY, ...shared, default_action: 'deny', servers, policy_applied: false };
    return {
      body: {
        kind: KIND, schema: SCHEMA, doc_sha256: sha256Hex(canonicalize(doc)), ...shared, ...counts,
        enforcement_policy_sha256: work.wire(policy, LIMIT.policy),
        ...Object.fromEntries(FALSE_FIELDS.map(key => [key, false])), honesty_boundary: HONESTY,
      },
      extra: { mcp_pin_manifest: manifest, enforcement_policy: policy },
    };
  });
}
