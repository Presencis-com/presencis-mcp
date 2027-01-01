// The flight recorder of the MCP firewall: a hash-chained record of the tools/call requests that were judged, its offline
// verifier, and the planner that turns a verified tape into a request for a selective undo.
//
// A call entry is written before the call is forwarded and holds the decision. An outcome entry follows when the server has
// answered, or when it is certain that it will not, and names the call it belongs to. A forwarded call without an outcome is one
// of which nobody knows whether it was carried out.
//
// Every entry holds the digest of the one before it. That shows an edit, a gap, or a reordering to anyone who holds the head
// digest. It does not stop somebody who can rewrite the whole file from chaining it again. Entries that were judged online are
// stronger: the signed receipt repeats an identifier that commits to the entry, so neither can be moved or changed alone.

import { withOperationAdmission, writesMeet } from './client.mjs';
import { isSecretText } from './mcp-config.mjs';
import { IDENTIFIER_RE, REVERSIBILITIES, SECRET_EXPOSED, isToolName } from './shield-rules.mjs';
import { writeFileAtomic } from './safe-files.mjs';
import { canonicalize, isLowerHex, isPlainObject, sha256Hex, timestamp, verifyApiReceipt, verifySavedArtifacts } from './verifier.mjs';

export const TAPE_SCHEMA = 'presencis-mcp-session-tape-v1';
export const GENESIS_SHA256 = '0'.repeat(64);
// Calls and outcomes together.
export const MAX_TAPE_ENTRIES = 20_000;
export const MAX_TAPE_BYTES = 64 * 1024 * 1024;
export const MAX_UNDO_ACTIONS = 200;
// An entry names the newest calls on its resource, as many as the causal-undo API takes. Each of those names the ones before it,
// so the chain back to the first call is never broken.
export const MAX_ENTRY_DEPENDENCIES = 32;
export const ENFORCEMENTS = Object.freeze(['online', 'offline_policy']);
export const REDACTED_REASON = 'redacted_before_forwarding';
const DECISIONS = ['allow', 'deny', 'redact_required'];
// How a forwarded call ended, and whether that was an error. Nobody can say so of a call that was never answered.
const OUTCOME_IS_ERROR = new Map([['succeeded', false], ['tool_error', true], ['rpc_error', true], ['unknown', null]]);
// More than one outcome entry takes up in a file.
const OUTCOME_BYTES = 1024;
const MAX_RESOURCE_CHARS = 512;
// A path, or a path and one field in it, exactly as the causal-undo API accepts it.
const RESOURCE_RE = /^(?!\/{2})(?!(?:[^#]*\/)?\.{1,2}(?:[/#]|$))(?![^#]*[^:/#]\/{2})(?![^#]*\/{3})(?![^#]*\/(?:#|$))[^#\u0000-\u001f\u007f]+(?:#[A-Za-z0-9_$-]+(?:\.[A-Za-z0-9_$-]+)*)?$/u;

const TAPE_BOUNDARY = 'Records the well-formed tools/call requests that the firewall judged, what it decided, and how the MCP server answered. allow means that the call was cleared for the server and handed to it, unless its time in the line ran out while the entry was being written. Such a call was not handed over, and its outcome is rpc_error. Any other outcome is what the server said of the call, and unknown means that no usable answer came. Anything the server or another program did outside this connection is not on the tape. The hash chain shows changes against a head digest that you kept elsewhere: whoever can rewrite the whole file can chain it again.';
const UNDO_BOUNDARY = 'A plan worked out from the calls on the tape that the MCP server reported as carried out. Nothing is reverted here: your runtime carries out each reversal. A call that ended in an error is left out, so whatever it changed before it failed is not covered, and neither is any effect that the tape does not show. Which tools only read, and what a tool can take back, is as your policy declared it.';

export const isResource = (value) => typeof value === 'string' && [...value].length <= MAX_RESOURCE_CHARS && RESOURCE_RE.test(value);
export const actionIdFor = (seq) => `act-${String(seq).padStart(4, '0')}`;

const COMMITTED_FIELDS = Object.freeze([
  'kind', 'session_id', 'seq', 'ts', 'action_id', 'agent_id', 'tool', 'arguments_sha256', 'resource', 'reversibility', 'depends_on',
  'tool_pin_sha256', 'enforcement', 'prev_entry_sha256',
]);
const CALL_FIELDS = Object.freeze([
  ...COMMITTED_FIELDS, 'decision', 'reason_codes', 'forwarded_arguments_sha256', 'shield_response', 'entry_sha256',
]);
const OUTCOME_FIELDS = Object.freeze([
  'kind', 'session_id', 'seq', 'ts', 'ref_action_id', 'outcome', 'is_error', 'prev_entry_sha256', 'entry_sha256',
]);
const TAPE_FIELDS = Object.freeze([
  'schema', 'package_version', 'session_id', 'enforcement', 'created_at', 'honesty_boundary', 'entry_count', 'head_entry_sha256', 'entries',
]);

// The identifier of an empty action that goes into the request of an online call. The signed receipt lists it, so the receipt
// commits to everything about the entry that was known before the decision, the link to the entry before it included.
export const bindingActionId = (entry) => `${entry.action_id}.bind.${sha256Hex(canonicalize(
  Object.fromEntries(COMMITTED_FIELDS.map((field) => [field, entry[field]])),
))}`;

const digestOfEntry = ({ entry_sha256: _digest, ...body }) => sha256Hex(canonicalize(body));

// The newest calls that may have changed each resource, oldest first. A call that only reads changes nothing, so no later one is
// built on it.
function createWriteLog() {
  const newest = new Map();
  return Object.freeze({
    on: (resource) => [...(newest.get(resource) ?? [])],
    add({ action_id: actionId, resource, reversibility }) {
      if (reversibility !== 'read_only') newest.set(resource, [...(newest.get(resource) ?? []), actionId].slice(-MAX_ENTRY_DEPENDENCIES));
    },
  });
}

// --- Recording ----------------------------------------------------------------------------------------------

// A tape that is kept in memory, and written to file as a complete document after every entry when a file is given. The file is
// created at once and never replaces another one.
export function createSessionTape({ file = null, sessionId, enforcement, packageVersion, createdAt }) {
  const header = {
    schema: TAPE_SCHEMA,
    package_version: packageVersion,
    session_id: sessionId,
    enforcement,
    created_at: createdAt,
    honesty_boundary: TAPE_BOUNDARY,
  };
  const entries = [];
  const lines = [];
  const writes = createWriteLog();
  // Forwarded calls whose outcome is not on the tape yet.
  const open = new Set();
  let callCount = 0;
  let bytes = 0;
  let head = GENESIS_SHA256;
  const summary = (count, headDigest) => ({ ...header, entry_count: count, head_entry_sha256: headDigest });
  // One entry a line. The closing brace of the summary gives way to the list.
  const render = (rows, headDigest) => `${JSON.stringify(summary(rows.length, headDigest)).slice(0, -1)},"entries":[\n${rows.join(',\n')}\n]}\n`;
  const target = file === null ? null : writeFileAtomic(file, render([], head), { exclusive: true });

  // Seals an entry and keeps it. Nothing changes when it cannot be written. openAfter is the number of outcomes that are still to
  // come after it: each has its room kept, so that a full tape can still say how every call on it ended.
  function append(body, openAfter) {
    const entry = JSON.parse(JSON.stringify(body));
    entry.entry_sha256 = digestOfEntry(entry);
    const line = JSON.stringify(entry);
    const size = Buffer.byteLength(line, 'utf8') + 2;
    if (entries.length + 1 + openAfter > MAX_TAPE_ENTRIES || bytes + size + openAfter * OUTCOME_BYTES > MAX_TAPE_BYTES - 16_384) {
      throw new Error('The session tape is full.');
    }
    if (target !== null) writeFileAtomic(target, render([...lines, line], entry.entry_sha256));
    entries.push(entry);
    lines.push(line);
    bytes += size;
    head = entry.entry_sha256;
  }

  return Object.freeze({
    file: target,
    get count() {
      return entries.length;
    },
    get callCount() {
      return callCount;
    },
    get head() {
      return head;
    },
    // The newest forwarded calls that may have changed a resource, oldest first.
    dependenciesOn: writes.on,
    // The caller must not forward a call when this throws.
    appendCall(body) {
      const isForwarded = body.decision === 'allow';
      append(body, open.size + (isForwarded ? 1 : 0));
      callCount += 1;
      if (!isForwarded) return;
      open.add(body.action_id);
      writes.add(body);
    },
    // How a forwarded call ended. A call has one outcome.
    appendOutcome({ actionId, outcome, ts }) {
      if (!open.has(actionId)) throw new Error('The tape holds no forwarded call that this outcome could belong to.');
      append({
        kind: 'outcome', session_id: sessionId, seq: entries.length + 1, ts, ref_action_id: actionId, outcome,
        is_error: OUTCOME_IS_ERROR.get(outcome), prev_entry_sha256: head,
      }, open.size - 1);
      open.delete(actionId);
    },
    document: () => ({ ...summary(entries.length, head), entries: structuredClone(entries) }),
  });
}

// --- Verification -------------------------------------------------------------------------------------------

const isInstant = (value) => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u.test(value) &&
  Number.isFinite(timestamp(value));
const isIdentifier = (value) => typeof value === 'string' && IDENTIFIER_RE.test(value);
const sameList = (left, right) => Array.isArray(left) && left.length === right.length && left.every((item, index) => item === right[index]);
const hasExactly = (value, fields) => isPlainObject(value) && Object.keys(value).length === fields.length &&
  fields.every((field) => Object.hasOwn(value, field));

// What is wrong with the form of one entry, or null. Every rule here is one that the recorder keeps by itself.
const malformedEntry = (entry) => (entry.kind === 'outcome' ? outcomeRules(entry) : callRules(entry)).find(([, holds]) => !holds)?.[0] ?? null;

function outcomeRules(entry) {
  return [
    ['ts', isInstant(entry.ts)],
    ['outcome', OUTCOME_IS_ERROR.has(entry.outcome)],
    ['is_error', entry.is_error === OUTCOME_IS_ERROR.get(entry.outcome)],
  ];
}

function callRules(entry) {
  const reasons = entry.reason_codes;
  const wasRedacted = sameList(reasons, [SECRET_EXPOSED, REDACTED_REASON]);
  const isForwarded = entry.decision === 'allow';
  return [
    ['kind', entry.kind === 'call'],
    ['ts', isInstant(entry.ts)],
    ['agent_id', isIdentifier(entry.agent_id)],
    ['tool', isToolName(entry.tool)],
    ['arguments_sha256', isLowerHex(entry.arguments_sha256, 64)],
    ['resource', isResource(entry.resource)],
    ['reversibility', REVERSIBILITIES.includes(entry.reversibility)],
    ['tool_pin_sha256', entry.tool_pin_sha256 === null || isLowerHex(entry.tool_pin_sha256, 64)],
    ['decision', DECISIONS.includes(entry.decision)],
    ['reason_codes', Array.isArray(reasons) && new Set(reasons).size === reasons.length &&
      reasons.every((reason) => typeof reason === 'string' && /^[a-z_]{1,64}$/u.test(reason)) &&
      (isForwarded ? reasons.length === 0 || wasRedacted : reasons.length > 0)],
    // The digest of what was forwarded differs from that of the request only when something was redacted.
    ['forwarded_arguments_sha256', isForwarded
      ? isLowerHex(entry.forwarded_arguments_sha256, 64) && (wasRedacted || entry.forwarded_arguments_sha256 === entry.arguments_sha256)
      : entry.forwarded_arguments_sha256 === null],
    ['shield_response', entry.enforcement === 'online'
      ? isPlainObject(entry.shield_response) || (entry.shield_response === null && !isForwarded)
      : entry.shield_response === null],
  ];
}

const refusal = (code, reason, seq = null) => ({ ok: false, code, reason, ...(seq === null ? {} : { seq }) });

// The chain by itself: the form of the tape, every digest, the sequence, the links, the dependencies, and that each outcome belongs
// to one forwarded call before it. Returns a refusal or null.
function chainRefusal(tape) {
  if (!hasExactly(tape, TAPE_FIELDS) || tape.schema !== TAPE_SCHEMA || !Array.isArray(tape.entries) || !isIdentifier(tape.session_id) ||
      !ENFORCEMENTS.includes(tape.enforcement) || !isInstant(tape.created_at) || tape.entries.length > MAX_TAPE_ENTRIES) {
    return refusal('invalid_tape', `The document is not a ${TAPE_SCHEMA} tape with exactly its documented members.`);
  }
  const writes = createWriteLog();
  const open = new Set();
  const settled = new Set();
  let callCount = 0;
  let head = GENESIS_SHA256;
  for (const [index, entry] of tape.entries.entries()) {
    const seq = index + 1;
    const isOutcome = entry?.kind === 'outcome';
    if (!hasExactly(entry, isOutcome ? OUTCOME_FIELDS : CALL_FIELDS)) return refusal('invalid_entry', 'An entry does not have exactly its documented members.', seq);
    let digest;
    try {
      digest = digestOfEntry(entry);
    } catch {
      return refusal('invalid_entry', 'An entry holds a value outside the JSON data model.', seq);
    }
    if (entry.entry_sha256 !== digest) {
      return refusal('entry_digest_mismatch', 'The RFC 8785 SHA-256 digest of an entry does not match its entry_sha256.', seq);
    }
    callCount += isOutcome ? 0 : 1;
    if (entry.seq !== seq || (!isOutcome && entry.action_id !== actionIdFor(callCount))) {
      return refusal('sequence_gap', 'The entries, or the calls among them, are not numbered 1..N without a gap.', seq);
    }
    if (entry.prev_entry_sha256 !== head) return refusal('broken_chain', 'prev_entry_sha256 does not match the entry before.', seq);
    if (entry.session_id !== tape.session_id || (!isOutcome && entry.enforcement !== tape.enforcement)) {
      return refusal('session_mismatch', 'An entry belongs to another session or another kind of enforcement than its tape states.', seq);
    }
    const member = malformedEntry(entry);
    if (member !== null) return refusal('invalid_entry', `The ${member} of an entry is malformed or contradicts the rest of it.`, seq);
    head = entry.entry_sha256;
    if (isOutcome) {
      const { ref_action_id: actionId } = entry;
      if (settled.has(actionId)) return refusal('duplicate_outcome', 'A call has more than one outcome.', seq);
      if (!open.delete(actionId)) return refusal('outcome_without_call', 'An outcome does not name a call that was forwarded before it.', seq);
      settled.add(actionId);
      continue;
    }
    if (!sameList(entry.depends_on, writes.on(entry.resource))) {
      return refusal('dependency_mismatch', 'depends_on does not name the newest forwarded calls that may have changed the same resource.', seq);
    }
    if (entry.decision !== 'allow') continue;
    open.add(entry.action_id);
    writes.add(entry);
  }
  if (tape.entry_count !== tape.entries.length || tape.head_entry_sha256 !== head) {
    return refusal('head_mismatch', 'entry_count or head_entry_sha256 does not match the entries, so some may be missing.');
  }
  return null;
}

// Why an authentic agent_shield receipt is not the one that this entry was decided on, or null.
function receiptContradiction(entry, receipt) {
  if (receipt.kind !== 'agent_shield' || receipt.schema !== 'presencis-agent-shield-v1') return 'is of another kind';
  if (receipt.session_id !== entry.session_id) return 'belongs to another session';
  const kinds = new Map(receipt.actions.map((action) => [action.action_id, action.kind]));
  if (kinds.get(entry.action_id) !== 'call_step' || kinds.get(bindingActionId(entry)) !== 'payload') return 'was issued for another call';
  const { verdict, reason_codes: signed } = receipt;
  const hasOwnReason = entry.reason_codes.some((reason) => !signed.includes(reason));
  const isConsistent = signed.every((reason) => entry.reason_codes.includes(reason)) && (
    entry.decision === 'allow' ? verdict === (entry.reason_codes.length === 0 ? 'allow' : 'redact_required')
      : entry.decision === 'redact_required' ? verdict === 'redact_required' && !hasOwnReason
        : verdict === 'deny' || hasOwnReason);
  return isConsistent ? null : 'does not support the recorded decision';
}

const callEntries = (tape) => tape.entries.filter((entry) => entry.kind === 'call');
// The place on the tape at which it is known how each forwarded call ended.
const endingsOf = (tape) => new Map(tape.entries.filter((entry) => entry.kind === 'outcome').map((entry) => [entry.ref_action_id, entry.seq]));
const outcomesOf = (tape) => new Map(tape.entries.filter((entry) => entry.kind === 'outcome').map((entry) => [entry.ref_action_id, entry.outcome]));

// Verifies a session tape offline. The chain is always checked. Every signed response on the tape is checked against
// keysDocument as well, and a tape that holds one is refused without it. The refusal names the entry and repeats nothing from it.
// The identifier of the session stands in the result and in a request for a plan, so one that looks like a credential is refused.
export async function verifySessionTape(tape, keysDocument = null) {
  const broken = chainRefusal(tape);
  if (broken !== null) return broken;
  if (isSecretText(tape.session_id)) {
    return refusal('secret_in_session_id', 'The session identifier looks like a credential, so it is neither verified nor repeated here.');
  }
  const calls = callEntries(tape);
  const signed = calls.filter((entry) => entry.shield_response !== null);
  if (signed.length > 0 && keysDocument === null) {
    return refusal('keys_required', 'The tape holds signed receipts. Supply the published keys to verify them.', signed[0].seq);
  }
  for (const entry of signed) {
    const { receipt, key_id: keyId = null } = entry.shield_response;
    const verified = await verifyApiReceipt(receipt, keysDocument, { expectedKeyId: keyId, keyIdPolicy: 'body' });
    if (!verified.ok) return refusal(verified.code, `The receipt of an entry failed offline verification: ${verified.reason}`, entry.seq);
    const complete = verifySavedArtifacts(verified, receipt, entry.shield_response);
    if (!complete.ok) return refusal(complete.code, complete.reason, entry.seq);
    const contradiction = receiptContradiction(entry, receipt);
    if (contradiction !== null) return refusal('receipt_binding_mismatch', `The receipt of an entry ${contradiction}.`, entry.seq);
  }
  const count = (decision) => calls.filter((entry) => entry.decision === decision).length;
  const outcomes = [...outcomesOf(tape).values()];
  return {
    ok: true,
    code: 'verified',
    reason: signed.length > 0
      ? 'The hash chain is unbroken, and every signed receipt on it verified offline and commits to its entry.'
      : 'The hash chain is unbroken. The tape holds no signed receipt.',
    verification_scope: signed.length > 0 ? 'chain_and_receipts' : 'chain_only',
    session_id: tape.session_id,
    enforcement: tape.enforcement,
    entry_count: tape.entries.length,
    call_count: calls.length,
    allowed_count: count('allow'),
    denied_count: count('deny'),
    redact_required_count: count('redact_required'),
    outcome_counts: {
      ...Object.fromEntries([...OUTCOME_IS_ERROR.keys()].map((name) => [name, outcomes.filter((outcome) => outcome === name).length])),
      not_recorded: count('allow') - outcomes.length,
    },
    receipts_verified: signed.length,
    head_entry_sha256: tape.head_entry_sha256,
    honesty_boundary: TAPE_BOUNDARY,
  };
}

// --- Undo ---------------------------------------------------------------------------------------------------

const undoRefusal = (code, reason, detail = {}) => ({ ...refusal(code, reason), ...detail, rollback_executed: false });

// The writes that met on one resource while both were with the server, when at least one of the two was carried out. The tape then
// has the order in which they were handed over, and nobody knows the order in which the server carried them out. writes stand in
// the order of the tape, and endings says where the outcome of each one stands.
function overlappingWrites(writes, outcomes, endings) {
  const isCarriedOut = (entry) => outcomes.get(entry.action_id) === 'succeeded';
  const inFlight = new Map();
  const found = new Set();
  for (const later of writes) {
    // Only writes to one file can meet, and a field of it stands behind the sign.
    const [file] = later.resource.split('#');
    const open = (inFlight.get(file) ?? []).filter((earlier) => endings.get(earlier.action_id) > later.seq);
    for (const earlier of open) {
      if (writesMeet(earlier.resource, later.resource) && (isCarriedOut(earlier) || isCarriedOut(later))) found.add(earlier).add(later);
    }
    inFlight.set(file, [...open, later]);
  }
  return writes.filter((entry) => found.has(entry));
}

// Verifies the tape, and then asks the causal-undo API how to take back what one agent did and keep the rest. The API takes every
// action it is given to have been carried out, so only calls that the server reported as successful are submitted, and none that
// only read. There is no plan while the outcome of a single call that may have changed something is unknown, or while the order of two
// writes to one resource is. The firewall keeps such writes apart, and a tape can come from elsewhere. The receipt of the plan is
// verified offline by the client.
export async function planSessionUndo(tape, agentId, { client }) {
  if (!isIdentifier(agentId)) return undoRefusal('invalid_agent', 'The agent must be named as it is on the tape.');
  if (isSecretText(agentId)) {
    return undoRefusal('secret_in_agent_id', 'The agent identifier looks like a credential, so it is neither submitted nor repeated here.');
  }
  // Derive from an intact chain so admission can bind the request before reserving credits.
  const canDerive = chainRefusal(tape) === null && !isSecretText(tape.session_id);
  const head = canDerive ? tape.head_entry_sha256 : undefined;
  const derived = canDerive ? deriveUndoRequest(tape, agentId) : null;
  const result = await withOperationAdmission(client, 'plan_causal_undo',
    admittedClient => planAdmittedUndo(tape, agentId, admittedClient, { head, derived }), { body: derived?.request });
  return result.ok ? result : { ...result, rollback_executed: false };
}

function deriveUndoRequest(tape, agentId) {
  const forwarded = callEntries(tape).filter((entry) => entry.decision === 'allow');
  if (!forwarded.some((entry) => entry.agent_id === agentId)) {
    return undoRefusal('no_actions_for_agent', 'The tape holds no forwarded call of that agent.');
  }
  const outcomes = outcomesOf(tape);
  const writes = forwarded.filter((entry) => entry.reversibility !== 'read_only');
  const unresolved = writes.filter((entry) => (outcomes.get(entry.action_id) ?? 'unknown') === 'unknown');
  if (unresolved.length > 0) {
    return undoRefusal(
      'unknown_execution_outcome',
      'The tape does not say whether each forwarded call was carried out, so no plan made from it could be relied on. Find out what the named calls did.',
      { unresolved_action_ids: unresolved.map((entry) => entry.action_id) },
    );
  }
  const overlapping = overlappingWrites(writes, outcomes, endingsOf(tape));
  if (overlapping.length > 0) {
    return undoRefusal(
      'ambiguous_write_order',
      'Writes to one resource were with the server at the same time, so the tape does not say which of them came last. Find out what the named calls left behind.',
      { overlapping_action_ids: overlapping.map((entry) => entry.action_id) },
    );
  }
  const hasWritten = (entry) => entry.reversibility !== 'read_only' && outcomes.get(entry.action_id) === 'succeeded';
  const succeeded = forwarded.filter(hasWritten);
  const excluded = forwarded.filter((entry) => !hasWritten(entry))
    .map(({ action_id, reversibility }) => ({ action_id, reason: reversibility === 'read_only' ? 'read_only' : outcomes.get(action_id) }));
  if (!succeeded.some((entry) => entry.agent_id === agentId)) {
    return undoRefusal(
      'no_writes_for_agent', 'Every forwarded call of that agent only read or ended in an error, so there is nothing to take back.', { excluded_calls: excluded },
    );
  }
  if (succeeded.length > MAX_UNDO_ACTIONS) {
    // A plan made from a part of the log could undo something that a call left out was built on.
    return undoRefusal('too_many_actions', `The tape holds more than ${MAX_UNDO_ACTIONS} successful calls that may have changed something, which is the most that one plan can cover.`);
  }
  const exposed = succeeded.filter((entry) => isSecretText(entry.resource));
  if (exposed.length > 0) {
    return undoRefusal(
      'secret_in_resource', 'The resource of a call looks like a credential, so it is neither submitted nor repeated here.',
      { exposed_action_ids: exposed.map((entry) => entry.action_id) },
    );
  }
  const exposedAgent = succeeded.filter((entry) => isSecretText(entry.agent_id));
  if (exposedAgent.length > 0) {
    return undoRefusal(
      'secret_in_agent_id', 'The agent identifier of a call looks like a credential, so it is neither submitted nor repeated here.',
      { exposed_action_ids: exposedAgent.map((entry) => entry.action_id) },
    );
  }
  // Worked out again over the calls that are submitted, because depends_on on the tape also names calls that failed later.
  const written = createWriteLog();
  const actions = succeeded.map((entry) => {
    const { action_id, agent_id, seq, resource, reversibility } = entry;
    const action = { action_id, agent_id, seq, resource, reversibility, depends_on: written.on(resource) };
    written.add(entry);
    return action;
  });
  return { request: { session_id: tape.session_id, target_agent_id: agentId, actions }, excluded };
}

async function planAdmittedUndo(tape, agentId, admittedClient, { head, derived }) {
  let verified = await verifySessionTape(tape);
  if (verified.code === 'keys_required') {
    for (const forceRefresh of [false, true]) {
      const keys = await admittedClient.getKeysDocument({ forceRefresh });
      if (!keys.ok) {
        return undoRefusal(keys.code ?? 'keys_unavailable', 'The published keys could not be loaded, so the receipts on the tape cannot be verified.');
      }
      verified = await verifySessionTape(tape, keys.keys_document);
      // A key may have been published since the cached document was read.
      if (verified.code !== 'unknown_key_id' || !keys.cached) break;
    }
  }
  if (!verified.ok) return { ...verified, rollback_executed: false };
  if (derived === null || verified.head_entry_sha256 !== head) {
    return undoRefusal('head_mismatch', 'The tape changed during verification.');
  }
  if (!derived.request) return derived;
  const { request, excluded } = derived;
  const response = await admittedClient.planCausalUndo(request);
  if (response?.ok !== true) return { ...response, ok: false, tape_verified: true, rollback_executed: false };
  const { receipt } = response;
  return {
    ok: true,
    session_id: receipt.session_id,
    target_agent_id: receipt.target_agent_id,
    verdict: receipt.verdict,
    rollback_executed: false,
    revert_in_order: receipt.revert_in_order,
    quarantined_conflicts: receipt.quarantined_conflicts,
    external_effects: receipt.external_effects,
    recompute_required: receipt.recompute_required,
    preserved_siblings: receipt.preserved_siblings,
    excluded_calls: excluded,
    receipt_sha256: receipt.receipt_sha256,
    tape: {
      verification_scope: verified.verification_scope,
      entry_count: verified.entry_count,
      receipts_verified: verified.receipts_verified,
      head_entry_sha256: verified.head_entry_sha256,
    },
    request,
    response,
    honesty_boundary: UNDO_BOUNDARY,
  };
}
