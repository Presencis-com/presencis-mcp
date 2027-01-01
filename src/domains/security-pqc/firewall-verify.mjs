import {
  API, ARTIFACT, COMMITMENT, HONESTY, SCHEMA, already, bytes, codes, ensure, gradeHolds, hardened, has, limits,
  optimized, patched, plain, receiptProperties, record, requiredBlocked, shape, statements, workloadBlocked,
} from './firewall-schema.mjs';
import { interpret, materialize } from './firewall-interpret.mjs';
import { inspect, verifyRelation } from './firewall-equivalence.mjs';
import { verifyMinimum } from './firewall-optimality.mjs';
import { checkPatch, digestOf, reconstructPatch } from './firewall-patch.mjs';

const sealingFields = ['key_id', 'receipt_sha256', 'signatures'];
const envelopeFields = ['kind', 'schema', 'doc_sha256', 'observed_at', 'attestation_tier', 'production_audit_eligible'];
const owned = Object.keys(receiptProperties);
const bodySchema = record(receiptProperties);
const pickBody = receipt => Object.fromEntries(owned.filter(key => has(receipt, key)).map(key => [key, receipt[key]]));

export function receiptIntegersHold(receipt) {
  return plain(receipt) && shape(pickBody(receipt), bodySchema) === 0;
}

function timeHolds(value) {
  if (typeof value !== 'string') return false;
  const match = /^(\d{4}-\d\d-\d\d)[Tt](?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:[Zz]|[+-](?:[01]\d|2[0-3]):[0-5]\d)(?![\s\S])/u.exec(value);
  if (!match || !Number.isFinite(Date.parse(value))) return false;
  return new Date(match[1]).toISOString().slice(0, 10) === match[1];
}

function envelopeHolds(receipt, { isLowerHex }) {
  if (!plain(receipt) || ![...envelopeFields, ...sealingFields].every(name => has(receipt, name)) ||
      Object.keys(receipt).some(key => key !== 'tenant_id' && !has(receiptProperties, key) &&
        !envelopeFields.includes(key) && !sealingFields.includes(key))) return false;
  const { signatures } = receipt;
  return receipt.kind === API && receipt.schema === SCHEMA && gradeHolds(receipt) && timeHolds(receipt.observed_at) &&
    isLowerHex(receipt.doc_sha256, 64) && isLowerHex(receipt.key_id, 64) && isLowerHex(receipt.receipt_sha256, 64) &&
    plain(signatures) && Object.keys(signatures).length === 2 && has(signatures, 'ed25519') && has(signatures, 'ml_dsa_65') &&
    isLowerHex(signatures.ed25519, 128) && isLowerHex(signatures.ml_dsa_65, 6618) && receiptIntegersHold(receipt);
}

export function replayFirewall(document, helpers) {
  const { canonicalize } = helpers;
  const model = interpret(document, canonicalize);
  const {
    original, forbidden, requiredTotal, cells, diagnostics, intersections, conflict, denied, ...target
  } = inspect(model);
  const doc_sha256 = digestOf(document, helpers);
  const baseline = {
    request_id: document.request_id, dialect: model.dialect, replay_input: document, input_rule_count: model.rules.length,
    partition_cell_count: cells, rule_analysis: diagnostics, opposite_action_overlaps: intersections,
    required_flow_count: document.required_flows.length, forbidden_exposure_count: document.forbidden_exposures.length,
    allowed_before: original.toString(), forbidden_allowed_before: forbidden.toString(), required_points: requiredTotal.toString(),
    ...statements, honesty_boundary: HONESTY,
  };
  if (conflict || denied) {
    return { model, doc_sha256, patch: null, body: {
      ...baseline, verdict: conflict ? workloadBlocked : requiredBlocked, output_rule_count: null,
      allowed_after: null, forbidden_allowed_after: null, required_points_preserved: null,
      widened_points: null, unintended_removed_points: null, required_flows_preserved: null, minimum_proven: false,
      optimality_certificate: null, conflict: conflict ?? denied, patched_document_sha256: null, [COMMITMENT]: null,
    } };
  }
  const exact = verifyMinimum(model, target);
  const proposed = materialize(model, exact.rules);
  const changed = canonicalize(model.document) !== canonicalize(proposed);
  ensure(changed || !forbidden, codes.inconsistent);
  const patch = changed ? reconstructPatch(model, proposed, doc_sha256, helpers) : null;
  if (patch) checkPatch(model, patch, helpers);
  else verifyRelation(model, model);
  return { model, doc_sha256, patch, body: {
    ...baseline, verdict: changed ? forbidden ? hardened : optimized : already, output_rule_count: exact.rules.length,
    allowed_after: (original - forbidden).toString(), forbidden_allowed_after: '0', required_points_preserved: requiredTotal.toString(),
    widened_points: '0', unintended_removed_points: '0', required_flows_preserved: true, minimum_proven: true,
    optimality_certificate: exact.certificate, conflict: null, patched_document_sha256: digestOf(proposed, helpers),
    [COMMITMENT]: patch ? digestOf(patch, helpers) : null,
  } };
}

function matchesReplay(receipt, expected, { canonicalize }) {
  if (receipt.doc_sha256 !== expected.doc_sha256 || canonicalize(pickBody(receipt)) !== canonicalize(expected.body)) return false;
  const unsigned = Object.fromEntries(Object.entries(receipt).filter(([name]) => !sealingFields.includes(name)));
  const extra = expected.patch ? { [ARTIFACT]: expected.patch } : {};
  return bytes(canonicalize({ receipt: unsigned, ...extra })) <= limits.unsigned &&
    bytes(canonicalize({ receipt, ...extra })) <= limits.response;
}

export function receiptReplays(receipt, helpers) {
  try {
    if (!envelopeHolds(receipt, helpers) || digestOf(receipt.replay_input, helpers) !== receipt.doc_sha256) return false;
    return matchesReplay(receipt, replayFirewall(receipt.replay_input, helpers), helpers);
  } catch {
    return false;
  }
}

export function matchesFirewallPatch(receipt, artifacts, helpers) {
  try {
    if (!envelopeHolds(receipt, helpers) || !patched(receipt.verdict) || !plain(artifacts) ||
      Object.keys(artifacts).length !== 1 || !has(artifacts, ARTIFACT)) return false;
    const actual = artifacts[ARTIFACT];
    const serialized = helpers.canonicalize(actual);
    if (bytes(serialized) > limits.artifact || helpers.sha256Hex(serialized) !== receipt[COMMITMENT]) return false;
    const expected = replayFirewall(receipt.replay_input, helpers);
    if (!expected.patch || !matchesReplay(receipt, expected, helpers) ||
      serialized !== helpers.canonicalize(expected.patch)) return false;
    checkPatch(expected.model, actual, helpers);
    return true;
  } catch {
    return false;
  }
}
