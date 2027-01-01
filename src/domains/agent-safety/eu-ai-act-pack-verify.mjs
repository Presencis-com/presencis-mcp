import { gradeHolds, restrictedTenantText } from './airlock-contract.mjs';
import { tenantHasSensitiveData } from './airlock-detect.mjs';
import { prohibitedText } from './policy-solve-names.mjs';
import { ACTION_COUNTS, CONTROL_COUNTS, CONTROLS, LIMIT, SCORE_FIELDS, restrictedPublicText } from './eu-ai-act-pack-contract.mjs';
import { byteLength, membersOf, parseTime, verifiedInput } from './eu-ai-act-pack-input.mjs';
import { reconstruct } from './eu-ai-act-pack-replay.mjs';

const coreFields = ['observed_at', 'attestation_tier', 'production_audit_eligible', 'key_id', 'receipt_sha256', 'signatures'];
const mismatch = 'The signed assessment disagrees with the request.';
const bounded = (value, max) => Number.isSafeInteger(value) && !Object.is(value, -0) && value >= 0 && value <= max;
const safeTenant = tenant => !prohibitedText(tenant) && !restrictedPublicText.test(tenant) && !restrictedTenantText.test(tenant) && !tenantHasSensitiveData(tenant);

function same(actual, expected, plain) {
  if (expected === null || typeof expected !== 'object') return Object.is(actual, expected);
  if (Array.isArray(expected)) {
    if (!Array.isArray(actual) || actual.length !== expected.length || Object.getPrototypeOf(actual) !== Array.prototype) return false;
    const own = Object.getOwnPropertyDescriptors(actual);
    return Reflect.ownKeys(own).length === expected.length + 1 && expected.every((value, index) =>
      own[index]?.enumerable && Object.hasOwn(own[index], 'value') && same(own[index].value, value, plain));
  }
  const members = membersOf(actual, plain);
  const entries = Object.entries(expected);
  return members !== null && Object.keys(members).length === entries.length &&
    entries.every(([key, value]) => Object.hasOwn(members, key) && same(members[key].value, value, plain));
}

function receiptMatches(receipt, expected, helpers) {
  const { canonicalize, isPlainObject, isLowerHex } = helpers;
  const members = membersOf(receipt, isPlainObject);
  if (members === null || !coreFields.every(key => Object.hasOwn(members, key)) ||
      !Number.isFinite(parseTime(receipt.observed_at)) || !gradeHolds(receipt, safeTenant) ||
      !isLowerHex(receipt.key_id, 64) || !isLowerHex(receipt.receipt_sha256, 64)) return false;
  const signatures = membersOf(receipt.signatures, isPlainObject);
  if (signatures === null || Object.keys(signatures).length !== 2 ||
      !isLowerHex(signatures.ed25519?.value, 128) || !isLowerHex(signatures.ml_dsa_65?.value, 6618)) return false;
  const projected = Object.fromEntries(Object.entries(members)
    .filter(([key]) => key !== 'tenant_id' && !coreFields.includes(key))
    .map(([key, member]) => [key, member.value]));
  return same(projected, expected.receipt, isPlainObject) &&
    byteLength(canonicalize({ receipt, ...expected.artifacts })) <= LIMIT.response;
}

export function receiptHolds(receipt, helpers) {
  try {
    const fields = membersOf(receipt, helpers.isPlainObject);
    return fields !== null && receiptMatches(receipt, reconstruct(fields.replay_input?.value, helpers), helpers);
  } catch {
    return false;
  }
}

export function integersHold(receipt, helpers) {
  try {
    const own = membersOf(receipt, helpers.isPlainObject);
    if (own === null) return false;
    verifiedInput(own.replay_input?.value, helpers);
    const numbers = [...CONTROL_COUNTS, ...ACTION_COUNTS, ...SCORE_FIELDS, 'oversight_gap_count'];
    for (const key of numbers) if (!Object.hasOwn(own, key)) return false;
    const {
      mandatory_passed, mandatory_total, mandatory_gaps, advisory_passed, advisory_total, advisory_gaps,
      mandatory_action_count, advisory_action_count, oversight_gap_count, transparency_bps,
    } = receipt;
    return CONTROL_COUNTS.every(field => bounded(receipt[field], CONTROLS.length)) &&
      ACTION_COUNTS.every(field => bounded(receipt[field], LIMIT.actions)) &&
      SCORE_FIELDS.every(field => field === 'transparency_bps' && transparency_bps === null
        ? Array.isArray(receipt.transparency_triggers) && receipt.transparency_triggers.length === 0
        : bounded(receipt[field], 10000)) &&
      Array.isArray(receipt.transparency_triggers) && (receipt.transparency_triggers.length === 0) === (transparency_bps === null) &&
      bounded(oversight_gap_count, receipt.replay_input.tape?.entries.length ?? 0) &&
      mandatory_total >= 4 && mandatory_total + advisory_total <= CONTROLS.length &&
      mandatory_passed + mandatory_gaps === mandatory_total && advisory_passed + advisory_gaps === advisory_total &&
      Array.isArray(receipt.art5_hits) && receipt.art5_hits.length <= 8 &&
      mandatory_action_count === mandatory_gaps + receipt.art5_hits.length && advisory_action_count === advisory_gaps &&
      mandatory_action_count + advisory_action_count <= LIMIT.actions &&
      receiptHolds(receipt, helpers);
  } catch {
    return false;
  }
}

export function bindEuAiActPack(document, body, helpers) {
  if (typeof body !== 'string' || byteLength(body) > Math.min(LIMIT.request, helpers.maxBodyBytes ?? LIMIT.request)) {
    throw new TypeError(mismatch);
  }
  const parsed = helpers.parseJsonStrict(body, { exactNumbers: true });
  if (helpers.canonicalize(parsed) !== body || !same(document, parsed, helpers.isPlainObject)) throw new TypeError(mismatch);
  const expected = reconstruct(parsed, helpers);
  return receipt => {
    try {
      if (receiptMatches(receipt, expected, helpers) && helpers.canonicalize(receipt.replay_input) === body &&
          receipt.doc_sha256 === helpers.sha256Hex(body)) return null;
    } catch { /* Binding failures use a fixed refusal. */ }
    return mismatch;
  };
}

export function evidenceDue() { return true; }
export function remediationDue() { return true; }

function artifactMatches(field, receipt, supplied, helpers) {
  try {
    const fields = membersOf(supplied, helpers.isPlainObject);
    const signed = membersOf(receipt, helpers.isPlainObject);
    if (fields === null || signed === null || Object.keys(fields).length !== 1 || !Object.hasOwn(fields, field)) return false;
    const expected = reconstruct(signed.replay_input?.value, helpers).artifacts[field];
    const actual = fields[field].value;
    if (!same(actual, expected, helpers.isPlainObject)) return false;
    const text = helpers.canonicalize(actual);
    return text === helpers.canonicalize(expected) && helpers.sha256Hex(text) === signed[field + '_sha256']?.value;
  } catch {
    return false;
  }
}

export function evidenceMatches(receipt, supplied, helpers) {
  return artifactMatches('eu_ai_act_evidence_pack', receipt, supplied, helpers);
}

export function remediationMatches(receipt, supplied, helpers) {
  return artifactMatches('eu_ai_act_remediation_plan', receipt, supplied, helpers);
}
