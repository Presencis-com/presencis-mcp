import {
  ARTIFACT, KIND, LIMIT, PLAN_DIGEST, SCHEMA, closed, gradeHolds, size,
} from './spend-escrow-contract.mjs';
import { replaySpendEscrow, validateSpendEscrow } from './spend-escrow-replay.mjs';
import { digestSchema, matchesSchema, planSchema, receiptProperties, sealProperties } from './spend-escrow-schema.mjs';

const RFC3339_RE = /^(\d{4}-\d\d-\d\d)[Tt]\d\d:\d\d:\d\d(?:\.\d+)?(?:[Zz]|[+-]\d\d:\d\d)$/;

// Keep this parser in sync with timestamp in verifier.mjs.
function timestamp(value) {
  if (typeof value !== 'string') return NaN;
  const match = RFC3339_RE.exec(value);
  if (!match) return NaN;
  const day = new Date(match[1]);
  if (!Number.isFinite(day.valueOf()) || day.toISOString().slice(0, 10) !== match[1]) return NaN;
  const clock = value.slice(11, 19);
  if (clock.slice(0, 2) > '23' || clock.slice(3, 5) > '59' || clock.slice(6) > '59') return NaN;
  const offset = /[+-](\d\d):(\d\d)$/.exec(value);
  if (offset && (offset[1] > '23' || offset[2] > '59')) return NaN;
  return Date.parse(value);
}

const required = [
  'kind', 'schema', 'doc_sha256', 'observed_at', 'attestation_tier', 'production_audit_eligible',
  ...Object.keys(receiptProperties), ...Object.keys(sealProperties),
];

const envelopeBytes = size(JSON.stringify({ receipt: null, [ARTIFACT]: null })) - 8;

function expectedReceipt(receipt, helpers) {
  if (!closed(receipt, required, ['tenant_id']) || receipt.kind !== KIND || receipt.schema !== SCHEMA ||
      !gradeHolds(receipt) || typeof receipt.observed_at !== 'string' ||
      receipt.observed_at.trim() !== receipt.observed_at || !Number.isFinite(timestamp(receipt.observed_at)) ||
      !matchesSchema(receipt.doc_sha256, digestSchema)) return null;
  for (const [key, schema] of Object.entries(sealProperties)) {
    if (!matchesSchema(receipt[key], schema)) return null;
  }
  for (const [key, schema] of Object.entries(receiptProperties)) {
    if (key !== 'spend_snapshot' && !matchesSchema(receipt[key], schema)) return null;
  }
  const snapshot = receipt.spend_snapshot;
  const expected = replaySpendEscrow(snapshot, helpers);
  const { canonicalize, sha256Hex } = helpers;
  if (receipt.doc_sha256 !== sha256Hex(canonicalize(snapshot)) || receipt.batch_id !== expected.plan.batch_id ||
      receipt.mode !== expected.plan.mode || receipt.verdict !== expected.plan.verdict ||
      receipt[PLAN_DIGEST] !== expected.digest ||
      size(canonicalize(receipt)) + size(expected.text) + envelopeBytes > LIMIT.response) return null;
  return expected;
}

export function receiptHolds(receipt, helpers) {
  try {
    return expectedReceipt(receipt, helpers) !== null;
  } catch {
    return false;
  }
}

export function integersHold(receipt, { canonicalize }) {
  try {
    validateSpendEscrow(receipt.spend_snapshot, canonicalize);
    return true;
  } catch {
    return false;
  }
}

export function planMatches(receipt, artifacts, helpers) {
  try {
    if (!closed(artifacts, [ARTIFACT]) || !matchesSchema(artifacts[ARTIFACT], planSchema)) return false;
    const { canonicalize, sha256Hex } = helpers;
    const text = canonicalize(artifacts[ARTIFACT]);
    if (size(text) > LIMIT.plan || sha256Hex(text) !== receipt[PLAN_DIGEST]) return false;
    const expected = expectedReceipt(receipt, helpers);
    return expected !== null && expected.text === text;
  } catch {
    return false;
  }
}
