import {
  API, SCHEMA, MAX_REPORT, MAX_RESPONSE, MAX_SCHEDULE, pattern, receiptProperties, record, reportSchema, scheduleSchema, verdictRules,
} from './margin-tariff-simulate-schema.mjs';
import { bytes, conforms, object } from './margin-tariff-simulate-input.mjs';
import { replayRequest } from './margin-tariff-simulate-replay.mjs';

const fields = Object.keys(receiptProperties);
const shape = record(receiptProperties);
const envelope = ['kind', 'schema', 'doc_sha256', 'observed_at', 'attestation_tier', 'production_audit_eligible',
  'key_id', 'receipt_sha256', 'signatures'];
const allowed = new Set([...envelope, ...fields, 'tenant_id']);
const managed = pattern('^dev_[A-Za-z0-9_.-]{1,120}', 5, 124);
const standalone = pattern('^(?!dev_)(?!pub[_:])[A-Za-z0-9_.-]{1,128}', 1, 128);
const instant = /^(?!0000)([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,3}))?Z(?![\s\S])/u;
const has = (value, name) => Object.hasOwn(value, name);

function gradeHolds(receipt) {
  const tier = receipt.attestation_tier;
  if (receipt.production_audit_eligible !== (tier === 'licensed_tier1')) return false;
  if (tier === 'public_sandbox') return !has(receipt, 'tenant_id');
  if (!has(receipt, 'tenant_id')) return false;
  if (tier === 'sandbox_key' || tier === 'test_billing_sandbox') return conforms(receipt.tenant_id, managed);
  return tier === 'licensed_tier1' && (conforms(receipt.tenant_id, managed) || conforms(receipt.tenant_id, standalone));
}

function validInstant(value) {
  if (typeof value !== 'string') return false;
  const match = instant.exec(value);
  if (match === null) return false;
  const text = match[1] + '.' + (match[2] ?? '').padEnd(3, '0') + 'Z';
  return new Date(text).toJSON() === text;
}

export function receiptIntegersHold(receipt) {
  return object(receipt) && fields.every(field => has(receipt, field)) &&
    conforms(Object.fromEntries(fields.map(field => [field, receipt[field]])), shape) &&
    verdictRules.every(rule => conforms(receipt, rule));
}

export function calculationHolds(receipt, expected, canonicalize) {
  return object(receipt) && receipt.kind === API && receipt.schema === SCHEMA &&
    ['doc_sha256', ...fields].every(field => has(receipt, field) &&
      canonicalize(receipt[field]) === canonicalize(expected.fields[field]));
}

export function receiptReplays(receipt, helpers) {
  try {
    const { canonicalize, isLowerHex } = helpers;
    if (!object(receipt) || receipt.kind !== API || receipt.schema !== SCHEMA ||
        !envelope.every(field => has(receipt, field)) || !Object.keys(receipt).every(field => allowed.has(field)) ||
        !gradeHolds(receipt) || !validInstant(receipt.observed_at) ||
        !['doc_sha256', 'key_id', 'receipt_sha256'].every(field => isLowerHex(receipt[field], 64)) ||
        !object(receipt.signatures) || Object.keys(receipt.signatures).length !== 2 ||
        !isLowerHex(receipt.signatures.ed25519, 128) || !isLowerHex(receipt.signatures.ml_dsa_65, 6618) ||
        !receiptIntegersHold(receipt) || bytes(JSON.stringify({ receipt })) > MAX_RESPONSE) return false;
    return calculationHolds(receipt, replayRequest(receipt.quote_input, helpers), canonicalize);
  } catch {
    return false;
  }
}

function artifactMatches(receipt, supplied, helpers, field, schema, limit, result) {
  try {
    if (!object(supplied) || Object.keys(supplied).length !== 1 || !has(supplied, field) ||
        !conforms(supplied[field], schema)) return false;
    const { canonicalize, sha256Hex } = helpers;
    const artifact = supplied[field];
    const payload = canonicalize(artifact);
    if (bytes(payload) > limit || sha256Hex(payload) !== receipt[field + '_sha256'] ||
        artifact.margin_tariff_calculation_sha256 !== receipt.margin_tariff_calculation_sha256) return false;
    const expected = replayRequest(receipt.quote_input, helpers);
    return calculationHolds(receipt, expected, canonicalize) && payload === canonicalize(expected[result]);
  } catch {
    return false;
  }
}

export function reportMatches(receipt, supplied, helpers) {
  return artifactMatches(receipt, supplied, helpers, 'margin_tariff_report', reportSchema, MAX_REPORT, 'report');
}

export function scheduleMatches(receipt, supplied, helpers) {
  return artifactMatches(receipt, supplied, helpers, 'repricing_schedule', scheduleSchema, MAX_SCHEDULE, 'schedule');
}
