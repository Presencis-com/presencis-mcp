import { bytes, matchesShape } from './excel-model-compile-input.mjs';
import { replay } from './excel-model-compile-replay.mjs';
import { API, auditSchema, compiledSchema, keyedTiers, managed, MAX_RESPONSE, receiptProperties, SCHEMA, standalone } from './excel-model-compile-schema.mjs';

const envelope = ['observed_at', 'attestation_tier', 'production_audit_eligible', 'key_id', 'receipt_sha256', 'signatures'];
const business = ['kind', 'schema', 'doc_sha256', ...Object.keys(receiptProperties)];

function gradeHolds(receipt) {
  const { tenant_id, attestation_tier: tier, production_audit_eligible: eligible } = receipt;
  if (eligible !== (tier === 'licensed_tier1')) return false;
  if (tier === 'public_sandbox') return !Object.hasOwn(receipt, 'tenant_id');
  if (matchesShape(tenant_id, managed)) return keyedTiers.includes(tier) || tier === 'licensed_tier1';
  return tier === 'licensed_tier1' && matchesShape(tenant_id, standalone);
}
function validInstant(value) {
  const m = /^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,3}))?Z$/u.exec(value);
  if (!m || m[0] !== value) return false;
  const normalized = m[1] + '.' + (m[2] ?? '').padEnd(3, '0') + 'Z';
  const date = new Date(normalized);
  return !Number.isNaN(date.getTime()) && date.toISOString() === normalized;
}
export function receiptIntegersHold(receipt) {
  return Object.entries(receiptProperties).every(([key, spec]) => matchesShape(receipt[key], spec));
}
export function matchesBusiness(receipt, expected, canonicalize) {
  return business.every(key => Object.hasOwn(receipt, key) && canonicalize(receipt[key]) === canonicalize(expected[key]));
}
export function receiptReplays(receipt, helpers) {
  const { canonicalize, isLowerHex, isPlainObject } = helpers;
  try {
    if (!isPlainObject(receipt) || receipt.kind !== API || receipt.schema !== SCHEMA ||
        !envelope.every(key => Object.hasOwn(receipt, key)) ||
        !Object.keys(receipt).every(key => key === 'tenant_id' || envelope.includes(key) || business.includes(key)) ||
        !gradeHolds(receipt) || !validInstant(receipt.observed_at) || !receiptIntegersHold(receipt) ||
        !['doc_sha256', 'key_id', 'receipt_sha256'].every(key => isLowerHex(receipt[key], 64)) ||
        !isPlainObject(receipt.signatures) || Object.keys(receipt.signatures).length !== 2 ||
        !isLowerHex(receipt.signatures.ed25519, 128) || !isLowerHex(receipt.signatures.ml_dsa_65, 6618)) return false;
    const expected = replay(receipt.source, helpers);
    return matchesBusiness(receipt, expected.receipt, canonicalize) &&
      bytes(canonicalize({ ...expected, receipt })) <= MAX_RESPONSE;
  } catch {
    return false;
  }
}

function artifactMatches(field, schema, receipt, artifacts, helpers) {
  try {
    const data = artifacts[field];
    if (!matchesShape(data, schema)) return false;
    const { canonicalize, sha256Hex } = helpers;
    const serialized = canonicalize(data);
    if (sha256Hex(serialized) !== receipt[field + '_sha256']) return false;
    const expected = replay(receipt.source, helpers);
    return matchesBusiness(receipt, expected.receipt, canonicalize) && serialized === canonicalize(expected[field]);
  } catch {
    return false;
  }
}
export const compiledMatches = (receipt, artifacts, helpers) =>
  artifactMatches('compiled_model', compiledSchema, receipt, artifacts, helpers);
export const auditMatches = (receipt, artifacts, helpers) =>
  artifactMatches('model_audit', auditSchema, receipt, artifacts, helpers);
