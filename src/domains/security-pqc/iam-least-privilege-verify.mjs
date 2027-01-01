import { API, SCHEMA, bytes, gradeHolds, has, limits, matches, patched, plain,
  receiptProperties, record } from './iam-least-privilege-schema.mjs';
import { digestOf, replay, replaysPatch } from './iam-least-privilege-patch.mjs';

const owned = Object.keys(receiptProperties);
const signed = ['kind', 'schema', 'doc_sha256', 'observed_at', 'attestation_tier', 'production_audit_eligible',
  'key_id', 'receipt_sha256', 'signatures'];
const pluginSchema = record(receiptProperties);
const integerFields = owned.filter(field => receiptProperties[field].type === 'integer' ||
  receiptProperties[field].anyOf?.some(choice => choice.type === 'integer'));
const integers = record(Object.fromEntries([...integerFields, 'conflict'].map(field => [field, receiptProperties[field]])));
const select = (document, fields) => Object.fromEntries(fields.filter(key => has(document, key)).map(key => [key, document[key]]));

export function receiptIntegersHold(receipt, { canonicalize }) {
  return plain(receipt) && matches(select(receipt, [...integerFields, 'conflict']), integers, canonicalize);
}

export function matchesCalculation(receipt, expected, { canonicalize }) {
  return receipt.doc_sha256 === expected.doc_sha256 &&
    canonicalize(select(receipt, owned)) === canonicalize(expected.body);
}

function receiptShape(receipt, helpers) {
  const { canonicalize, isLowerHex } = helpers;
  if (!plain(receipt) || !signed.every(key => has(receipt, key)) ||
    Object.keys(receipt).some(key => key !== 'tenant_id' && !signed.includes(key) && !has(receiptProperties, key))) return false;
  const { signatures } = receipt;
  return receipt.kind === API && receipt.schema === SCHEMA && gradeHolds(receipt) &&
    typeof receipt.observed_at === 'string' && Number.isFinite(Date.parse(receipt.observed_at)) &&
    isLowerHex(receipt.doc_sha256, 64) && isLowerHex(receipt.key_id, 64) && isLowerHex(receipt.receipt_sha256, 64) &&
    plain(signatures) && Object.keys(signatures).length === 2 && has(signatures, 'ed25519') && has(signatures, 'ml_dsa_65') &&
    isLowerHex(signatures.ed25519, 128) && isLowerHex(signatures.ml_dsa_65, 6618) &&
    receiptIntegersHold(receipt, helpers) && matches(select(receipt, owned), pluginSchema, canonicalize);
}

export function receiptReplays(receipt, helpers) {
  try {
    if (!receiptShape(receipt, helpers) || digestOf(receipt.replay_input, helpers) !== receipt.doc_sha256) return false;
    const result = replay(receipt.replay_input, helpers);
    const unsigned = Object.fromEntries(Object.entries(receipt).filter(([key]) => !['key_id', 'receipt_sha256', 'signatures'].includes(key)));
    return bytes(helpers.canonicalize({ receipt: unsigned, ...(result.bundle && { patch_bundle: result.bundle }) })) <= limits.response &&
      matchesCalculation(receipt, result, helpers);
  } catch {
    return false;
  }
}

export function matchesPatchBundle(receipt, artifacts, helpers) {
  try {
    if (!plain(artifacts) || Object.keys(artifacts).length !== 1 || !has(artifacts, 'patch_bundle') ||
        !receiptShape(receipt, helpers) || receipt.verdict !== patched) return false;
    const result = replay(receipt.replay_input, helpers);
    const bundle = artifacts.patch_bundle;
    return result.bundle !== null && matchesCalculation(receipt, result, helpers) &&
      replaysPatch(result.model, result.repair, bundle, receipt.isolation_certificate, helpers) &&
      digestOf(bundle, helpers) === receipt.patch_bundle_sha256 &&
      helpers.canonicalize(bundle) === helpers.canonicalize(result.bundle);
  } catch {
    return false;
  }
}
