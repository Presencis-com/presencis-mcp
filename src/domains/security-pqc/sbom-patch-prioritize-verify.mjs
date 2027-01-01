import {
  API, SCHEMA, bytes, countProperties, digest, documentSchema, limits, plain, receiptProperties, record,
} from './sbom-patch-prioritize-schema.mjs';
import { conforms } from './sbom-patch-prioritize-replay.mjs';
import { reconstruction } from './sbom-patch-prioritize-artifacts.mjs';

const integers = { ...countProperties, optimality_certificate: receiptProperties.optimality_certificate };
const receiptBody = record({ ...receiptProperties, kind: { const: API }, schema: { const: SCHEMA }, doc_sha256: digest });
const required = 'observed_at attestation_tier production_audit_eligible key_id receipt_sha256 signatures'.split(' ');
const hex = length => ({ ...digest, pattern: '^[a-f0-9]+(?![\\s\\S])', minLength: length, maxLength: length });
const signaturesSchema = record({ ed25519: hex(128), ml_dsa_65: hex(6618) });

export function receiptIntegersHold(receipt) {
  try {
    return plain(receipt) && Object.entries(integers).every(([key, schema]) => Object.hasOwn(receipt, key) && conforms(receipt[key], schema)) &&
      conforms(receipt.replay_input, documentSchema);
  } catch {
    return false;
  }
}

function grade(receipt) {
  const { attestation_tier: tier, production_audit_eligible, tenant_id } = receipt;
  const licensed = tier === 'licensed_tier1';
  if (production_audit_eligible !== licensed) return false;
  if (tier === 'public_sandbox') return !Object.hasOwn(receipt, 'tenant_id');
  if (!Object.hasOwn(receipt, 'tenant_id') || typeof tenant_id !== 'string') return false;
  const managed = /^dev_[A-Za-z0-9_.-]{1,120}(?![\s\S])/u.test(tenant_id);
  return licensed ? managed || /^(?!(?:pub[_:]|dev_))[A-Za-z0-9_.-]{1,128}(?![\s\S])/u.test(tenant_id) :
    managed && (tier === 'sandbox_key' || tier === 'test_billing_sandbox');
}

function validTimestamp(value) {
  if (typeof value !== 'string' || value.length > 35 ||
    !/^\d{4}-\d\d-\d\d[Tt](?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:[Zz]|[+-](?:[01]\d|2[0-3]):[0-5]\d)(?![\s\S])/u.test(value)) return false;
  const day = value.slice(0, 10);
  return new Date(day).toJSON()?.slice(0, 10) === day;
}

function validEnvelope(receipt) {
  return plain(receipt) && required.every(key => Object.hasOwn(receipt, key)) && grade(receipt) &&
    validTimestamp(receipt.observed_at) && conforms(receipt.key_id, digest) && conforms(receipt.receipt_sha256, digest) &&
    conforms(receipt.signatures, signaturesSchema);
}

function replay(receipt, helpers) {
  if (!validEnvelope(receipt)) return null;
  const { canonicalize } = helpers;
  const { key_id, receipt_sha256, signatures, ...unsigned } = receipt;
  const { observed_at, attestation_tier, production_audit_eligible, tenant_id, ...actual } = unsigned;
  if (!conforms(actual, receiptBody)) return null;
  const { body, artifacts } = reconstruction(actual.replay_input, helpers);
  return canonicalize(actual) === canonicalize(body) &&
    bytes(canonicalize({ receipt: unsigned, ...artifacts })) <= limits.unsigned &&
    bytes(canonicalize({ receipt, ...artifacts })) <= limits.signed ? artifacts : null;
}

export function receiptReplays(receipt, helpers) {
  try {
    return replay(receipt, helpers) !== null;
  } catch {
    return false;
  }
}

function matchesArtifact(receipt, artifacts, helpers, field) {
  try {
    if (!plain(artifacts) || Object.keys(artifacts).length !== 1 || !Object.hasOwn(artifacts, field)) return false;
    const expected = replay(receipt, helpers);
    if (!expected) return false;
    const supplied = helpers.canonicalize(artifacts[field]);
    return supplied === helpers.canonicalize(expected[field]) &&
      helpers.sha256Hex(supplied) === receipt[field + '_sha256'];
  } catch {
    return false;
  }
}

export const matchesTriageBundle = (receipt, artifacts, helpers) =>
  matchesArtifact(receipt, artifacts, helpers, 'vex_triage_bundle');
export const matchesPatchPlan = (receipt, artifacts, helpers) =>
  matchesArtifact(receipt, artifacts, helpers, 'sbom_patch_plan');
