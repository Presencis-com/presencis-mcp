import {
  ACTIONS, ACTIONS_DIGEST, evidencePackSchema, gapActionsSchema, integerFields, limits, PACK, PACK_DIGEST, receiptSchema,
} from './compliance-evidence-schema.mjs';
import { reconstructComplianceEvidence } from './compliance-evidence-reconstruct.mjs';
import { bytes, matchesSchema } from './compliance-evidence-validate.mjs';

const signedFields = new Set(['key_id', 'receipt_sha256', 'signatures']);
const lifecycleFields = new Set(['attestation_tier', 'production_audit_eligible', 'observed_at', 'tenant_id']);
const managed = /^dev_[A-Za-z0-9_.-]{1,120}(?![\s\S])/u;
const standalone = /^[A-Za-z0-9_.-]{1,128}(?![\s\S])/u;
const reserved = /^(?:pub[_:]|dev_)/u;

function validGrade(receipt) {
  const { attestation_tier: tier, production_audit_eligible: eligible, tenant_id: tenant } = receipt;
  if (tier === 'public_sandbox') return eligible === false && !Object.hasOwn(receipt, 'tenant_id');
  if (typeof tenant !== 'string') return false;
  if (tier === 'licensed_tier1') return eligible === true && (managed.test(tenant) || (standalone.test(tenant) && !reserved.test(tenant)));
  return (tier === 'sandbox_key' || tier === 'test_billing_sandbox') && eligible === false && managed.test(tenant);
}

export function validComplianceIntegers(receipt, { canonicalize }) {
  try {
    const fields = Object.fromEntries(integerFields.required.map(key => [key, receipt[key]]));
    return matchesSchema(fields, integerFields, canonicalize);
  } catch {
    return false;
  }
}

export function matchesComplianceBody(receipt, calculated, canonicalize) {
  const actual = Object.fromEntries(Object.entries(receipt).filter(([key]) => !signedFields.has(key) && !lifecycleFields.has(key)));
  return canonicalize(actual) === canonicalize(calculated);
}

function verifiedReplay(receipt, helpers) {
  const { canonicalize } = helpers;
  if (!matchesSchema(receipt, receiptSchema, canonicalize) || !validGrade(receipt)) return null;
  const expected = reconstructComplianceEvidence(receipt.replay_input, receipt.observed_at, helpers);
  if (!matchesComplianceBody(receipt, expected.body, canonicalize)) return null;
  const unsigned = Object.fromEntries(Object.entries(receipt).filter(([key]) => !signedFields.has(key)));
  if (bytes(canonicalize({ receipt: unsigned, ...expected.artifacts })) > limits.unsigned ||
      bytes(canonicalize({ receipt, ...expected.artifacts })) > limits.signed) return null;
  return expected;
}

export function validComplianceReplay(receipt, helpers) {
  try {
    return verifiedReplay(receipt, helpers) !== null;
  } catch {
    return false;
  }
}

function matchesArtifact(receipt, artifacts, field, commitment, schema, helpers) {
  try {
    const expected = verifiedReplay(receipt, helpers);
    if (!expected || artifacts === null || Object.keys(artifacts).length !== 1 || !Object.hasOwn(artifacts, field)) return false;
    const actual = artifacts[field];
    if (!matchesSchema(actual, schema, helpers.canonicalize)) return false;
    const content = helpers.canonicalize(actual);
    return helpers.sha256Hex(content) === receipt[commitment] && content === helpers.canonicalize(expected.artifacts[field]);
  } catch {
    return false;
  }
}

export function matchesComplianceEvidencePack(receipt, artifacts, helpers) {
  return matchesArtifact(receipt, artifacts, PACK, PACK_DIGEST, evidencePackSchema, helpers);
}

export function matchesComplianceGapActions(receipt, artifacts, helpers) {
  return matchesArtifact(receipt, artifacts, ACTIONS, ACTIONS_DIGEST, gapActionsSchema, helpers);
}
