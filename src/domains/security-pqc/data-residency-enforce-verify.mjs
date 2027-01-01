import {
  decisionField, routingField, decisionDigest, routingDigest, decisionSchema, routingSchema,
  limits, managedPattern, matchesSchema, plain, receiptBodySchema, standalonePattern,
} from './data-residency-enforce-schema.mjs';
import { bytes } from './data-residency-enforce-interpret.mjs';
import { digest, replayResidency } from './data-residency-enforce-replay.mjs';

const domainKeys = receiptBodySchema.required;
const domainBody = receipt => Object.fromEntries(domainKeys.map(key => [key, receipt[key]]));
const coreKeys = ['observed_at', 'attestation_tier', 'production_audit_eligible', 'key_id', 'receipt_sha256', 'signatures'];
const managed = new RegExp(managedPattern), standalone = new RegExp(standalonePattern);
const observed = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z(?![\s\S])/;
const lowercase = /^[a-f0-9]+(?![\s\S])/;

function hex(value, length) {
  return typeof value === 'string' && value.length === length && lowercase.test(value);
}

function hasExactly(value, keys) {
  return plain(value) && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}

function gradeHolds(receipt) {
  const { attestation_tier, production_audit_eligible, tenant_id } = receipt;
  if (attestation_tier === 'public_sandbox') {
    return production_audit_eligible === false && !Object.hasOwn(receipt, 'tenant_id');
  }
  if (typeof tenant_id !== 'string') return false;
  if (attestation_tier === 'licensed_tier1') {
    return production_audit_eligible === true && (managed.test(tenant_id) || standalone.test(tenant_id));
  }
  return ['sandbox_key', 'test_billing_sandbox'].includes(attestation_tier) &&
    production_audit_eligible === false && managed.test(tenant_id);
}

export function residencyIntegersHold(receipt) {
  try {
    // This also checks containers for the designated integers, including replay references and objective sequences.
    return plain(receipt) && matchesSchema(domainBody(receipt), receiptBodySchema);
  } catch {
    return false;
  }
}

function receiptShape(receipt) {
  if (!plain(receipt)) return false;
  const keys = [...domainKeys, ...coreKeys];
  if (Object.hasOwn(receipt, 'tenant_id')) keys.push('tenant_id');
  if (!hasExactly(receipt, keys) || !gradeHolds(receipt)) return false;
  const { observed_at, key_id, receipt_sha256, signatures } = receipt;
  if (typeof observed_at !== 'string' || !observed.test(observed_at)) return false;
  const time = new Date(observed_at);
  return Number.isSafeInteger(time.getTime()) && time.toISOString() === observed_at && hex(key_id, 64) &&
    hex(receipt_sha256, 64) && hasExactly(signatures, ['ed25519', 'ml_dsa_65']) &&
    hex(signatures.ed25519, 128) && hex(signatures.ml_dsa_65, 6618) && residencyIntegersHold(receipt);
}

// Signature authenticity and key custody are checked by the common verifier.
function matchesResidencyCalculation(receipt, expected, helpers) {
  const { canonicalize } = helpers;
  return canonicalize(domainBody(receipt)) === canonicalize(expected.body) &&
    bytes(canonicalize(receipt)) <= limits.receipt &&
    bytes(canonicalize({ receipt, ...expected.artifacts })) <= limits.response;
}

export function residencyReceiptReplays(receipt, helpers) {
  try {
    return receiptShape(receipt) &&
      receipt.doc_sha256 === digest(receipt.replay_input, helpers) &&
      matchesResidencyCalculation(receipt, replayResidency(receipt.replay_input, helpers), helpers);
  } catch {
    return false;
  }
}

function matchesArtifact(receipt, artifacts, helpers, field, digestField, schema, maximum) {
  try {
    if (!receiptShape(receipt) || !hasExactly(artifacts, [field])) return false;
    const artifact = artifacts[field];
    if (!matchesSchema(artifact, schema) || bytes(helpers.canonicalize(artifact)) > maximum ||
        digest(artifact, helpers) !== receipt[digestField]) return false;
    const expected = replayResidency(receipt.replay_input, helpers);
    return matchesResidencyCalculation(receipt, expected, helpers) &&
      helpers.canonicalize(artifact) === helpers.canonicalize(expected.artifacts[field]);
  } catch {
    return false;
  }
}

export function matchesResidencyDecision(receipt, artifacts, helpers) {
  return matchesArtifact(receipt, artifacts, helpers, decisionField, decisionDigest, decisionSchema, limits.decision);
}

export function matchesSovereignRoutingPlan(receipt, artifacts, helpers) {
  return matchesArtifact(receipt, artifacts, helpers, routingField, routingDigest, routingSchema, limits.routing);
}
