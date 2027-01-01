import { boundedArray, boundedInteger, isObject } from './obligation-netting-schema.mjs';
import { API, SCHEMA, gradeHolds, receiptProperties, INCOME_ROLES } from './split-settlement-schema.mjs';
import { normalizeRequest } from './split-settlement-input.mjs';
import { carryBoundsHold, replayCalculation } from './split-settlement-replay.mjs';

const envelope = [
  'kind', 'schema', 'doc_sha256', 'observed_at', 'attestation_tier', 'production_audit_eligible',
  'key_id', 'receipt_sha256', 'signatures',
];
const has = Object.hasOwn;

function integersIn(value, schema) {
  if (schema.anyOf) return schema.anyOf.some(branch => integersIn(value, branch));
  if (schema.type === 'null') return value === null;
  if (schema.type === 'integer') return boundedInteger(value, schema.minimum, schema.maximum);
  if (schema.type === 'object') {
    return isObject(value) && Object.entries(schema.properties).every(([key, spec]) => integersIn(value[key], spec));
  }
  if (schema.type === 'array') {
    if (!boundedArray(value, schema.minItems, schema.maxItems)) return false;
    for (let i = 0; i < value.length; i++) if (!has(value, i) || !integersIn(value[i], schema.items)) return false;
  }
  return true;
}

const calculationShape = { type: 'object', properties: receiptProperties };

export function receiptIntegersHold(receipt) {
  return integersIn(receipt, calculationShape) && carryBoundsHold(receipt);
}

function sameValue(actual, expected) {
  if (Array.isArray(expected)) {
    return Array.isArray(actual) && Object.keys(actual).length === expected.length && actual.length === expected.length &&
      expected.every((value, i) => has(actual, i) && sameValue(actual[i], value));
  }
  if (isObject(expected)) {
    return isObject(actual) && Object.keys(actual).length === Object.keys(expected).length &&
      Object.entries(expected).every(([key, value]) => has(actual, key) && sameValue(actual[key], value));
  }
  return actual === expected;
}

export function matchesCalculation(receipt, expected) {
  return Object.keys(receipt).every(key => envelope.includes(key) || key === 'tenant_id' || has(expected, key)) &&
    Object.entries(expected).every(([key, value]) => has(receipt, key) && sameValue(receipt[key], value));
}

function evidenceDocument(r) {
  const recipient_rules = r.recipient_rules.map(rule => ({
    rule_id: rule.rule_id,
    recipients: rule.recipients.map(({ withholding_bps, ...payee }) =>
      INCOME_ROLES.includes(payee.role) ? { ...payee, withholding_bps } : payee),
  }));
  const doc = {
    order_id: r.order_id, currency: r.currency, tax_mode: r.tax_mode, remainder_policy: r.remainder_policy,
    lines: r.lines, recipient_rules, custodial_deny_list: r.denied_payee_ids,
  };
  if (r.remainder_policy === 'carry_remainder') doc.carry_remainders_in = r.carry_remainders_in;
  if (r.prior_refunds_minor !== null) {
    doc.prior_refunds_minor = r.prior_refunds_minor;
    doc.requested_refund_minor = r.requested_refund_minor;
  }
  return doc;
}

export function receiptReplays(receipt, helpers) {
  try {
    const { isLowerHex, isPlainObject } = helpers;
    if (!isPlainObject(receipt) || !envelope.every(key => has(receipt, key)) || receipt.kind !== API ||
        receipt.schema !== SCHEMA || !isLowerHex(receipt.doc_sha256, 64) || !isLowerHex(receipt.key_id, 64) ||
        !isLowerHex(receipt.receipt_sha256, 64) || !gradeHolds(receipt) ||
        typeof receipt.observed_at !== 'string' || !receiptIntegersHold(receipt)) return false;
    // The enclosing verifier checks the timestamp against the signing key window.
    const { signatures } = receipt;
    if (!isPlainObject(signatures) || Object.keys(signatures).length !== 2 ||
        !has(signatures, 'ed25519') || !has(signatures, 'ml_dsa_65') ||
        !isLowerHex(signatures.ed25519, 128) || !isLowerHex(signatures.ml_dsa_65, 6618)) return false;
    return matchesCalculation(receipt, replayCalculation(normalizeRequest(evidenceDocument(receipt)), helpers));
  } catch {
    return false;
  }
}
