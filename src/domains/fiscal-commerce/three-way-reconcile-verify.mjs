import {
  API, SCHEMA, evidenceFrom, gradeHolds, MAX_RESPONSE, receiptProperties, record, select,
} from './three-way-reconcile-schema.mjs';
import { conforms } from './three-way-reconcile-input.mjs';
import { replayRequest } from './three-way-reconcile-replay.mjs';

const envelope = [
  'kind', 'schema', 'doc_sha256', 'observed_at', 'attestation_tier', 'production_audit_eligible',
  'key_id', 'receipt_sha256', 'signatures',
];
const properties = Object.keys(receiptProperties);
const allowed = new Set([...envelope, ...properties, 'tenant_id']);
const resultShape = record(receiptProperties);

export function receiptIntegersHold(receipt) {
  return conforms(select(receipt, properties), resultShape);
}

function instantHolds(text) {
  if (typeof text !== 'string' || text.startsWith('0000')) return false;
  const match = /^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,3}))?Z$/u.exec(text);
  if (match?.[0] !== text) return false;
  const normalized = match[1] + '.' + (match[2] ?? '').padEnd(3, '0') + 'Z';
  const ms = Date.parse(normalized);
  return Number.isFinite(ms) && new Date(ms).toISOString() === normalized;
}

export function matchesCalculation(receipt, expected, canonicalize) {
  return Object.keys(expected).length === properties.length &&
    properties.every(key => Object.hasOwn(receipt, key) && canonicalize(receipt[key]) === canonicalize(expected[key]));
}

export function receiptReplays(receipt, helpers) {
  const { isLowerHex, isPlainObject, canonicalize, sha256Hex } = helpers;
  try {
    if (!isPlainObject(receipt) || receipt.kind !== API || receipt.schema !== SCHEMA ||
        !envelope.every(key => Object.hasOwn(receipt, key)) || !Object.keys(receipt).every(key => allowed.has(key)) ||
        !gradeHolds(receipt) || !instantHolds(receipt.observed_at) ||
        !['doc_sha256', 'key_id', 'receipt_sha256'].every(key => isLowerHex(receipt[key], 64)) ||
        !isPlainObject(receipt.signatures) || Object.keys(receipt.signatures).length !== 2 ||
        !isLowerHex(receipt.signatures.ed25519, 128) || !isLowerHex(receipt.signatures.ml_dsa_65, 6618) ||
        !receiptIntegersHold(receipt) ||
        new TextEncoder().encode(JSON.stringify({ receipt })).length > MAX_RESPONSE) return false;
    const doc = evidenceFrom(receipt);
    if (sha256Hex(canonicalize(doc)) !== receipt.doc_sha256) return false;
    return matchesCalculation(receipt, replayRequest(doc, helpers), canonicalize);
  } catch {
    return false;
  }
}
