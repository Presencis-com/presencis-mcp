import {
	API, auditSchema, bytes, decisionSchema, digest, MAX_RESPONSE, MAX_UNSIGNED, observed, pattern, pick,
	receiptAllOf, receiptProperties, record, SCHEMA, signature,
} from './payee-fraud-gate-schema.mjs';
import {domainFields, hasher, validShape} from './payee-fraud-gate-input.mjs';
import {replayReceipt} from './payee-fraud-gate-replay.mjs';

const fields = {
	...receiptProperties, kind: {const: API}, schema: {const: SCHEMA},
	doc_sha256: digest, key_id: digest, receipt_sha256: digest, observed_at: observed,
	attestation_tier: true, production_audit_eligible: true,
	signatures: record({ed25519: signature, ml_dsa_65: pattern('[a-f0-9]{6618}')}),
};
const receiptShape = {...record(fields), properties: {...fields, tenant_id: true}, allOf: receiptAllOf};
const domainShape = record(receiptProperties);
export const receiptIntegersHold = receipt => validShape(pick(receipt, domainFields), domainShape);

function observedHolds(value) {
	const [base, fraction = ''] = value.slice(0, -1).split('.');
	return value >= '0001' && new Date(value).toISOString() === base + '.' + fraction.padEnd(3, '0') + 'Z';
}

export function matchesExpectedReceipt(receipt, expected, {canonicalize}) {
	return Object.entries(expected.body).every(([field, value]) =>
		Object.hasOwn(receipt, field) && canonicalize(receipt[field]) === canonicalize(value));
}

export function receiptReplays(receipt, helpers) {
	try {
		if(!validShape(receipt, receiptShape) || !observedHolds(receipt.observed_at)) return false;
		const expected = replayReceipt(receipt, helpers);
		const {signatures, receipt_sha256, key_id, ...unsigned} = receipt;
		const size = receipt => bytes(helpers.canonicalize({receipt,
			payee_fraud_gate_decision: expected.decision, vendor_change_audit: expected.audit}));
		return matchesExpectedReceipt(receipt, expected, helpers) && size(receipt) <= MAX_RESPONSE && size(unsigned) <= MAX_UNSIGNED;
	} catch {
		return false;
	}
}

function matchesArtifact(receipt, artifacts, helpers, field, shape, result) {
	try {
		const artifact = artifacts[field];
		if(Object.keys(artifacts).length !== 1 || !validShape(artifact, shape)) return false;
		const expected = replayReceipt(receipt, helpers);
		return receipt[field + '_sha256'] === hasher(helpers)(artifact) &&
			helpers.canonicalize(artifact) === helpers.canonicalize(expected[result]);
	} catch {
		return false;
	}
}
export const decisionMatches = (receipt, artifacts, helpers) =>
	matchesArtifact(receipt, artifacts, helpers, 'payee_fraud_gate_decision', decisionSchema, 'decision');
export const auditMatches = (receipt, artifacts, helpers) =>
	artifacts.vendor_change_audit?.payee_fraud_gate_decision_sha256 === receipt.payee_fraud_gate_decision_sha256 &&
	matchesArtifact(receipt, artifacts, helpers, 'vendor_change_audit', auditSchema, 'audit');
