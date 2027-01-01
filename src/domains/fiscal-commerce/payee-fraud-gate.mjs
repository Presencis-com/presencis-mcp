import {
	API, auditSchema, decisionSchema, documentSchema, FIXED_FALSE_FIELDS, HELP, HONESTY, INVALID, MAX_RESPONSE, PATH, SCHEMA,
} from './payee-fraud-gate-schema.mjs';
import {bindPayeeFraudGate} from './payee-fraud-gate-bind.mjs';
import {auditMatches, decisionMatches, receiptIntegersHold, receiptReplays} from './payee-fraud-gate-verify.mjs';

const label = 'Vendor payment fraud gate';
export const payeeFraudGate = {
	type: 'stateless', api: API, units: 4,
	catalog: {name: label, domain: 'fiscal-commerce', note: HELP, limit: 'Up to 8 payments, 8 vendors and 32 historical payments'},
	release: {keywords: ['payee-fraud-gate'], scopeNote: HONESTY, capabilityDomain: 'fiscal-commerce'},
	operations: [{
		path: PATH, kind: API, schema: SCHEMA, method: 'gatePayeeFraud', tool: 'gate_payee_fraud', command: 'gate-payee-fraud', label,
		parse: {exactNumbers: true, exactIntCode: INVALID, responseExactNumbers: true},
		maxResponseBytes: MAX_RESPONSE, documentSchema, documentDescription: documentSchema.description, toolDescription: HELP + ' ' + HONESTY,
		echoes: ['entity_id', 'batch_id', 'as_of_utc', 'policy_sha256', 'master_sha256'], bind: bindPayeeFraudGate,
		verifier: {
			graded: true, alwaysFalse: FIXED_FALSE_FIELDS,
			integers: [{ description: 'Use exact bounded counts and amounts', holds: receiptIntegersHold}],
			invariants: [{ description: 'Reproduce the payment controls and release decision', holds: receiptReplays}],
			artifacts: [
				{ fields: {payee_fraud_gate_decision: decisionSchema}, digestField: 'payee_fraud_gate_decision_sha256',
					due: () => true, matches: decisionMatches, alwaysFalse: FIXED_FALSE_FIELDS},
				{ fields: {vendor_change_audit: auditSchema}, digestField: 'vendor_change_audit_sha256',
					due: () => true, matches: auditMatches, alwaysFalse: FIXED_FALSE_FIELDS},
			],
		},
		cli: {help: HELP},
		release: {exampleFile: 'payee-fraud-gate.json', boundary: HONESTY, fixedStatements: FIXED_FALSE_FIELDS},
	}],
};
