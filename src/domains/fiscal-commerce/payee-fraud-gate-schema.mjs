import {SUPPORTED_CURRENCIES} from './obligation-netting-schema.mjs';
export const API = 'payee_fraud_gate';
export const PATH = '/v1/finance/payee-fraud-gate';
export const SCHEMA = 'presencis-payee-fraud-gate-v1';
export const DECISION = 'presencis-payee-fraud-gate-decision-v1';
export const AUDIT = 'presencis-vendor-change-audit-v1';
export const HELP = 'Check vendor payment instructions against pinned records, cooling periods and approval policy.';
export const HONESTY = 'This decision uses only the vendor records, payment instructions, payment history, policy, approvals and callback evidence supplied by the caller. It checks account formats, specified checksums, identity similarities and the stated controls. It does not establish account ownership, account existence, the completeness of payment history or the truth of a callback. It does not query banks or external sanctions lists. Structured approvals are caller assertions. Signed approvals are checked against the supplied policy keys. The release manifest is a proposal. No payment is initiated and no funds are held.';
export const flags = Object.freeze({
	payment_initiated: false, funds_custodied: false, bank_ownership_verified: false,
	external_sanctions_checked: false, callback_performed_by_service: false,
});
export const INVALID = 'invalid_payee_fraud_gate_request';
export const MAX_REQUEST = 24576;
export const MAX_UNSIGNED = 180224;
export const MAX_RESPONSE = MAX_UNSIGNED + 16384;
export const record = properties => ({type: 'object', properties, required: Object.keys(properties), additionalProperties: false});
const list = (items, minItems, maxItems) => ({type: 'array', items, minItems, maxItems});
const ids = (maxItems, minItems = 0) => ({...list(id, minItems, maxItems), uniqueItems: true});
const text = maxLength => ({type: 'string', minLength: 1, maxLength});
export const pattern = source => ({type: 'string', pattern: '^' + source + '(?![\\s\\S])'});
const integer = (minimum, maximum) => ({type: 'integer', minimum, maximum});
const choice = values => ({enum: values});
const fixed = value => ({const: value});
const nil = {type: 'null'};
const nullable = schema => ({oneOf: [nil, schema]});
const keyed = (keys, value) => Object.fromEntries(keys.map(key => [key, value]));
export const pick = (row, keys) => Object.fromEntries(keys.map(key => [key, row[key]]));
const id = pattern('[a-z][a-z0-9_-]{0,23}');
export const digest = pattern('[a-f0-9]{64}');
const amount = pattern('[1-9][0-9]{0,17}');
const derived = pattern('(?:0|[1-9][0-9]{0,19})');
const currency = choice(SUPPORTED_CURRENCIES);
const country = pattern('[A-Z]{2}');
const utc = '[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}';
const instant = {...pattern(utc + 'Z'), format: 'date-time'};
export const observed = pattern(utc + '(?:\\.[0-9]{1,3})?Z');
const phone = pattern('\\+[1-9][0-9]{7,14}');
const key = pattern('04[a-f0-9]{128}');
export const signature = pattern('[a-f0-9]{128}');
const rails = ['iban', 'sepa', 'swift', 'uk_fps', 'us_ach'];
const modes = ['structured', 'signed_p256'];
const statuses = ['invalid', 'unknown_vendor', 'current_verified', 'pending_verified',
	'pending_unverified', 'first_seen', 'unregistered_change'];
const verifiedStatuses = statuses.slice(2, 4);
export const actions = {
	release_approved: 'review_release_manifest',
	quarantine_cooling_period: 'verify_coordinates_and_recheck',
	require_dual_approval: 'complete_required_controls',
	blocked_impersonation_fraud: 'investigate_and_revalidate',
};
export const verdicts = Object.keys(actions);
export const buckets = ['approved', 'quarantined', 'approval_required', 'blocked'];
const batchVerdicts = ['all_approved', 'partial_release', 'none_approved'];
const bankSchema = {oneOf: [
	record({rail: choice(rails.slice(0, 3)), country, iban: text(42), bic: nullable(text(11))}),
	{ ...record({rail: fixed('uk_fps'), country, sort_code: text(12), account_number: text(16)}),
		description: 'structural_format_only'},
	record({rail: fixed('us_ach'), country, routing_number: text(12), account_number: text(20)}),
]};
const allowedCurrencies = {...list(currency, 1, 8), uniqueItems: true};
const timeline = {first_seen_utc: instant, verified_at_utc: nullable(instant)};
const bankRecord = nullable(record({bank: bankSchema, ...timeline}));
const names = keyed(['legal_name', 'beneficiary_name'], text(64));
const vendorSchema = record({
	vendor_id: id, ...names, sender_domain: text(96),
	callback_phone: phone, contact_pinned_at_utc: instant, allowed_currencies: allowedCurrencies,
	current: bankRecord, pending: bankRecord,
});
export const paymentTerms = {payment_id: id, vendor_id: id, currency, amount_minor: amount};
export const historyTerms = {...paymentTerms, paid_at_utc: instant};
const paymentSchema = record({
	...paymentTerms, initiator_id: id, ...names,
	invoice_sender_domain: text(96), bank: bankSchema,
});
const callbackTerms = {
	callback_id: id, payment_id: id, agent_id: id, channel: fixed('voice'), subject_sha256: digest,
	outcome: choice(['confirmed', 'denied', 'unreachable']), completed_at_utc: instant, expires_at_utc: instant,
};
const approvalEvidence = {
	policy: record({
		policy_id: id, cooling_seconds: integer(86400, 2592000), lookback_seconds: integer(1, 2592000),
		max_evidence_age_seconds: integer(1, 86400),
		thresholds: list(record({currency, high_value_minor: amount}), 1, 8),
		approval_mode: choice(modes),
		approvers: list(record({actor_id: id, public_key_hex: nullable(key)}), 2, 4),
		callback_agents: ids(4, 1),
	}),
	approvals: list(record({
		approval_id: id, approver_id: id, payment_ids: ids(8, 1),
		subject_sha256: digest, decision: choice(['approve', 'reject']), issued_at_utc: instant,
		expires_at_utc: instant, signature_hex: nullable(signature),
	}), 0, 4),
};
const constrain = properties => ({properties});
const approvalModes = modes.map(mode => {
	const signed = mode === 'signed_p256';
	return constrain({
		policy: constrain({approval_mode: fixed(mode), approvers: {items: constrain({public_key_hex: signed ? key : nil}) }}),
		approvals: {items: constrain({signature_hex: signed ? signature : nil})},
	});
});
const modeRecord = properties => ({...record(properties), oneOf: approvalModes});
export const header = {entity_id: id, batch_id: id, as_of_utc: instant, policy_sha256: digest, master_sha256: digest};
export const input = {
	...modeRecord({
		...header, history_from_utc: instant, policy: approvalEvidence.policy, vendors: list(vendorSchema, 1, 8),
		payments: list(paymentSchema, 1, 8), history: list(record({...historyTerms, bank: bankSchema}), 0, 32),
		callbacks: list(record({...callbackTerms, dialed_phone: phone}), 0, 8), approvals: approvalEvidence.approvals,
	}),
	description: HELP,
};
const railRules = [
	'IBAN_FORMAT', 'IBAN_COUNTRY_LENGTH', 'IBAN_CHECKSUM', 'BIC_FORMAT', 'BANK_COUNTRY_MISMATCH',
	'UK_SORT_CODE_FORMAT', 'UK_ACCOUNT_FORMAT', 'ABA_PREFIX_OR_CHECKSUM', 'US_ACCOUNT_FORMAT',
	'RAIL_CURRENCY_MISMATCH', 'SEPA_COUNTRY_CONFLICT', 'VENDOR_CURRENCY_DISALLOWED',
];
const identityRules = [
	'UNKNOWN_VENDOR', 'BIDI_CONTROL', 'INVISIBLE_OR_CONTROL', 'MIXED_SCRIPT', 'UNSUPPORTED_IDENTITY_TEXT',
	'IDENTITY_EXPANSION_LIMIT', 'CONFUSABLE_NAME', 'LEGAL_NAME_MISMATCH', 'BENEFICIARY_NAME_MISMATCH',
	'SENDER_DOMAIN_MISMATCH', 'LOOKALIKE_DOMAIN', 'BRAND_IMPERSONATION', 'CROSS_VENDOR_NAME_COLLISION',
	'CROSS_VENDOR_DOMAIN_COLLISION', 'CROSS_VENDOR_ACCOUNT_COLLISION',
];
const controlRules = [
	'BANK_DETAILS_CHANGED', 'FIRST_SEEN_COORDINATES', 'UNVERIFIED_COORDINATES', 'COOLING_PERIOD_ACTIVE',
	'HIGH_VALUE_PAYMENT', 'VENDOR_THRESHOLD_EXCEEDED', 'ACCOUNT_THRESHOLD_EXCEEDED',
	'VENDOR_ACCOUNT_THRESHOLD_EXCEEDED', 'SPLIT_VENDOR_EXPOSURE', 'SPLIT_ACCOUNT_EXPOSURE', 'SPLIT_VENDOR_ACCOUNT_EXPOSURE',
];
const evidenceRules = [
	'DUAL_APPROVAL_REQUIRED', 'APPROVAL_EXPIRED', 'APPROVAL_SCOPE_MISMATCH', 'APPROVAL_SIGNATURE_INVALID',
	'APPROVAL_REJECTED', 'SEGREGATION_OF_DUTIES_VIOLATION', 'UNAUTHORIZED_ACTOR', 'CALLBACK_REQUIRED',
	'CALLBACK_EXPIRED', 'CALLBACK_TARGET_MISMATCH', 'CALLBACK_SCOPE_MISMATCH', 'CALLBACK_DENIED',
	'EVIDENCE_TIMELINE_INVALID', 'CALLBACK_CONTACT_NOT_PREEXISTING',
];
const rules = Object.fromEntries([
	['R', railRules, [], 'block'], ['I', identityRules, [], 'block'],
	['C', controlRules, [2, 3, 4], 'control'], ['A', evidenceRules, [1, 2, 8, 9], 'block'],
].flatMap(([prefix, codes, holds, severity]) => codes.map((code, index) => [code, {
	citation: 'payee-fraud-gate-v1/' + prefix + String(index + 1).padStart(2, '0'),
	severity: holds.includes(index + 1) ? 'hold' : severity,
}])));
export const ruleCodes = Object.keys(rules);
const subjects = ['rail', 'vendor', 'name', 'domain', 'account', 'coordinate', 'exposure', 'approval', 'callback'];
const compare = (left, right) => left < right ? -1 : left > right ? 1 : 0;
export const ordered = (rows, field) => [...rows].sort((left, right) => compare(left[field], right[field]));
const findingOrder = (left, right) => compare(left.citation, right.citation) ||
	compare(left.evidence_path, right.evidence_path);
export const finding = (code, subject, evidence_path, related_vendor_ids = []) =>
	({code, ...rules[code], subject, evidence_path, related_vendor_ids});

export function mergeFindings(rows) {
	const byCode = new Map();
	for(const row of [...rows].sort(findingOrder)) {
		const previous = byCode.get(row.code);
		byCode.set(row.code, previous ? { ...previous,
			related_vendor_ids: [...new Set([...previous.related_vendor_ids, ...row.related_vendor_ids])].sort(),
		} : row);
	}
	return [...byCode.values()];
}
export const bytes = value => Buffer.byteLength(value, 'utf8');
const managed = pattern('dev_[A-Za-z0-9_.-]{1,120}');
const standalone = pattern('(?!dev_)(?!pub[_:])[A-Za-z0-9_.-]{1,128}');
export const IBAN_LENGTHS = Object.freeze({
	AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22, BH: 22, BI: 27,
	BR: 29, BY: 28, CH: 21, CR: 22, CY: 28, CZ: 24, DE: 22, DJ: 27, DK: 18, DO: 28,
	EE: 20, EG: 29, ES: 24, FI: 18, FK: 18, FO: 18, FR: 27, GB: 22, GE: 22, GI: 23,
	GL: 18, GR: 27, GT: 28, HN: 28, HR: 21, HU: 28, IE: 22, IL: 23, IQ: 23, IS: 26,
	IT: 27, JO: 30, KW: 30, KZ: 20, LB: 28, LC: 32, LI: 21, LT: 20, LU: 20, LV: 21,
	LY: 25, MC: 27, MD: 24, ME: 22, MK: 19, MN: 20, MR: 27, MT: 31, MU: 30, NI: 28,
	NL: 18, NO: 15, OM: 23, PK: 24, PL: 28, PS: 29, PT: 25, QA: 29, RO: 24, RS: 22,
	RU: 33, SA: 24, SC: 31, SD: 18, SE: 24, SI: 19, SK: 24, SM: 27, SO: 23, ST: 25,
	SV: 28, TL: 23, TN: 24, TR: 26, UA: 29, VA: 22, VG: 24, XK: 20, YE: 30,
});
const name = 'Oak Parts Ltd';
const bank = {rail: 'uk_fps', country: 'GB', sort_code: '123456', account_number: '00123456'};
export const sample = {
	entity_id: 'north', batch_id: 'run_a', as_of_utc: '2026-01-10T12:00:00Z', history_from_utc: '2026-01-09T12:00:00Z',
	policy: {
		policy_id: 'policy_a', cooling_seconds: 86400, lookback_seconds: 86400, max_evidence_age_seconds: 3600,
		thresholds: [{ currency: 'GBP', high_value_minor: '10000'}], approval_mode: 'structured',
		approvers: ['ann', 'ben'].map(actor_id => ({actor_id, public_key_hex: null})), callback_agents: ['cam'],
	},
	policy_sha256: '96abc8ce547f52df0fb98a6e8e174e1d4f34d08e7cd44b52851bd9cde8e802b6',
	vendors: [{
		vendor_id: 'oak', legal_name: name, beneficiary_name: name, sender_domain: 'oakparts.example',
		callback_phone: '+442079460123', contact_pinned_at_utc: '2025-11-01T00:00:00Z', allowed_currencies: ['GBP'],
		current: {bank: {...bank}, first_seen_utc: '2025-12-01T00:00:00Z', verified_at_utc: '2025-12-02T00:00:00Z'},
		pending: null,
	}],
	master_sha256: '72fb519c5d3f101229da2c07ea5cb9ed0dd72fbf9ffc066053c7ef2bf6c68b03',
	payments: [{
		payment_id: 'p_a', vendor_id: 'oak', initiator_id: 'ian', legal_name: name, beneficiary_name: name,
		invoice_sender_domain: 'oakparts.example', currency: 'GBP', amount_minor: '6000', bank: {...bank},
	}],
	history: [], callbacks: [], approvals: [],
};
export const caughtSample = {
	...sample, payments: [{ ...sample.payments[0], invoice_sender_domain: 'oakparts.example.attacker.test'}],
};
const bool = {type: 'boolean'};
const counter = integer(0, 8);
const honesty = {...Object.fromEntries(Object.entries(flags).map(([key, value]) => [key, fixed(value)])),
	honesty_boundary: fixed(HONESTY)};
const keyedRule = code => Object.fromEntries(Object.entries(rules[code]).map(([key, value]) => [key, fixed(value)]));
const findingSchema = codes => ({
	...record({
		code: choice(codes), severity: choice(['block', 'hold', 'control']),
		citation: choice(codes.map(code => rules[code].citation)), subject: choice(subjects),
		evidence_path: {...pattern('(?:/[a-z0-9_]+)+'), maxLength: 96}, related_vendor_ids: ids(8),
	}),
	oneOf: codes.map(code => constrain({code: fixed(code), ...keyedRule(code)})),
});
const projectedBank = nullable(record({coordinate_sha256: digest, account_sha256: digest, ...timeline}));
const coordinates = keyed(['coordinate_sha256', 'account_sha256'], nullable(digest));
const instruction = {...paymentTerms, instruction_sha256: digest, rail: choice(rails)};
export const replaySchema = modeRecord({
	policy: approvalEvidence.policy,
	vendors: list(record({
		vendor_id: id, allowed_currencies: allowedCurrencies, contact_sha256: digest, contact_pinned_at_utc: instant,
		current: projectedBank, pending: projectedBank,
	}), 1, 8),
	payments: list(record({
		...instruction, initiator_id: id, ...coordinates,
		rail_findings: list(findingSchema(ruleCodes.slice(0, 12)), 0, 12),
		identity_findings: list(findingSchema(ruleCodes.slice(12, 27)), 0, 15),
	}), 1, 8),
	history: list(record({...historyTerms, account_sha256: digest}), 0, 32),
	callbacks: list(record({...callbackTerms, dialed_contact_sha256: digest}), 0, 8),
	approvals: approvalEvidence.approvals,
});
const counts = {
	batch_verdict: choice(batchVerdicts), payment_count: integer(1, 8),
	...keyed(buckets.map(bucket => bucket + '_count'), counter),
};
const zeroHeld = keyed(buckets.slice(1).map(bucket => bucket + '_count'), fixed(0));
const batchConstraints = {oneOf: [
	constrain({batch_verdict: fixed('none_approved'), approved_count: fixed(0)}),
	{ ...constrain({batch_verdict: fixed('partial_release'), approved_count: integer(1, 7)}),
		anyOf: Object.keys(zeroHeld).map(key => constrain({[key]: integer(1, 7)}))},
	constrain({batch_verdict: fixed('all_approved'), approved_count: integer(1, 8), ...zeroHeld}),
]};
const deadline = {...observed, minLength: 20, maxLength: 20, format: 'date-time'};
const classification = {
	coordinate_status: choice(statuses), verdict: choice(verdicts), cooling_satisfied: bool,
	eligible_at_utc: nullable(deadline), callback_satisfied: bool, threshold_minor: amount,
};
const eligibility = {oneOf: [
	constrain({coordinate_status: choice(verifiedStatuses), eligible_at_utc: deadline}),
	constrain({
		coordinate_status: choice(statuses.filter(state => !verifiedStatuses.includes(state))),
		eligible_at_utc: nil, cooling_satisfied: fixed(false),
	}),
]};
const paymentResult = {
	...record({
		...instruction, ...coordinates, ...classification, controls_required: bool, valid_approver_ids: ids(4),
		vendor_exposure_minor: derived, account_exposure_minor: nullable(derived), vendor_account_exposure_minor: nullable(derived),
		release_minor: derived, findings: list(findingSchema(ruleCodes), 0, 48), next_action: choice(Object.values(actions)),
	}),
	allOf: [eligibility, {oneOf: verdicts.map(verdict => constrain({
		verdict: fixed(verdict), next_action: fixed(actions[verdict]),
		release_minor: verdict === 'release_approved' ? amount : fixed('0'),
	}))}],
};
const totals = list(record({
	currency, minor_unit_exponent: integer(0, 3), submitted_minor: derived, held_minor: derived,
	...keyed(buckets.map(bucket => bucket + '_minor'), derived),
}), 1, 8);
const findingCodes = {...list(choice(ruleCodes), 0, ruleCodes.length), uniqueItems: true};
const artifactHeader = {doc_sha256: digest, ...header};
export const decisionSchema = {
	...record({
		schema: fixed(DECISION), ...artifactHeader, ...counts, payment_decisions: list(paymentResult, 1, 8),
		exposure_by_currency: totals, release_manifest: list(record({...instruction, coordinate_sha256: digest}), 0, 8),
		...honesty,
	}),
	allOf: [batchConstraints],
};
const windowSchema = record({
	...keyed(['historical_minor', 'batch_minor', 'combined_minor', 'subthreshold_minor'], derived),
	historical_count: integer(0, 32), batch_count: counter, subthreshold_count: integer(0, 40),
});
const change = {
	...record({
		payment_id: id, vendor_id: id, current_coordinate_sha256: nullable(digest), pending_coordinate_sha256: nullable(digest),
		proposed_coordinate_sha256: nullable(digest), proposed_account_sha256: nullable(digest),
		...classification, first_seen_utc: nullable(instant), verified_at_utc: nullable(instant), currency,
		vendor_window: windowSchema, account_window: nullable(windowSchema), vendor_account_window: nullable(windowSchema),
		callback_id: nullable(id), counted_approver_ids: ids(4), rejected_approval_ids: ids(4), finding_codes: findingCodes,
	}),
	allOf: [eligibility],
};
export const auditSchema = record({
	schema: fixed(AUDIT), ...artifactHeader, history_from_utc: instant, payee_fraud_gate_decision_sha256: digest,
	lookback_start_utc: instant, lookback_seconds: integer(1, 2592000), cooling_seconds: integer(86400, 2592000),
	approval_mode: choice(modes), history_coverage_declared: fixed(true), changes: list(change, 1, 8), ...honesty,
});
export const receiptProperties = {
	...header, history_from_utc: instant, ...keyed(['payments_sha256', 'history_sha256', 'callbacks_sha256',
		'approvals_sha256', 'basis_sha256'], digest),
	replay_evidence: replaySchema, ...counts, exposure_by_currency: totals, finding_codes: findingCodes,
	approval_mode: choice(modes), approval_signatures_verified: bool, payee_fraud_gate_decision_sha256: digest,
	vendor_change_audit_sha256: digest, ...honesty,
};
export const receiptAllOf = [
	batchConstraints,
	{ oneOf: modes.map(mode => constrain({
		approval_mode: fixed(mode),
		replay_evidence: constrain({policy: constrain({approval_mode: fixed(mode)})}),
		...(mode === 'structured' && { approval_signatures_verified: fixed(false)}),
	}))},
	{ oneOf: [
		{ properties: {attestation_tier: fixed('public_sandbox'), tenant_id: false, production_audit_eligible: fixed(false) }},
		{ required: ['tenant_id'], properties: {attestation_tier: fixed('licensed_tier1'),
			tenant_id: {anyOf: [managed, standalone]}, production_audit_eligible: fixed(true) }},
		{ required: ['tenant_id'], properties: {attestation_tier: choice(['sandbox_key', 'test_billing_sandbox']),
			tenant_id: managed, production_audit_eligible: fixed(false) }},
	]},
];
export const documentSchema = {...input, examples: [sample, caughtSample]};
export const FIXED_FALSE_FIELDS = Object.keys(flags);
