import {createPublicKey} from 'node:crypto';
import {
	bytes, finding, header, historyTerms, input, MAX_REQUEST, mergeFindings, paymentTerms, pick,
	receiptProperties, replaySchema, SCHEMA,
} from './payee-fraud-gate-schema.mjs';
import {compareInstruction, knownNames} from './payee-fraud-gate-identity.mjs';
import {bankDigestsHold, bankEvidence, collapse, projectedRailHolds, secrets} from './payee-fraud-gate-rails.mjs';
const own = Object.hasOwn;
const objects = [null, Object.prototype];
const patterns = Object.create(null);
export function validShape(value, schema) {
	if(typeof schema === 'boolean') return schema;
	const {type, items, properties, required, minLength, maxLength, pattern, format, oneOf, anyOf, allOf} = schema;
	if(own(schema, 'const') && value !== schema.const) return false;
	if(schema.enum && !schema.enum.includes(value)) return false;
	if(type === 'string') {
		if(typeof value !== 'string' || /\p{Surrogate}/u.test(value)) return false;
		const size = [...value].length;
		if(size < minLength || size > maxLength) return false;
		if(pattern && !(patterns[pattern] ??= new RegExp(pattern, 'u')).test(value)) return false;
		if(format === 'date-time' && !Number.isFinite(utcSeconds(value, maxLength === 20 ? 9999 : 9998))) return false;
	}
	if(type === 'integer' && (!Number.isSafeInteger(value) || Object.is(value, -0) ||
			value < schema.minimum || value > schema.maximum)) return false;
	if(type === 'boolean' && typeof value !== 'boolean' || type === 'null' && value !== null) return false;
	if(items || properties) {
		let keys;
		if(items) {
			if(!Array.isArray(value) || value.length < schema.minItems || value.length > schema.maxItems ||
					Reflect.ownKeys(value).length !== value.length + 1 || (schema.uniqueItems && new Set(value).size !== value.length)) return false;
			keys = Array.prototype.keys.call(value);
		} else {
			if(!value || !objects.includes(Object.getPrototypeOf(value)) || required?.some(key => !own(value, key))) return false;
			keys = Reflect.ownKeys(value);
		}
		for(const key of keys) {
			const member = items ?? (own(properties, key) ? properties[key] : null);
			if(member === null && schema.additionalProperties === false) return false;
			if(member === null) continue;
			const slot = Object.getOwnPropertyDescriptor(value, key);
			if(!slot?.enumerable || !own(slot, 'value') || !validShape(slot.value, member)) return false;
		}
	}
	return (!oneOf || oneOf.filter(branch => validShape(value, branch)).length === 1) &&
		(!anyOf || anyOf.some(branch => validShape(value, branch))) &&
		(!allOf || allOf.every(branch => validShape(value, branch)));
}

export function utcSeconds(text, latest = 9998) {
	if(typeof text !== 'string' || text.length !== 20 || Number(text.slice(0, 4)) > latest || text < '1970-') return NaN;
	const seconds = Date.parse(text) / 1000;
	return Number.isFinite(seconds) && toUtc(seconds) === text ? seconds : NaN;
}
export const toUtc = seconds => new Date(seconds * 1000).toISOString().replace('.000Z', 'Z');
export const hasher = ({canonicalize, sha256Hex}) => value => sha256Hex(canonicalize(value));
export const tagged = (hash, tag, ...values) => hash([SCHEMA, tag, ...values]);
const demand = ok => { if(!ok) throw Error('Invalid payment evidence');};
function index(rows, key) {
	const result = new Map(rows.map(row => [row[key], row]));
	demand(result.size === rows.length);
	return result;
}

function publicKeys(policy) {
	const roster = index(policy.approvers, 'actor_id');
	demand(policy.callback_agents.every(id => !roster.has(id)));
	if(policy.approval_mode === 'structured') return roster;
	index(policy.approvers, 'public_key_hex');
	for(const [actor, {public_key_hex}] of roster) {
		const key = createPublicKey({key: Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200' + public_key_hex, 'hex'),
			format: 'der', type: 'spki'});
		demand(key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails?.namedCurve === 'prime256v1');
		roster.set(actor, key);
	}
	return roster;
}

function validateReferences(context, evidence) {
	const {policy, payments, vendors, history, approvals, callbacks } = evidence;
	const now = utcSeconds(context.as_of_utc);
	const from = utcSeconds(context.history_from_utc);
	demand(from <= now - policy.lookback_seconds);
	const thresholds = index(policy.thresholds, 'currency');
	const directory = index(vendors, 'vendor_id');
	const batch = index(payments, 'payment_id');
	index([...payments, ...history], 'payment_id');
	demand([...payments, ...history].every(row => thresholds.has(row.currency)));
	for(const {paid_at_utc, vendor_id } of history) {
		const when = utcSeconds(paid_at_utc);
		demand(directory.has(vendor_id) && when >= from && when <= now);
	}
	for(const row of vendors) {
		demand(utcSeconds(row.contact_pinned_at_utc) <= now);
		demand(!row.current || row.current.verified_at_utc !== null);
		for(const bank of [row.current, row.pending].filter(Boolean)) {
			const seen = utcSeconds(bank.first_seen_utc);
			const verified = bank.verified_at_utc === null ? now : utcSeconds(bank.verified_at_utc);
			demand(seen <= verified && verified <= now);
		}
	}
	index(callbacks, 'callback_id');
	demand([...index(callbacks, 'payment_id').keys()].every(id => batch.has(id)));
	index(approvals, 'approval_id');
	const targets = new Set();
	for(const row of approvals) {
		for(const [i, target] of row.payment_ids.entries()) {
			const scope = row.approver_id + '/' + target;
			demand(batch.has(target) && (!i || row.payment_ids[i - 1] < target) && !targets.has(scope));
			targets.add(scope);
		}
	}
	return publicKeys(policy);
}
const headerFields = [...Object.keys(header), 'history_from_utc'];
const commitments = ['payments', 'history', 'callbacks', 'approvals'];
const contextFields = ['doc_sha256', ...headerFields, 'basis_sha256', ...commitments.map(field => field + '_sha256')];
export const contextFrom = body => pick(body, contextFields);
export const domainFields = Object.keys(receiptProperties);
const basis = (hash, context) => tagged(hash, 'basis', ...[
	'entity_id', 'batch_id', 'as_of_utc', 'history_from_utc', 'policy_sha256', 'master_sha256', 'payments_sha256', 'history_sha256',
].map(key => context[key]));

function checkIdentifiers(doc) {
	const {vendors, history, payments, callbacks, approvals, policy } = doc;
	const drafts = vendors.flatMap(row => [row.current, row.pending].filter(Boolean));
	const hidden = secrets([...drafts, ...history, ...payments].map(row => row.bank));
	for(const row of [...vendors, ...callbacks]) hidden.add(collapse(row.callback_phone ?? row.dialed_phone));
	const rows = [doc, policy, ...policy.approvers, ...vendors, ...history, ...payments, ...callbacks, ...approvals];
	const ids = [...policy.callback_agents, ...approvals.flatMap(row => row.payment_ids)];
	for(const row of rows) for(const key of Object.keys(row)) if(key.endsWith('_id')) ids.push(row[key]);
	const coordinates = [...hidden];
	demand(ids.map(collapse).every(id => coordinates.every(secret => !id.includes(secret))));
}

export function admit(doc, helpers) {
	demand(validShape(doc, input) && bytes(helpers.canonicalize(doc)) <= MAX_REQUEST);
	const hash = hasher(helpers);
	demand(hash(doc.policy) === doc.policy_sha256 && hash(doc.vendors) === doc.master_sha256);
	const keys = validateReferences(doc, doc);
	checkIdentifiers(doc);
	const context = {...pick(doc, headerFields), doc_sha256: hash(doc)};
	for(const field of commitments) context[field + '_sha256'] = hash(doc[field]);
	context.basis_sha256 = basis(hash, context);
	const contact = (id, phone) => tagged(hash, 'contact', doc.entity_id, id, 'voice', phone);
	function savedBank({bank}, currency = null) {
		const {findings, ...ids } = bankEvidence(bank, currency, '', hash);
		demand(!findings.length);
		return ids;
	}
	const verifiedBank = row => row && {...pick(row, ['first_seen_utc', 'verified_at_utc']), ...savedBank(row)};
	const vendors = doc.vendors.map(row => {
		const current = verifiedBank(row.current), pending = verifiedBank(row.pending), names = knownNames(row);
		demand(names && (!current || current.coordinate_sha256 !== pending?.coordinate_sha256));
		return {...pick(row, ['vendor_id', 'allowed_currencies', 'contact_pinned_at_utc']),
			contact_sha256: contact(row.vendor_id, row.callback_phone), current, pending, names};
	});
	const payments = doc.payments.map((row, i) => {
		const {bank, currency, vendor_id, initiator_id} = row;
		const path = '/payments/' + i;
		const {findings, ...ids } = bankEvidence(bank, currency, path, hash);
		const vendor = vendors.find(vendor => vendor.vendor_id === vendor_id);
		if(vendor && !vendor.allowed_currencies.includes(currency)) {
			findings.push(finding('VENDOR_CURRENCY_DISALLOWED', 'rail', path + '/currency'));
		}
		return {...pick(row, Object.keys(paymentTerms)), ...ids, initiator_id, rail: bank.rail,
			instruction_sha256: tagged(hash, 'instruction', doc.entity_id, doc.batch_id, row), rail_findings: mergeFindings(findings)};
	});
	const history = doc.history.map(row => ({
		...pick(row, Object.keys(historyTerms)), account_sha256: savedBank(row, row.currency).account_sha256,
	}));
	const callbacks = doc.callbacks.map(({dialed_phone, ...row}) => ({
		...row, dialed_contact_sha256: contact(payments.find(pay => pay.payment_id === row.payment_id).vendor_id, dialed_phone),
	}));
	return {context, keys, evidence: {
		policy: doc.policy, approvals: doc.approvals, callbacks, history,
		vendors: vendors.map(({names, ...row}) => row),
		payments: payments.map((row, i) => ({...row, identity_findings: compareInstruction(doc.payments[i], i, vendors, payments)})),
	}};
}
const sender = 'invoice_sender_domain';
const textCodes = new Set(['BIDI_CONTROL', 'INVISIBLE_OR_CONTROL', 'MIXED_SCRIPT', 'UNSUPPORTED_IDENTITY_TEXT', 'IDENTITY_EXPANSION_LIMIT']);
const mismatch = {legal_name: 'LEGAL_NAME_MISMATCH', beneficiary_name: 'BENEFICIARY_NAME_MISMATCH', [sender]: 'SENDER_DOMAIN_MISMATCH'};

function admitIdentity(findings, path, vendor) {
	const fields = new Map(findings.map(row => [row.code, row.evidence_path.slice(path.length + 1)]));
	demand(fields.has('UNKNOWN_VENDOR') === !vendor);
	for(const {code, subject, related_vendor_ids: ids} of findings) {
		const field = fields.get(code), name = field === 'legal_name' || field === 'beneficiary_name';
		const expected = name ? 'name' : {[sender]: 'domain', bank: 'account', vendor_id: 'vendor'}[field];
		demand(expected === subject && (code.startsWith('CROSS_VENDOR_') || !ids.length));
		switch(code) {
			case 'UNKNOWN_VENDOR': demand(field === 'vendor_id'); break;
			case 'CROSS_VENDOR_ACCOUNT_COLLISION': demand(field === 'bank'); break;
			case 'CROSS_VENDOR_NAME_COLLISION': demand(name && ids.length); break;
			case 'CROSS_VENDOR_DOMAIN_COLLISION': demand(field === sender && ids.length); break;
			case 'CONFUSABLE_NAME': demand(name && fields.has(mismatch[field])); break;
			case 'LOOKALIKE_DOMAIN':
			case 'BRAND_IMPERSONATION': demand(field === sender && fields.has(mismatch[field])); break;
			default: demand(mismatch[field] && (textCodes.has(code) || vendor && code === mismatch[field]));
		}
		if(code === 'BIDI_CONTROL') demand(fields.get('INVISIBLE_OR_CONTROL') <= field);
		if(code === 'INVISIBLE_OR_CONTROL' || code === 'MIXED_SCRIPT' && field === sender) {
			demand(fields.get('UNSUPPORTED_IDENTITY_TEXT') <= field);
		}
	}
}

export function admitProjection(context, evidence, helpers) {
	const hash = hasher(helpers);
	demand(validShape(evidence, replaySchema) && hash(evidence.policy) === context.policy_sha256 &&
		hash(evidence.approvals) === context.approvals_sha256 && basis(hash, context) === context.basis_sha256);
	const empty = hash([]);
	demand(![context.payments_sha256, context.master_sha256].includes(empty));
	index(evidence.payments, 'instruction_sha256');
	for(const field of ['history', 'callbacks']) {
		demand((evidence[field].length === 0) === (context[field + '_sha256'] === empty));
	}
	const keys = validateReferences(context, evidence);
	const {vendors, payments, history} = evidence;
	const directory = index(vendors, 'vendor_id');
	const accounts = [...payments];
	for(const {vendor_id, current, pending } of vendors) {
		demand(!current || current.coordinate_sha256 !== pending?.coordinate_sha256);
		for(const bank of [current, pending]) if(bank) accounts.push({...bank, vendor_id});
	}
	demand(bankDigestsHold(accounts, history));
	for(const [i, row] of payments.entries()) {
		const path = '/payments/' + i;
		const vendor = directory.get(row.vendor_id);
		for(const findings of [row.rail_findings, row.identity_findings]) {
			demand(findings.every((item, index) => (!index || findings[index - 1].citation < item.citation) &&
				item.evidence_path.startsWith(path + '/') &&
				item.related_vendor_ids.every((id, k, ids) => directory.has(id) && id !== row.vendor_id && (!k || ids[k - 1] < id))));
		}
		const {account_sha256: account, vendor_id } = row;
		const related = new Set(accounts.filter(other => account && other.account_sha256 === account &&
			other.vendor_id !== vendor_id).map(other => other.vendor_id));
		const ids = row.identity_findings.find(item => item.code === 'CROSS_VENDOR_ACCOUNT_COLLISION')?.related_vendor_ids;
		admitIdentity(row.identity_findings, path, vendor);
		const known = [...related].filter(id => directory.has(id));
		demand(projectedRailHolds(row, vendor, path) && Boolean(ids) === Boolean(related.size) &&
			(!ids || ids.length === known.length && ids.every(id => known.includes(id))));
	}
	return {context, evidence, keys};
}
