import {verify} from 'node:crypto';
import {CURRENCY_EXPONENTS} from './obligation-netting-schema.mjs';
import {
	actions, API, AUDIT, buckets, DECISION, finding, flags, header, HONESTY, mergeFindings,
	ordered, pick, ruleCodes, SCHEMA, verdicts,
} from './payee-fraud-gate-schema.mjs';
import {admit, admitProjection, contextFrom, hasher, tagged, toUtc, utcSeconds} from './payee-fraud-gate-input.mjs';
const sum = rows => rows.reduce((total, row) => total + BigInt(row.amount_minor), 0n);
const manifestFields = ['payment_id', 'vendor_id', 'instruction_sha256', 'coordinate_sha256', 'rail', 'currency', 'amount_minor'];
const honesty = {...flags, honesty_boundary: HONESTY};

function windows(payment, threshold, batch, history) {
	const {vendor_id, account_sha256, currency } = payment;
	const vendor = row => row.vendor_id === vendor_id;
	const account = row => row.account_sha256 === account_sha256;
	return [vendor, account, row => vendor(row) && account(row)].map((key, index) => {
		if(index && !account_sha256) return null;
		const member = row => row.currency === currency && key(row);
		const earlier = history.filter(member);
		const current = batch.filter(member);
		const under = [...earlier, ...current].filter(item => BigInt(item.amount_minor) < threshold);
		const previous = sum(earlier);
		const submitted = sum(current);
		return {
			historical_minor: String(previous), batch_minor: String(submitted), combined_minor: String(previous + submitted),
			historical_count: earlier.length, batch_count: current.length, subthreshold_minor: String(sum(under)),
			subthreshold_count: under.length,
		};
	});
}

function bankState({coordinate_sha256: digest}, vendor, now, delay) {
	const slot = digest && ['current', 'pending'].find(key => vendor?.[key]?.coordinate_sha256 === digest);
	const record = vendor?.[slot];
	const verified = Boolean(record?.verified_at_utc);
	const status = slot === 'current' ? 'current_verified'
		: slot === 'pending' ? (verified ? 'pending_verified' : 'pending_unverified')
		: !digest ? 'invalid' : !vendor ? 'unknown_vendor' : vendor.current ? 'unregistered_change' : 'first_seen';
	const eligible = verified ? utcSeconds(record.verified_at_utc) + delay : null;
	return {
		status, record, verified, changed: Boolean(digest && vendor && slot !== 'current'),
		cooldown: eligible !== null && eligible <= now, eligible: eligible === null ? null : toUtc(eligible),
	};
}

function signatures(evidence, keys, canonicalize) {
	return evidence.approvals.map(({signature_hex, ...statement}) => {
		if(evidence.policy.approval_mode === 'structured') return true;
		const key = keys.get(statement.approver_id);
		if(!key) return false;
		try {
			return verify('sha256', Buffer.from(canonicalize([SCHEMA, 'approval-statement', statement])),
				{ key, dsaEncoding: 'ieee-p1363'}, Buffer.from(signature_hex, 'hex'));
		} catch {
			return false;
		}
	});
}

function controls(context, evidence, payment, vendor, state, required, now, path, hash, verified, report) {
	const {policy, approvals, callbacks } = evidence;
	const expired = (start, end) => now >= end || now - start > policy.max_evidence_age_seconds;
	const badTime = (start, end) => start > now || start >= end;
	const check = (subject, index, rules) => {
		const failures = rules.filter(([condition]) => condition);
		for(const [, code, field] of failures) report(code, subject, '/' + subject + 's/' + index + '/' + field);
		return failures.length === 0;
	};
	const index = callbacks.findIndex(row => row.payment_id === payment.payment_id);
	const callback = callbacks[index];
	const completed = callback && utcSeconds(callback.completed_at_utc);
	const bankVerified = state.verified ? utcSeconds(state.record.verified_at_utc) : null;
	let callback_satisfied = false;
	if(callback) {
		const {outcome, agent_id, subject_sha256, dialed_contact_sha256 } = callback;
		const expires = utcSeconds(callback.expires_at_utc);
		const pinned = utcSeconds(vendor?.contact_pinned_at_utc);
		callback_satisfied = check('callback', index, [
			[dialed_contact_sha256 !== vendor?.contact_sha256, 'CALLBACK_TARGET_MISMATCH', 'dialed_contact_sha256'],
			[subject_sha256 !== tagged(hash, 'callback', context.basis_sha256, payment.payment_id), 'CALLBACK_SCOPE_MISMATCH', 'subject_sha256'],
			[!policy.callback_agents.includes(agent_id), 'UNAUTHORIZED_ACTOR', 'agent_id'],
			[agent_id === payment.initiator_id, 'SEGREGATION_OF_DUTIES_VIOLATION', 'agent_id'],
			[outcome === 'denied', 'CALLBACK_DENIED', 'outcome'],
			[badTime(completed, expires) || (state.changed && state.verified && completed < bankVerified),
				'EVIDENCE_TIMELINE_INVALID', 'completed_at_utc'],
			[expired(completed, expires), 'CALLBACK_EXPIRED', 'expires_at_utc'],
			[pinned > completed || (state.changed && state.record && pinned >= utcSeconds(state.record.first_seen_utc)),
				'CALLBACK_CONTACT_NOT_PREEXISTING', 'completed_at_utc'],
			[required && (outcome === 'unreachable' || (state.changed && !state.verified)), 'CALLBACK_REQUIRED', 'outcome'],
		]) && outcome === 'confirmed' && (!state.changed || state.verified);
	} else if(required) report('CALLBACK_REQUIRED', 'callback', path);

	const counted = [], rejected = [];
	for(const [i, row] of approvals.entries()) {
		const {payment_ids, approver_id, subject_sha256 } = row;
		if(!payment_ids.includes(payment.payment_id)) continue;
		const issued = utcSeconds(row.issued_at_utc);
		const expires = utcSeconds(row.expires_at_utc);
		const scope = tagged(hash, 'approval', context.basis_sha256, context.callbacks_sha256, payment_ids);
		if(!check('approval', i, [
			[subject_sha256 !== scope, 'APPROVAL_SCOPE_MISMATCH', 'subject_sha256'],
			[!verified[i], 'APPROVAL_SIGNATURE_INVALID', 'signature_hex'],
			[!policy.approvers.some(actor => actor.actor_id === approver_id), 'UNAUTHORIZED_ACTOR', 'approver_id'],
			[[payment.initiator_id, callback?.agent_id].includes(approver_id), 'SEGREGATION_OF_DUTIES_VIOLATION', 'approver_id'],
			[badTime(issued, expires) || (required && callback && issued < completed) || state.status === 'pending_unverified' ||
				(state.status === 'pending_verified' && issued < bankVerified), 'EVIDENCE_TIMELINE_INVALID', 'issued_at_utc'],
			[expired(issued, expires), 'APPROVAL_EXPIRED', 'expires_at_utc'],
		])) continue;
		if(row.decision === 'reject') {
			rejected.push(row.approval_id);
			report('APPROVAL_REJECTED', 'approval', '/approvals/' + i + '/decision');
		} else if(!required || callback) counted.push(approver_id);
	}
	if(required && counted.length < 2) report('DUAL_APPROVAL_REQUIRED', 'approval', path);
	return {callback, callback_satisfied, counted: counted.sort(), rejected: rejected.sort()};
}

export function evaluate({context, evidence, keys}, helpers) {
	const hash = hasher(helpers);
	const {policy, payments, vendors } = evidence;
	const now = utcSeconds(context.as_of_utc);
	const lower = now - policy.lookback_seconds;
	const active = evidence.history.filter(row => utcSeconds(row.paid_at_utc) > lower);
	const verified = signatures(evidence, keys, helpers.canonicalize);
	const evaluated = payments.map((payment, index) => {
		const path = '/payments/' + index;
		const findings = [...payment.rail_findings, ...payment.identity_findings];
		const report = (code, subject, evidencePath) => findings.push(finding(code, subject, evidencePath));
		const vendor = vendors.find(row => row.vendor_id === payment.vendor_id);
		const state = bankState(payment, vendor, now, policy.cooling_seconds);
		const threshold_minor = policy.thresholds.find(row => row.currency === payment.currency).high_value_minor;
		const limit = BigInt(threshold_minor);
		const [vendor_window, account_window, vendor_account_window] = windows(payment, limit, payments, active);
		for(const [triggered, code] of [
			[state.changed, 'BANK_DETAILS_CHANGED'], [state.status === 'first_seen', 'FIRST_SEEN_COORDINATES'],
			[state.changed && !state.verified, 'UNVERIFIED_COORDINATES'], [state.verified && !state.cooldown, 'COOLING_PERIOD_ACTIVE'],
		]) if(triggered) report(code, 'coordinate', path + '/bank');
		const expose = code => report(code, 'exposure', path + '/amount_minor');
		const high = BigInt(payment.amount_minor) >= limit;
		if(high) expose('HIGH_VALUE_PAYMENT');
		const groups = [vendor_window, account_window, vendor_account_window];
		const elevated = groups.map((group, i) => {
			if(!group) return false;
			const scope = ['VENDOR', 'ACCOUNT', 'VENDOR_ACCOUNT'][i];
			const exceeds = BigInt(group.combined_minor) >= limit;
			if(exceeds) expose(scope + '_THRESHOLD_EXCEEDED');
			if(group.subthreshold_count >= 2 && BigInt(group.subthreshold_minor) >= limit) expose('SPLIT_' + scope + '_EXPOSURE');
			return exceeds;
		}).some(Boolean);
		const required = high || elevated || state.changed || (state.verified && !state.cooldown);
		const {callback, callback_satisfied, counted, rejected } =
			controls(context, evidence, payment, vendor, state, required, now, path, hash, verified, report);
		const merged = mergeFindings(findings);
		if(merged.length > 48) throw Error('Payment findings exceed limit');
		const verdict = merged.some(row => row.severity === 'block') ? verdicts[3]
			: !state.cooldown ? verdicts[1] : required && (!callback_satisfied || counted.length < 2) ? verdicts[2] : verdicts[0];
		const shared = {
			coordinate_status: state.status, threshold_minor, eligible_at_utc: state.eligible,
			cooling_satisfied: state.cooldown, callback_satisfied, verdict,
		};
		const result = {
			...pick(payment, manifestFields), ...shared, account_sha256: payment.account_sha256, controls_required: required,
			valid_approver_ids: counted, vendor_exposure_minor: vendor_window.combined_minor,
			account_exposure_minor: account_window?.combined_minor ?? null, vendor_account_exposure_minor: vendor_account_window?.combined_minor ?? null,
			release_minor: verdict === verdicts[0] ? payment.amount_minor : '0', findings: merged, next_action: actions[verdict],
		};
		const change = {
			...pick(payment, ['payment_id', 'vendor_id', 'currency']), ...shared, current_coordinate_sha256: vendor?.current?.coordinate_sha256 ?? null,
			pending_coordinate_sha256: vendor?.pending?.coordinate_sha256 ?? null, proposed_coordinate_sha256: payment.coordinate_sha256,
			proposed_account_sha256: payment.account_sha256, first_seen_utc: state.record?.first_seen_utc ?? null,
			verified_at_utc: state.record?.verified_at_utc ?? null, vendor_window, account_window, vendor_account_window, callback_id: callback?.callback_id ?? null,
			counted_approver_ids: counted, rejected_approval_ids: rejected, finding_codes: merged.map(row => row.code),
		};
		return {payment_id: result.payment_id, result, change};
	});
	const sorted = ordered(evaluated, 'payment_id');
	const results = sorted.map(item => item.result);
	const changes = sorted.map(item => item.change);
	const manifest = results.filter(row => row.verdict === verdicts[0]).map(row => pick(row, manifestFields));
	const grouped = verdicts.map(verdict => results.filter(row => row.verdict === verdict));
	const exposure = [...new Set(results.map(row => row.currency))].sort().map(currency => {
		const matches = row => row.currency === currency;
		const amounts = grouped.map(group => sum(group.filter(matches)));
		const submitted = sum(payments.filter(matches));
		return {
			currency, minor_unit_exponent: CURRENCY_EXPONENTS[currency], submitted_minor: String(submitted), held_minor: String(submitted - amounts[0]),
			...Object.fromEntries(buckets.map((bucket, i) => [bucket + '_minor', String(amounts[i])])),
		};
	});
	const summary = {
		payment_count: results.length, exposure_by_currency: exposure,
		batch_verdict: manifest.length === results.length ? 'all_approved' : manifest.length ? 'partial_release' : 'none_approved',
		...Object.fromEntries(buckets.map((bucket, i) => [bucket + '_count', grouped[i].length])),
	};
	const identity = pick(context, ['doc_sha256', ...Object.keys(header)]);
	const decision = {schema: DECISION, ...identity, ...summary, payment_decisions: results, release_manifest: manifest, ...honesty};
	const decisionDigest = hash(decision);
	const audit = {
		schema: AUDIT, ...identity, history_from_utc: context.history_from_utc, payee_fraud_gate_decision_sha256: decisionDigest,
		lookback_start_utc: toUtc(lower), ...pick(policy, ['lookback_seconds', 'cooling_seconds', 'approval_mode']), history_coverage_declared: true, changes, ...honesty,
	};
	const found = new Set(changes.flatMap(row => row.finding_codes));
	return {
		body: {
			kind: API, schema: SCHEMA, ...context, replay_evidence: evidence, ...summary, ...honesty,
			finding_codes: ruleCodes.filter(code => found.has(code)), approval_mode: policy.approval_mode,
			approval_signatures_verified: policy.approval_mode === 'signed_p256' && verified.length > 0 && verified.every(Boolean),
			payee_fraud_gate_decision_sha256: decisionDigest, vendor_change_audit_sha256: hash(audit),
		},
		decision, audit,
	};
}

export const replayRequest = (doc, helpers) => evaluate(admit(doc, helpers), helpers);
export const replayReceipt = (receipt, helpers) =>
	evaluate(admitProjection(contextFrom(receipt), receipt.replay_evidence, helpers), helpers);
