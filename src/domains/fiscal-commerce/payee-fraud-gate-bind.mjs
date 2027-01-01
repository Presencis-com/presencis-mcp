import {bytes, input, MAX_REQUEST, pick} from './payee-fraud-gate-schema.mjs';
import {admit} from './payee-fraud-gate-input.mjs';
import {evaluate} from './payee-fraud-gate-replay.mjs';
import {matchesExpectedReceipt} from './payee-fraud-gate-verify.mjs';
const members = Object.keys(input.properties);
const invalid = 'Invalid payment evidence';
export function bindPayeeFraudGate(payload, body, helpers) {
	if(bytes(body) > MAX_REQUEST) throw Error(invalid);
	const extra = Object.keys(payload).some(key => !members.includes(key));
	const admitted = admit(extra ? pick(payload, members) : payload, helpers);
	let expected;
	return receipt => {
		if(extra) return invalid;
		expected ??= evaluate(admitted, helpers);
		return matchesExpectedReceipt(receipt, expected, helpers) ? null : 'The signed decision differs from the submitted payment records.';
	};
}
