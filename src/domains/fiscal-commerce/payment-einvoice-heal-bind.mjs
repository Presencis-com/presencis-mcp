import {replayRequest} from './payment-einvoice-heal-replay.mjs'

export function bindPaymentEinvoiceHeal(request,_body,helpers) {
	let expected
	const {canonicalize}=helpers
	return receipt=>{
		try {
			expected??=replayRequest(request,helpers)
			if(Object.keys(expected).every(key=>canonicalize(expected[key]) === canonicalize(receipt[key]))) return null
		} catch {return 'Invalid request.'}
		return 'Signed decision differs from request.'
	}
}
