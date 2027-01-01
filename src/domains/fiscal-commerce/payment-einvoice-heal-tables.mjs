export const IBAN_LENGTHS=new Map(`
	AD24 AE23 AL28 AT20 AZ28 BA20 BE16 BG22 BH22 BI27 BR29 BY28 CH21 CR22 CY28 CZ24 DE22 DJ27 DK18
	DO28 EE20 EG29 ES24 FI18 FK18 FO18 FR27 GB22 GE22 GI23 GL18 GR27 GT28 HN28 HR21 HU28 IE22 IL23
	IQ23 IS26 IT27 JO30 KW30 KZ20 LB28 LC32 LI21 LT20 LU20 LV21 LY25 MC27 MD24 ME22 MK19 MN20 MR27
	MT31 MU30 NI28 NL18 NO15 OM23 PK24 PL28 PS29 PT25 QA29 RO24 RS22 RU33 SA24 SC31 SD18 SE24 SI19
	SK24 SM27 SO23 ST25 SV28 TL23 TN24 TR26 UA29 VA22 VG24 XK20 YE30
`.trim().split(/\s+/u).map(row=>[row.slice(0,2),Number(row.slice(2))]))

export {BPS} from './split-settlement-schema.mjs'
export {sum as sumOf} from './three-way-reconcile-input.mjs'
export const powerOfTen=exponent=>10n**BigInt(exponent)

export function decimalText(amount,places,keep=places) {
	const negative=amount<0n
	const digits=String(negative?-amount:amount).padStart(places+1,'0')
	if(!places) return String(amount)
	const minor=digits.slice(-places)
	const trimmed=minor.replace(/0+$/u,'').padEnd(keep,'0')
	return (negative?'-':'') +digits.slice(0,-places)+ (trimmed?'.'+trimmed:'')
}
export function mod97(value) {
	let remainder=0
	for(const char of value.slice(4)+value.slice(0,4)) {
		const code=Number.parseInt(char,36)
		remainder=(remainder* (code<10?10:100)+code) %97
	}
	return remainder
}

export const sample={
	profile:'sepa_sct',input_format:'json',
	document:{
		message_id:'PAY-2026-001',created_at:'2026-12-28T09:00:00Z',execution_date:'20261229',
		initiating_party_name:'Example Trading',payment_information_id:'BATCH-001',
		debtor:{name:'Example Trading',iban:'GB82 WEST 1234 5698 7654 32',bic:'WESTGB2L'},
		transactions:[{
			end_to_end_id:'INV-001',currency:'eur',amount:'125',
			creditor:{name:'Example Supplies',iban:'de89 3704 0044 0532 0130 00',bic:'COBADEFF'},
		}],
	},
}
export const caughtSample=structuredClone(sample)
caughtSample.document.transactions[0].creditor.iban='DE88370400440532013000'
