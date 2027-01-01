import {FPS,MAX_TOTAL,SEPA} from './payment-einvoice-heal-schema.mjs'
import {
	CURRENCY_EXPONENTS as places,decimalText,powerOfTen,sumOf,
	address,approvalMatches,bic,currency,date,fixed,freeText,iban,money,reference as ref,rollup,ukCoordinate,validInstant,
} from './payment-einvoice-heal-values.mjs'

function party(value,ev,path) {
	freeText(value,'name',ev,path+'/name',70,{rail:true})
	if(ev.profile !== FPS) {
		bic(value,'bic',ev,path+'/bic')
		if(value.address) address(value.address,ev,path+'/address',true)
		return iban(value,'iban',ev,path+'/iban')
	}
	const sort=ukCoordinate(value,'sort_code',ev,path+'/sort_code',true)
	const account=ukCoordinate(value,'account_number',ev,path+'/account_number',false)
	return sort && account?sort+':'+account:null
}

export function paymentCalculation(items) {
	const sums=Object.create(null)
	let dp=0
	for(const {currency,amount_minor} of items) {
		dp=Math.max(dp,places[currency])
		sums[currency]=(sums[currency] ?? 0n) +amount_minor
	}
	if(!items.length || sumOf(Object.values(sums))>MAX_TOTAL) return null
	const sum=sumOf(Object.entries(sums).map(([code,amt])=>amt*powerOfTen(dp-places[code])))
	return {
		exponent:dp,nominal:sum,evidence:{type:'payment',items,totals_by_currency:sums,
			nominal_control_sum:decimalText(sum,dp),transaction_count:items.length},
	}
}

export function healPayment(doc,req,ev) {
	const path='/document/',{profile}=ev,{transactions:txs}=doc,fps=profile === FPS,sepa=profile === SEPA
	for(const key of fps?['message_id']:['message_id','payment_information_id']) ref(doc[key],ev,path+key)
	if(req.seen_message_ids?.includes(doc.message_id)) ev.block(path+'message_id','DUPLICATE_MESSAGE_ID')
	if(!validInstant(doc.created_at)) ev.block(path+'created_at','DATE_INVALID')
	date(doc,'execution_date',ev,path+'execution_date')
	if(!fps) {
		freeText(doc,'initiating_party_name',ev,path+'initiating_party_name',70,{rail:true})
		const svc='SERVICE_CONFLICT',charges='CHARGE_BEARER_CONFLICT'
		fixed(doc,'payment_method','TRF',ev,path+'payment_method','PAYMENT_METHOD',svc)
		if(sepa) {
			fixed(doc,'service_level','SEPA',ev,path+'service_level','SEPA_SERVICE',svc)
			fixed(doc,'charge_bearer','SLEV',ev,path+'charge_bearer','SEPA_CHARGES',charges)
		} else {
			if(doc.service_level !== undefined) ev.block(path+'service_level',svc)
			if(!['SLEV','SHAR','DEBT','CRED'].includes(doc.charge_bearer)) ev.block(path+'charge_bearer',charges)
		}
	}

	const debtor=party(doc.debtor,ev,path+'debtor'),seen=new Set()
	const items=txs.flatMap((row,index)=>{
		const at=path+'transactions/'+index+'/'
		const id=row.end_to_end_id,idPath=at+'end_to_end_id'
		ref(id,ev,idPath)
		if(seen.has(id)) ev.block(idPath,'DUPLICATE_END_TO_END_ID')
		seen.add(id)
		if(row.instruction_id !== undefined) ref(row.instruction_id,ev,at+'instruction_id')
		const payee=party(row.creditor,ev,at+'creditor')
		if(debtor && payee === debtor) ev.block(at+'creditor','SELF_PAYMENT')
		if(fps) ref(row.reference,ev,at+'reference',18)
		else if(row.remittance !== undefined) freeText(row,'remittance',ev,at+'remittance',140,{rail:true,remittance:true})
		const scale=currency(row,ev,at+'currency',fps?'GBP':sepa?'EUR':null)
		const amt=money(row,'amount',scale,ev,at+'amount',{positive:true})
		return amt === null?[]:[{index,currency:row.currency,amount_minor:amt}]
	})
	const calc=items.length === txs.length?paymentCalculation(items):null
	const sums=calc?.evidence.totals_by_currency
	if(sums) approvalMatches(req.approved_total_minor_by_currency,sums,ev)
	const tolerant=sums && Object.keys(sums).length === 1 && ev.tolerance()
	for(const prefix of fps?['']:['','payment_']) {
		const count=prefix+'number_of_transactions',sum=prefix+'control_sum'
		ev.change(doc,count,String(txs.length),path+count,'TX_COUNT')
		if(calc) {
			rollup(doc,sum,calc.nominal,calc.exponent,ev,path+sum,'CONTROL_SUM','CONTROL_TOTAL_CONFLICT',{tolerant})
			if(doc[sum] === calc.evidence.nominal_control_sum) ev.pass(path+sum,'CONTROL_SUM')
		}
	}
	if(!calc) {
		if(items.length === txs.length) ev.block(path+'control_sum','AMOUNT_LIMIT')
		else ev.unavailable(path+'control_sum','CONTROL_SUM','PAYMENT_AMOUNTS')
		return null
	}
	return {calculation:calc.evidence,totals:sums}
}
