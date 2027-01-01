import {gradeHolds} from './split-settlement-schema.mjs'
import {
	API,auditArtifactSchema,citation,defectFields,digest,documentArtifactSchema,FPS,invoiceTotals,managedTenant,models,
	CUSTOMIZATION,MAX,MAX_LINE,MAX_TOTAL,messageFor,PROFILE_ID,object,own,receiptProperties as props,SCHEMA,SEPA,shape,standaloneTenant,text,UBL,vatFamily,
} from './payment-einvoice-heal-schema.mjs'
import {decodeXml,grammar,qualified} from './payment-einvoice-heal-read.mjs'
import {emitDocument} from './payment-einvoice-heal-write.mjs'
import {compare,evaluate} from './payment-einvoice-heal-replay.mjs'
import {invoiceCalculation,invoiceRatio,validRate} from './payment-einvoice-heal-invoice.mjs'
import {paymentCalculation} from './payment-einvoice-heal-payment.mjs'
import {abs,bic,CURRENCY_EXPONENTS as places,currency,date,decimal,decimalText,freeText,iban,minorMap,
	paymentCap,ukCoordinate,validInstant,wire} from './payment-einvoice-heal-values.mjs'

const reject=()=>{throw Error('Invalid evidence')}
const need=ok=>{if(!ok) reject()}
const same=(a,b,h)=>h.canonicalize(a) === h.canonicalize(b)
const hash=(v,h)=>h.sha256Hex(h.canonicalize(v))
const rails={[FPS]:'GBP',[SEPA]:'EUR'}
const sumKey='control_total_minor_by_currency',nKey='transaction_or_line_count',
	calcKey='payment_calculation_sha256'
const managed=new RegExp(managedTenant,'u')
const envelope=object({
	...props,kind:{const:API},schema:{const:SCHEMA},observed_at:text(24),
	attestation_tier:{enum:['public_sandbox','sandbox_key','test_billing_sandbox','licensed_tier1']},
	production_audit_eligible:{type:'boolean'},doc_sha256:digest,key_id:digest,receipt_sha256:digest,
	tenant_id:{anyOf:[text(124,managedTenant),text(128,standaloneTenant)]},
	signatures:object({ed25519:text(128,'^[a-f0-9]{128}$'),ml_dsa_65:text(6618,'^[a-f0-9]{6618}$')})
},['tenant_id'])
export function receiptIntegersHold(r) {
	try {
		for(const key of [nKey,'repair_count','blocking_defect_count']) shape(r[key],props[key],reject)
		return minorMap(r[sumKey])
	} catch {return false}
}
export function receiptInvariantsHold(r) {
	try {
		shape(r,envelope,reject)
		const {tenant_id,profile:p,submission_ready:ready,blocking_defect_count:def,repair_count:edits}=r
		const totals=Object.entries(r[sumKey]),hasCalc=r[calcKey] !== null
		need(gradeHolds(r) && validInstant(r.observed_at) && minorMap(r[sumKey],p === UBL) &&
			(!tenant_id || r.production_audit_eligible || managed.test(tenant_id)))
		need(r.verdict === (def?'unhealable_blocked':edits?'healed_ready':'valid_clean') &&
			ready === !def && ready === (r.healed_payment_document_sha256 !== null) &&
			hasCalc === !!totals.length && (!ready || hasCalc))
		if(p === UBL || !hasCalc) return totals.length<=1
		let min=0n,max=0n
		const cap=paymentCap(p)
		for(const [code,value] of totals) {
			const n=BigInt(value)
			need(n && (!rails[p] || code === rails[p]))
			min+=(n+cap-1n)/cap
			max+=n
		}
		return min<=r[nKey] && r[nKey]<=max
	} catch {return false}
}

function artifact(key,schema,check) {
	return (r,response,h)=>{
		try {
			const art=response[key]
			shape(art,schema,reject)
			return hash(art,h) === r[key+'_sha256'] && check(r,art,h)
		} catch {return false}
	}
}
export const documentMatches=artifact('healed_payment_document',documentArtifactSchema,(r,{profile:p,structured:data,xml},h)=>{
	need(p === r.profile)
	const parsed=decodeXml(xml,p,reject,reject),doc=parsed.document
	need(same(data,doc,h))
	const {result:out,repairs:edits,blocking_defects}=evaluate({profile:p,input_format:'xml'},parsed)
	return !!out && !edits.length && !blocking_defects.length && matches(r,out,h) &&
		emitDocument(p,doc,reject).xml === xml
})
function matches(r,{calculation:calc,totals},h) {
	const data=wire(calc)
	return r[nKey] === (data.items ?? data.lines).length && hash(data,h) === r[calcKey] && same(wire(totals),r[sumKey],h)
}

const asExact=data=>JSON.parse(JSON.stringify(data),
	(key,val)=>val !== null && /_(?:minor|scaled|bps)$/u.test(key)?BigInt(val):val)
function extension({quantity_scaled:qty,base_quantity_scaled:base,unit_price_minor:price,
	allowances_minor:off,charges_minor:on},scale) {
	if(!qty || !base || price>MAX_LINE || off>MAX_LINE || on>MAX_LINE ||
		scale === 3 && (off%10n || on%10n)) return null
	const net=invoiceRatio(qty*price,base,scale)
	if(net === null || net>MAX_LINE) return null
	const ext=net-off+on
	return ext>=0n && ext<=MAX_LINE?ext:null
}
function recalc(data,p) {
	if((p === UBL) !== (data.type === 'invoice')) reject()
	const exact=asExact(data)
	if(exact.items) {
		const rail=rails[p],cap=paymentCap(p)
		need(exact.items.every(({index,currency,amount_minor:n},i)=>
			index === i && n>0n && n<=cap && (!rail || currency === rail)))
		const {evidence:calc}=paymentCalculation(exact.items)
		return {calculation:calc,totals:calc.totals_by_currency}
	}

	const {currency:code,lines,adjustments,prepaid_minor:prepaid,rounding_minor:round}=exact
	const scale=places[code],precise=n=>scale !== 3 || n%10n === 0n
	for(const rows of [lines,adjustments]) for(const [i,row] of rows.entries()) {
		need(i === row.index && validRate(row.category,row.rate_bps) &&
			(rows === lines?extension(row,scale) === row.extension_minor:
				row.amount_minor<=MAX_LINE && precise(row.amount_minor)))
	}
	need(precise(prepaid) && precise(round) && abs(round)<=MAX_TOTAL)
	return invoiceCalculation(code,scale,lines,adjustments,prepaid,round)
}

const indexed=/^([^[]+)(?:\[([1-9]\d{0,2})\])?$/u
function loc(at,p,fmt) {
	const [,head,...parts]=at.split('/')
	if(at[0] !== '/') return null
	if(head === 'document') {
		if(fmt === 'xml' && parts[0] === subs) return null
		let model=models[p]
		for(const key of parts) {
			model=/^(0|[1-9]\d{0,2})$/u.test(key) && +key<(model === models[UBL].properties[subs]?2*MAX.groups:model?.maxItems)
				?model.items:own(model?.properties ?? {},key)?model.properties[key]:null
		}
		return model && parts
	}
	if(fmt !== 'xml') return null
	const {root,prefixes:[prefix]}=grammar(p),tail=[]
	let specs=[root],attr
	for(const tag of [head,...parts]) {
		if(tag.startsWith('@')) {
			if(attr?.[0] !== tag.slice(1) || tag !== parts.at(-1)) return null
			if(attr[1]) tail.pop()
			return attr[1] || attr[2] === '$currency'?[...tail,attr[1] ?? 'currency']:null
		}
		const [,name,index]=indexed.exec(tag) ?? []
		const spec=specs?.find(node=>name === qualified(node.name,prefix))
		if(!spec || (name === 'p:PmtInf'?index !== '1':!!index !== !!spec.many)) return null
		if(spec.key) tail.push(...spec.key.split('.'))
		if(spec.many) tail.push(String(+index-1));
		({children:specs,attribute:attr}=spec)
	}
	return tail
}
const insert={
	PAYMENT_METHOD:['payment_method','TRF'],SEPA_SERVICE:['service_level','SEPA'],SEPA_CHARGES:['charge_bearer','SLEV'],
	UBL_CUSTOMIZATION:['customization_id',CUSTOMIZATION],UBL_PROFILE:['profile_id',PROFILE_ID],UBL_TYPE:['invoice_type_code','380'],
	VAT_RATE_ZERO:['rate','0']
}
const ext='line_extension_amount',subs='tax_subtotals'
const controls=['control_sum','payment_control_sum']
const vatAmount=(calc,g,key)=>decimalText(BigInt(g[key]),places[calc.currency],2)
const totalsRules={
	CONTROL_SUM:controls,UBL_LINE_EXTENSION:[ext],UBL_TAXABLE:['taxable_amount'],
	UBL_TAX_AMOUNT:['tax_amount'],UBL_TOTAL:invoiceTotals.filter(k=>k !== 'tax').map(k=>k+'_amount')
}
const normalize={iban,account_iban:iban,bic,execution_date:date,issue_date:date,due_date:date,actual_date:date,
	sort_code:(row,key,ev,path)=>ukCoordinate(row,key,ev,path,true),
	account_number:(row,key,ev,path)=>ukCoordinate(row,key,ev,path,false)}
const textMax={initiating_party_name:70,legal_name:140,account_name:140,remittance:140,
	street:70,town:35,postal_code:16,reason:128}

function repairMatches({path,rule,before:old,after:val},log,parts,bases) {
	const {profile:p,input_format:fmt,calculation:calc}=log,key=parts.at(-1)
	if(!key || old === val) return false
	if(own(insert,rule)) {
		const [field,value]=insert[rule]
		return key === field && old === null && val === value && (!rule.startsWith('SEPA_') || p === SEPA)
	}
	if(rule === 'TX_COUNT') return /^(payment_)?number_of_transactions$/u.test(key) && val === String(log[nKey])
	if(rule === 'VAT_REASON_ALIGNMENT') {
		if(key === 'exemption_code' && !/^VATEX-EU-(132|AE|IC|G|O)$/u.test(old ?? val)) return false
		return /^exemption_(code|reason)$/u.test(key) && (parts[0] !== subs?val === null:
			old === null && log.repairs.some(r=>r.rule === rule && r.after === null && r.before === val &&
				loc(r.path,p,fmt)?.at(-1) === key))
	}
	if(rule === 'AMOUNT_SCALE' || own(totalsRules,rule)) return amountRepair(rule,old,val,log,parts,bases.get(parts.join('/')))
	if(old === null || val === null) return false
	const row={[key]:old},ev={profile:p,format:fmt,block:reject,pass() {},
		change(row,key,value,_,stage) {if(stage === rule && value === val && row[key] === old) valid=true; row[key]=value}}
	let valid=false
	if(key === 'currency') {
		currency(row,ev,path,rails[p])
		const code=calc?.currency ?? calc?.items?.[parts[1]]?.currency
		need(!code || code === val)
	} else if(own(normalize,key)) normalize[key](row,key,ev,path)
	else if(key === 'name' || own(textMax,key)) {
		freeText(row,key,ev,path,textMax[key] ?? (p === UBL?200:70),
		{rail:p !== UBL,remittance:key === 'remittance'})
	}
	return valid
}

function amountRepair(id,from,to,log,[part,i,...tail],basis) {
	const key=tail.at(-1) ?? i ?? part,calc=log.calculation,scale=id === 'AMOUNT_SCALE'
	if(scale?!monetary.test(key):!totalsRules[id].includes(key)) return false
	const header=controls.includes(key),line=part === 'lines' && tail.length === 1,
	item=calc?.items?.[i],code=calc?.currency ?? item?.currency ?? basis?.currency ?? rails[log.profile],
	label=key === ext?line?'extension_minor':'line_total_minor':key.replace(/_amount$/u,'_minor')
	if(id === 'UBL_TOTAL' && part !== 'totals' || header && to !== calc?.nominal_control_sum) return false
	let want
	if(part === subs) {
		if(!calc?.vat_groups.some(g=>to === vatAmount(calc,g,label))) return false
	} else if(part === 'totals') want=calc?.[label]
	else if(line) want=(calc?.lines[i] ?? basis)?.[key === 'unit_price'?'unit_price_minor':label]
	else if(part === 'allowances_charges') want=calc?.adjustments[i]?.amount_minor
	else want=item?.amount_minor
	if(want == null && (line && key === ext || part === 'totals' && !/^(prepaid|rounding)_amount$/u.test(key))) return false
	const scales=header?[Math.max(...Object.keys(calc.totals_by_currency).map(c=>places[c]))]:
		code?[places[code]]:[0,2,3]
	return scales.some(dp=>{
		const signed=key === 'rounding_amount',n=decimal(to,dp,15,signed),old=decimal(from,dp,15,signed)
		return n !== null && (want == null || n === BigInt(want)) &&
			to === decimalText(n,dp,log.profile === UBL && key !== 'unit_price'?2:dp) &&
			(scale?old === n:from === null || id !== 'UBL_LINE_EXTENSION' &&
				log.repair_policy === 'header_drift' && Object.keys(log[sumKey]).length === 1 &&
				old !== null && abs(old-n) === 1n)
	})
}

const monetary=/^(amount|unit_price|(payment_)?control_sum|[a-z_]+_amount)$/u
function blockApplies(id,[part,i,...tail],at) {
	if(id === 'INVOICE_CURRENCY_CONFLICT' && !at.endsWith('/@currencyID')) return false
	const key=at === '/approved_total_minor_by_currency'?'approval':
		i !== undefined && !tail.length && part === 'lines'?'line':
		i !== undefined && !tail.length && part === subs?'subtotal':tail.at(-1) ?? i ?? part
	return defectFields[id]?.includes(key)
}

const br='EN16931-BR-',rateCitation=/^(S|Z|E|AE|IC|G|O)-0[567]$/u
function cites({rule,path,citation:cite},log,parts) {
	if(!rule.startsWith('VAT_')) return cite === citation(rule,path,log.profile)
	const num=cite.slice(br.length),[part,i,tax,key]=parts
	if(rule === 'VAT_BREAKDOWN_CONFLICT') return part === subs && parts.length === 2
		?/^EN16931-BR-(S|Z|E|AE|IC|G|O)-01$/u.test(cite):cite === citation(rule,path,UBL)
	if(!cite.startsWith(br)) return false
	if(rule === 'VAT_ID_MISSING') return /^(CO-09|(?:S|Z|AE|IC)-02)$/u.test(num)
	if(rule === 'VAT_CATEGORY_MISSING') return num === '47'
	if(!rule.startsWith('VAT_RATE_')) return part === 'delivery'?num === 'IC-12':/^(S|Z|E|AE|IC|G|O)-10$/u.test(num)
	const zero=rule === 'VAT_RATE_ZERO',calc=log.calculation
	const [family,clause]=num.split('-')
	if(tax !== 'tax' || (key === 'rate'?!rateCitation.test(num):zero || num !== 'O-11') ||
		zero && (family === 'S' || family === 'O')) return false
	if(!calc) return true
	if(part !== subs) {
		const row=(part === 'lines'?calc.lines:calc.adjustments)?.[i]
		return family === vatFamily(row?.category) && (zero?row.rate_bps === '0':clause === '11')
	}
	if(!zero && key === 'rate') return true
	const at=path.split('/').slice(0,zero?-2:-1).join('/')
	const amounts=log.repairs.filter(r=>r.path.startsWith(at+'/') && /^UBL_TAX/u.test(r.rule))
	return calc.vat_groups.some(g=>vatFamily(g.category) === family && (!zero || g.tax_minor === '0') &&
		amounts.every(r=>r.after === vatAmount(calc,g,r.rule === 'UBL_TAXABLE'?'taxable_minor':'tax_minor'))) ||
		zero && !amounts.length && log.blocking_defects.some(r=>r.path === at && r.citation === br+family+'-01')
}

function validLog(log) {
	const {repairs:edits,blocking_defects:def,checks,profile:p,input_format:fmt,calculation:calc}=log
	const bases=new Map()
	const blocked=new Set(def.map(({path})=>loc(path,p,fmt)?.join('/')))
	const rows={blocked:def.values(),repaired:edits.values()},invoice=p === UBL
	for(const [i,check] of checks.entries()) {
		const {path,rule,citation:cite,outcome,prerequisite:pre,line_basis:basis}=check
		const parts=path === '/approved_total_minor_by_currency'?[]:loc(path,p,fmt)
		need(parts && cites(check,log,parts) && (!i || compare(checks[i-1],check)<=0))
		const [part,index]=parts,key=parts.at(-1),field=parts.join('/')
		const row=rows[outcome]?.next().value
		if(part === subs) need(+index<MAX.groups*(row?.before === null?2:1))
		if(part === 'lines' || part === 'transactions') need(+index<log[nKey])
		if(basis) {
			need(rule === 'UBL_LINE_EXTENSION' && part === 'lines' && key === ext && !calc && !bases.has(field))
			const exact=asExact(basis)
			exact.extension_minor=extension(exact,places[basis.currency])
			need(exact.extension_minor !== null)
			bases.set(field,exact).set(part+'/'+index+'/unit_price',exact)
		}
		if(outcome === 'not_evaluable') {
			need(!calc && def.length && pre === (invoice?'INVOICE_AMOUNTS':'PAYMENT_AMOUNTS') &&
				rule === (invoice?'UBL_TOTAL':'CONTROL_SUM') && key === (invoice?'payable_amount':'control_sum'))
		} else need(pre === undefined)
		if(outcome === 'pass') need(!blocked.has(field) && (rule === 'CONTROL_SUM'?calc?.items && controls.includes(key):
			rule === 'UBL_LINE_EXTENSION'?key === ext && (basis || calc?.lines?.[index]):
			rule === 'IBAN_CHECKSUM'?key === 'iban' || key === 'account_iban':rule === 'BIC_FORMAT' && key === 'bic'))
		else if(own(rows,outcome)) {
			need(row && !compare(row,check) && row.citation === cite)
			if(outcome === 'blocked') need(row.message === messageFor(rule) && blockApplies(rule,parts,path))
			else need(!blocked.has(field))
		}
	}
	return rows.blocked.next().done && rows.repaired.next().done &&
		edits.every(row=>repairMatches(row,log,loc(row.path,p,fmt),bases))
}

const badAmounts=/^(INVOICE_CURRENCY_CONFLICT|CURRENCY_RAIL_MISMATCH|CURRENCY_UNKNOWN|AMOUNT_NONPOSITIVE)$/u
export const auditMatches=artifact('payment_healing_audit',auditArtifactSchema,(r,log,h)=>{
	const {calculation:calc,repairs:edits,blocking_defects:def}=log
	if(edits.length !== r.repair_count || def.length !== r.blocking_defect_count || !validLog(log)) return false
	if(Object.keys(log).some(k=>k !== 'schema' && own(r,k) && !same(log[k],r[k],h))) return false
	if(calc === null) return r[calcKey] === null
	if(def.some(row=>badAmounts.test(row.rule))) return false
	if(calc.type === 'invoice' && (abs(BigInt(calc.rounding_minor))>1n) !==
		def.some(row=>row.rule === 'ROUNDING_UNSUPPORTED')) return false
	const out=recalc(calc,r.profile)
	if(!out.totals) return false
	const groups=out.calculation.vat_groups
	if(groups?.length>1 && groups.some(row=>row.category === 'O') &&
		!def.some(row=>row.rule === 'VAT_RATE_CONFLICT' && row.citation === br+'O-11')) return false
	return matches(r,out,h) && same(wire(out.calculation),calc,h)
})
