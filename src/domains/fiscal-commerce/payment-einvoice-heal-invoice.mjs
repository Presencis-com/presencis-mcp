import {CATEGORIES,CUSTOMIZATION,invoiceMinorKeys,invoiceTotals,MAX,MAX_LINE,MAX_TOTAL,PROFILE_ID,vatFamily} from './payment-einvoice-heal-schema.mjs'
import {
	BPS,decimalText,powerOfTen,
	address,approvalMatches,bic,countryKnown,currency,date,decimal,fixed,freeText,iban,money,ordered,reference,rollup,wire,
} from './payment-einvoice-heal-values.mjs'

const units=new Set('C62 H87 EA DAY HUR MIN SEC KGM GRM TNE LTR MLT MTR CMT MMT MTK MTQ KWH KMT MON WEE ANN XBX XPK'.split(' '))
const exemption={
	E:['132'],
	AE:['AE',/^(?:VAT )?reverse[ -]charge$/iu],
	K:['IC',/^intra[ -]community (?:supply|delivery)$/iu],
	G:['G',/^(?:export(?: outside the EU)?|export exemption)$/iu],
	O:['O',/^outside (?:the )?scope(?: of VAT)?$/iu]
}
const taxId=/^[A-Z]{2}[A-Z0-9]{2,30}$/u,
	keyOf=({category:cat,rate_bps})=>cat+':'+ (rate_bps ?? '')
export const validRate=(code,rate)=>code === 'O'?rate === null:code === 'S'?rate>0n && rate<=BPS:rate === 0n

function party(row,ev,p) {
	freeText(row,'legal_name',ev,p+'/legal_name',140)
	const id=row.endpoint_id
	if(row.endpoint_scheme !== '0088' || !/^\d{13}$/u.test(id) ||
			[...id].reduce((sum,digit,index)=>sum+Number(digit)* (index%2?3:1),0)%10) {
		ev.block(p+'/endpoint_id','ENDPOINT_INVALID')
	}
	if(/[^A-Za-z0-9 ./:-]/u.test(row.registration_id)) ev.block(p+'/registration_id','IDENTITY_CHARACTER')
	if(row.vat_id !== undefined && !taxId.test(row.vat_id)) ev.block(p+'/vat_id','VAT_ID_MISSING','CO-09')
	address(row.address,ev,p+'/address',false)
}

function readRate(tax,ev,p,rateRule) {
	const cat=tax.category,at=p+'/rate'
	if(cat === 'O') return tax.rate === undefined?{category:cat,rate_bps:null}:ev.block(at,'VAT_RATE_CONFLICT',rateRule)
	if(cat !== 'S' && tax.rate === undefined) ev.change(tax,'rate','0',at,'VAT_RATE_ZERO',rateRule)
	const rate_bps=decimal(tax.rate,2,3,false,2)
	return validRate(cat,rate_bps)?{category:cat,rate_bps}:ev.block(at,'VAT_RATE_CONFLICT',rateRule)
}

export function invoiceRatio(num,den,exponent) {
	const places=powerOfTen(exponent),minor=(2n*num+den) / (2n*den),
	cents=(200n*num+den*places) / (2n*den*places)
	return minor*100n === cents*places?minor:null
}

const add=(a,b)=>a === null || b === null?null:a+b
export function invoiceCalculation(currency,dp,lines,adjust,prepaid,round) {
	const groups=new Map(),sums=[0n,0n,0n],failures=new Set()
	let tax=0n
	for(const row of [...lines,...adjust]) {
		const {category:cat,rate_bps,charge,extension_minor,amount_minor:amt}=row,
		kind=charge === undefined?0:charge?2:1,amount=extension_minor ?? amt ?? null
		sums[kind]=add(sums[kind],amount)
		if(!cat) {tax=null; continue}
		const key=keyOf(row),g=groups.get(key) ?? {category:cat,rate_bps,taxable_minor:0n}
		g.taxable_minor=add(g.taxable_minor,amount !== null && kind === 1?-amount:amount)
		groups.set(key,g)
	}
	const vat_groups=[]
	for(const g of groups.values()) {
		const {taxable_minor:base,rate_bps:rate}=g
		g.tax_minor=base === null || base<0n?null:invoiceRatio(base*(rate ?? 0n),BPS,dp)
		tax=add(tax,g.tax_minor)
		if(base === null) continue
		if(g.tax_minor === null) failures.add(base<0n?'ADJUSTMENT_INVALID':'AMOUNT_PRECISION')
		vat_groups.push(g)
	}
	vat_groups.sort((a,b)=>ordered(a.category,b.category) || ordered(a.rate_bps,b.rate_bps))
	const [line,allowance,charge]=sums,excl=sums.includes(null)?null:line-allowance+charge,
	gross=add(excl,tax),payable=[gross,prepaid,round].includes(null)?null:gross-prepaid+round
	if(excl<0n || gross !== null && prepaid>gross || payable<0n) failures.add('PAYABLE_CONFLICT')
	if([...sums,excl,tax,gross,payable].some(n=>n>MAX_TOTAL)) failures.add('AMOUNT_LIMIT')
	const amounts=[...sums,excl,tax,gross,prepaid,round,payable],
	totals=Object.fromEntries(invoiceMinorKeys.map((key,i)=>[key,amounts[i]]))
	return {calculation:{type:'invoice',currency,lines,adjustments:adjust,vat_groups,...totals},
		totals:payable === null || failures.size?null:{[currency]:payable},failures}
}

const root='/document/',taxPath=root+'tax_subtotals/',
	adjKey='allowances_charges',adjPath=adjKey+'/'
const reasonKeys=['exemption_reason','exemption_code'],alignment='VAT_REASON_ALIGNMENT',
	extKey='line_extension_amount',extError='LINE_EXTENSION_CONFLICT',extRule='UBL_LINE_EXTENSION'
const vatError='VAT_BREAKDOWN_CONFLICT',
	unsafeReason=/[\p{Cf}\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u2028\u2029]/u

function readReason(tax,p,code,ev,data={}) {
	const [codeId,phrase]=exemption[code] ?? []
	let conflict=false
	for(const key of reasonKeys) {
		const val=tax[key]
		if(val === undefined) continue
		const valid=codeId && (key === 'exemption_code'?val === 'VATEX-EU-'+codeId:
			val.trim() && !unsafeReason.test(val) && (!phrase || phrase.test(val.trim())))
		if(valid && (data[key] === undefined || data[key] === val)) data[key]=val
		else {
			ev.block(p+'/'+key,'VAT_EXEMPTION_CONFLICT',vatFamily(code)+'-10')
			conflict=true
		}
	}
	return conflict
}

export function healInvoice(doc,req,ev,limit,clash) {
	const {lines,delivery:del,tax_subtotals:subs,[adjKey]:charges=[],totals={}}=doc
	if(lines.reduce((n,row)=>n+ (row[adjKey]?.length ?? 0),charges.length)>MAX.adjustments) limit('/document')
	if(!charges.length) delete doc[adjKey]

	for(const [key,value,rule,conflict='PROFILE_ID_CONFLICT'] of [
		['customization_id',CUSTOMIZATION,'UBL_CUSTOMIZATION','CUSTOMIZATION_ID_CONFLICT'],
		['profile_id',PROFILE_ID,'UBL_PROFILE'],
		['invoice_type_code','380','UBL_TYPE']
	]) fixed(doc,key,value,ev,root+key,rule,conflict)
	for(const key of ['invoice_id','buyer_reference']) reference(doc[key],ev,root+key)
	const issue=date(doc,'issue_date',ev,root+'issue_date')
	date(doc,'due_date',ev,root+'due_date',issue)
	for(const key of ['supplier','customer']) party(doc[key],ev,root+key)
	if(del) {
		date(del,'actual_date',ev,root+'delivery/actual_date')
		if(!countryKnown(del.country)) ev.block(root+'delivery/country','IDENTITY_CHARACTER')
	}
	if(doc.payment_means) {
		const means=doc.payment_means,p=root+'payment_means/'
		if(!['30','58'].includes(means.code)) ev.block(p+'code','SERVICE_CONFLICT')
		for(const [key,check,...args] of [
			['account_iban',iban],['bic',bic,false],['account_name',freeText,140,{required:false}]
		]) check(means,key,ev,p+key,...args)
		if(means.payment_id !== undefined) reference(means.payment_id,ev,p+'payment_id')
	}

	const scale=currency(doc,ev,root+'currency'),dp=clash?null:scale,
	opts={invoice:true}
	const setSum=(row,key,value,p,rule,conflict,opt)=>
		rollup(row,key,value,dp,ev,p+'/'+key,rule,conflict,{...opts,optional:opt})
	const groups=new Map(),codes=new Set(),ids=new Set()
	let nGroups=0
	function readTax(row,p,sub) {
		const {tax}=row,at=p+'/tax',code=tax?.category
		if(!sub && code) codes.add(code)
		if(!CATEGORIES.includes(code)) return ev.block(at,'VAT_CATEGORY_MISSING','47')
		const data=readRate(tax,ev,at,vatFamily(code)+(row.charge === undefined?'-05':row.charge?'-07':'-06'))
		const key=data?keyOf(data):code+':invalid'
		let g=groups.get(key)
		if(!g && (!sub || !data)) {
			if(data && ++nGroups>MAX.groups) limit(root+'tax_subtotals')
			groups.set(key,g={sources:[],code,facts:!!data})
		}
		if(!g || (sub && g.row)) {
			ev.block(p,vatError,vatFamily(code)+'-01')
			readReason(tax,at,code,ev)
		} else {
			if(sub) Object.assign(g,{row,path:p})
			g.sources.push([tax,at])
		}
		return data
	}
	function adjust(row,p) {
		freeText(row,'reason',ev,p+'/reason',128)
		const at=p+'/amount'
		return row.amount.startsWith('-')?ev.block(at,'ADJUSTMENT_INVALID'):money(row,'amount',dp,ev,at,opts)
	}
	const items=lines.map((row,i)=>{
		const p=root+'lines/'+i,tax={index:i,...readTax(row,p)},
		{line_id:id,unit_code,quantity:qtyText,price_base_quantity:baseText}=row
		reference(id,ev,p+'/line_id')
		if(ids.has(id)) ev.block(p+'/line_id','DUPLICATE_LINE_ID')
		ids.add(id)
		freeText(row,'name',ev,p+'/name',200)
		if(!units.has(unit_code)) ev.block(p+'/unit_code','IDENTITY_CHARACTER')
		const qty=decimal(qtyText,6,9),base=decimal(baseText ?? '1',6,9)
		if(!qty || !base) ev.block(p,extError)
		const price=money(row,'unit_price',dp,ev,p+'/unit_price'),
		amounts=[0n,0n],items=row[adjKey] ?? []
		let valid=true
		if(!items.length) delete row[adjKey]
		for(const [i,item] of items.entries()) {
			const n=adjust(item,p+'/'+adjPath+i)
			if(n === null) valid=false
			else amounts[Number(item.charge)]+=n
		}
		if(!qty || !base || price === null || !valid) return tax
		const at=p+'/'+extKey,net=invoiceRatio(qty*price,base,dp),
		[off,on]=amounts,ext=(net ?? 0n) -off+on
		const defect=net === null?'AMOUNT_PRECISION':ext<0n?'ADJUSTMENT_INVALID':
			[net,off,on,ext].some(n=>n>MAX_LINE)?'AMOUNT_LIMIT':null
		if(defect) {
			ev.block(at,defect)
			return tax
		}
		setSum(row,extKey,ext,p,extRule,extError)
		return {...tax,quantity_scaled:qty,base_quantity_scaled:base,
			unit_price_minor:price,allowances_minor:off,charges_minor:on,extension_minor:ext}
	})
	const edits=charges.map((row,index)=>{
		const p=root+adjPath+index
		return {index,charge:row.charge,amount_minor:adjust(row,p),...readTax(row,p)}
	})

	subs?.forEach((row,i)=>readTax(row,taxPath+i,true))
	for(const [key,required] of [['supplier',['K','AE','S','Z']],['customer',['K','AE']]]) {
		const code=required.find(code=>codes.has(code))
		if(code && doc[key].vat_id === undefined) ev.block(root+key+'/vat_id','VAT_ID_MISSING',vatFamily(code)+'-02')
	}
	if(codes.has('K') && (!del || del.country === doc.supplier.address.country)) {
		ev.block(root+'delivery','VAT_EXEMPTION_MISSING','IC-12')
	}
	for(const g of groups.values()) {
		const {code,sources:srcs,path:p,row}=g,at=p?p+'/tax':srcs[0][1]
		if(subs && !row && g.facts) ev.block(at,vatError)
		if(code === 'O' && codes.size>1) ev.block(at,'VAT_RATE_CONFLICT','O-11')
		const rule=g.rule=vatFamily(code)+'-10'
		const data=g.facts={}
		for(const [tax,p] of srcs) if(readReason(tax,p,code,ev,data)) g.conflict=true
		if(exemption[code] && !Object.keys(data).length) ev.block(at,'VAT_EXEMPTION_MISSING',rule)
	}

	const header=root+'totals',payable=header+'/payable_amount'
	const [prepaid,round]=['prepaid_amount','rounding_amount'].map((key,i)=>totals[key] === undefined?0n:
		money(totals,key,dp,ev,header+'/'+key,{...opts,signed:!!i,cap:MAX_TOTAL}))
	const out=dp === null?{}:invoiceCalculation(doc.currency,dp,items,edits,prepaid,round),
	{calculation:calc,totals:sum,failures}=out
	for(const {index,extension_minor,category,rate_bps,...basis} of items) {
		if(extension_minor !== undefined && decimal(lines[index][extKey],dp) === extension_minor)
			ev.pass(root+'lines/'+index+'/'+extKey,extRule,sum?undefined:{line_basis:wire({currency:doc.currency,...basis})})
	}
	if(!sum && !failures?.size) ev.unavailable(payable,'UBL_TOTAL','INVOICE_AMOUNTS')
	if(!calc) return null
	for(const defect of failures) ev.block(payable,defect)
	if(sum) approvalMatches(req.approved_total_minor_by_currency,sum,ev)
	opts.checkOnly=!sum
	opts.tolerant=ev.tolerance()
	for(const field of invoiceTotals) {
		const key=field+'_amount',n=calc[(field === 'line_extension'?'line_total':field) +'_minor'],
		opt=!n && ['allowance_total','charge_total'].includes(field)
		if(n === null || field === 'payable' && failures.has('PAYABLE_CONFLICT')) continue
		setSum(totals,key,n,header,field === 'tax'?'UBL_TAX_AMOUNT':'UBL_TOTAL',
			field === 'payable'?'PAYABLE_CONFLICT':'CONTROL_TOTAL_CONFLICT',opt)
	}
	let next=subs?.length ?? 0
	const subtotals=calc.vat_groups.map(tax=>{
		const g=groups.get(keyOf(tax)),p=g.path ?? taxPath+next++,
		{category,rate_bps:rate}=tax,row=g.row ?? {tax:{category}}
		if(!sum && !g.row) return
		if(!g.row && rate !== null) {
			if(rate) row.tax.rate=decimalText(rate,2,0)
			else ev.change(row.tax,'rate','0',p+'/tax/rate','VAT_RATE_ZERO',vatFamily(category)+'-05')
		}
		if(sum && !g.conflict) for(const [key,value] of Object.entries(g.facts)) {
			for(const [src,at] of g.sources) if(src !== row.tax)
				ev.change(src,key,undefined,at+'/'+key,alignment,g.rule)
			ev.change(row.tax,key,value,p+'/tax/'+key,alignment,g.rule)
		}
		for(const [key,n,rule] of [
			['taxable_amount',tax.taxable_minor,'UBL_TAXABLE'],['tax_amount',tax.tax_minor,'UBL_TAX_AMOUNT']
		]) if(n !== null) setSum(row,key,n,p,rule,vatError)
		return row
	})
	if(!sum) return null
	Object.assign(doc,{tax_subtotals:subtotals,totals})
	return out
}
