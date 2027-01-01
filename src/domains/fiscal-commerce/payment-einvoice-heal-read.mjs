import {FPS,MAX,NS,UBL} from './payment-einvoice-heal-schema.mjs'
import {scanXml} from './payment-einvoice-heal-xml.mjs'

// Leaf tags default to snake_case fields. / wraps, * repeats, ! requires.
const fieldOf=tag=>tag.replace(/([a-z])([A-Z])/gu,'$1_$2').toLowerCase()
function node(row,ubl=false) {
	const [tagRow,...kids]=typeof row === 'string'?[row]:row,
	[p,k,attr]=tagRow.split(' '),tags=p.split('/'),
	n=(tag,group)=>ubl && tag !== 'Invoice'?(group?'cac:':'cbc:') +tag:tag
	const tag=tags.pop(),many=tag.endsWith('*'),v=k?.startsWith('=')?k.slice(1):undefined,
	key=v === undefined?k ?? (kids.length?undefined:fieldOf(tag)):undefined,
	spec={name:n(many?tag.slice(0,-1):tag,kids.length),key,many,value:v}
	if(kids.length) spec.children=kids.map(c=>node(c,ubl))
	if(attr) spec.attribute=attr.split(':').map(part=>part === '-'?null:part)
	return tags.reduceRight((c,tag)=>({
		name:n(tag.replace(/!$/u,''),true),children:[c],required:tag.endsWith('!')
	}),spec)
}
const parties=(tag,key,firstAgent)=>{
	const row=[tag+' '+key,'Nm name',['PstlAdr address','StrtNm street','PstCd postal_code','TwnNm town','Ctry country']],
	account=[tag+'Acct '+key,'Id/IBAN iban'],agent=[tag+'Agt '+key,'FinInstnId/BICFI bic']
	return firstAgent?[agent,row,account]:[row,account,agent]
}
const pain=node(['Document',['CstmrCdtTrfInitn',
	['GrpHdr','MsgId message_id','CreDtTm created_at','NbOfTxs number_of_transactions','CtrlSum control_sum',
		'InitgPty/Nm initiating_party_name'],
	['PmtInf','PmtInfId payment_information_id','PmtMtd payment_method',
		'NbOfTxs payment_number_of_transactions','CtrlSum payment_control_sum',
		'PmtTpInf/SvcLvl/Cd service_level','ReqdExctnDt/Dt execution_date',
		...parties('Dbtr','debtor'),'ChrgBr charge_bearer',
		['CdtTrfTxInf* transactions',['PmtId','InstrId instruction_id','EndToEndId'],
			'Amt/InstdAmt amount Ccy:currency',...parties('Cdtr','creditor',true),'RmtInf/Ustrd remittance']
	]
]])
const ukParty=['Name','SortCode','AccountNumber']
const uk=node(['FasterPaymentsInstruction','MessageId','CreatedAt','ExecutionDate',
	['Debtor debtor',...ukParty],'NumberOfTransactions','ControlSum control_sum currency:-:GBP',
	['Payment* transactions','EndToEndId','Amount amount currency:currency',['Creditor creditor',...ukParty],'Reference']
])

const taxKey='totals.tax_amount',
	cash=(tag,key=fieldOf(tag))=>tag+' '+key+' currencyID:-:$currency',
	vat='TaxScheme!/ID =VAT',country='Country/IdentificationCode country'
const tax=(tag,...exemptions)=>[tag+' tax','ID category','Percent rate',...exemptions,vat],
	adjust=['AllowanceCharge* allowances_charges','ChargeIndicator charge','AllowanceChargeReason reason',cash('Amount')]
const party=role=>['Accounting'+role+'Party '+role.toLowerCase(),['Party',
	'EndpointID endpoint_id schemeID:endpoint_scheme',
	['PostalAddress address','StreetName street','CityName town','PostalZone postal_code',country],
	['PartyTaxScheme','CompanyID vat_id',vat],
	['PartyLegalEntity','RegistrationName legal_name','CompanyID registration_id']
]]
const invoice=node(['Invoice','CustomizationID','ProfileID','ID invoice_id',
	'IssueDate','DueDate','InvoiceTypeCode','DocumentCurrencyCode currency','BuyerReference',
	party('Supplier'),party('Customer'),
	['Delivery delivery','ActualDeliveryDate actual_date','DeliveryLocation/Address/'+country],
	['PaymentMeans payment_means','PaymentMeansCode code','PaymentID',
		['PayeeFinancialAccount','ID account_iban','Name account_name','FinancialInstitutionBranch/ID bic']],
	[...adjust,tax('TaxCategory')],
	['TaxTotal',cash('TaxAmount',taxKey),['TaxSubtotal* tax_subtotals',
		cash('TaxableAmount'),cash('TaxAmount'),
		tax('TaxCategory','TaxExemptionReasonCode exemption_code','TaxExemptionReason exemption_reason')]],
	['LegalMonetaryTotal totals',...'LineExtension TaxExclusive TaxInclusive AllowanceTotal ChargeTotal Prepaid'.split(' ')
		.map(tag=>cash(tag+'Amount')),cash('PayableRoundingAmount','rounding_amount'),cash('PayableAmount')],
	['InvoiceLine* lines','ID line_id','InvoicedQuantity quantity unitCode:unit_code',cash('LineExtensionAmount'),
		adjust,['Item','Name',tax('ClassifiedTaxCategory')],
		['Price',cash('PriceAmount','unit_price'),'BaseQuantity price_base_quantity unitCode:-:$unit']]
],true)

export function grammar(rail) {
	return rail === UBL?{root:invoice,prefixes:['u','cac','cbc']}
		:rail === FPS?{root:uk,prefixes:['f']}:{root:pain,prefixes:['p']}
}
export const qualified=(n,prefix)=>n.includes(':')?n:prefix+':'+n
export const getField=(row,key)=>key === taxKey?row?.totals?.tax_amount:row?.[key]
function setField(row,key,v) {
	if(key === taxKey) (row.totals??={}).tax_amount=v
	else row[key]=v
}

export function decodeXml(src,rail,bad,limit) {
	const {root,prefixes:ns}=grammar(rail),doc={},paths=new Map(),clashes=[],
	tagOf=({name:n})=>qualified(n,ns[0])
	const qname=node=>ns.find(prefix=>NS[prefix] === node.uri)+':'+node.local,
	tree=scanXml(src,ns,bad,limit)
	if(qname(tree) !== tagOf(root)) bad()

	let ccys,derivedPath
	function walk(spec,xml,row,ptr,p,item=false) {
		const {key,children:kids,attribute:attr,value:v}=spec,
		at=key && !item?ptr+'/'+key.replace('.','/'):ptr
		if(key || item) paths.set(at,p)
		if(xml && (xml.attrs.size !==+!!attr || !!kids !== !!xml.children.length)) bad()
		if(xml && attr) {
			const [n,k,fix]=attr,d=xml.attrs.get(n)
			if(d === undefined) bad()
			if(k) {
				row[k]=d
				paths.set(ptr+'/'+k,p+'/@'+n)
			} else if(fix === '$currency') {
				if(!/^[A-Za-z]{3}$/u.test(d)) bad()
				const upper=d.toUpperCase(),path=p+'/@'+n
				if(upper !== doc.currency?.toUpperCase()) clashes.push(path)
				else if(upper !== d) (ccys??=[]).push([path,d])
			} else if(d !== (fix === '$unit'?row.unit_code:fix)) bad()
		}
		if(!kids) {
			if(!xml) return
			const d=xml.text
			if(v !== undefined) {
				if(d !== v) bad()
			} else {
				if(key === 'charge' && d !== 'true' && d !== 'false') bad()
				setField(row,key,key === 'charge'?d === 'true':d)
			}
			return
		}

		const out=key && !item?row[key] ?? {}:row
		if(key && !item && xml) row[key]=out
		const src=xml?.children ?? [],names=src.map(qname)
		let i=0
		for(const c of kids) {
			const n=tagOf(c),next=p+'/'+n+ (c.name === 'PmtInf'?'[1]':'')
			if(!c.many) {
				if(names[i] === n) walk(c,src[i++],out,at,next)
				else if(!c.required && c.value === undefined) walk(c,undefined,out,at,next)
				else if(xml) bad()
				continue
			}
			const list=at+'/'+c.key,rows=[],cap=c.key === 'tax_subtotals'?MAX.groups:MAX.items
			paths.set(list,next)
			while(names[i] === n) {
				if(rows.length === cap) limit()
				const row={}
				walk(c,src[i++],row,list+'/'+rows.length,next+'['+ (rows.length+1)+']',true)
				rows.push(row)
			}
			if(rows.length) out[c.key]=rows
			if(c.key === 'tax_subtotals') derivedPath=ptr=>{
				const i=+/^\/document\/tax_subtotals\/(\d+)\//u.exec(ptr)?.[1]
				if(i>=rows.length) {
					walk(c,undefined,{},list+'/'+i,next+'['+ (i+1)+']',true)
					return paths.get(ptr)
				}
			}
		}
		if(i !== src.length) bad()
	}
	walk(root,tree,doc,'/document','/'+tagOf(root))
	if(rail !== UBL) {
		doc.debtor??={}
		for(const row of doc.transactions ?? []) row.creditor??={}
	}
	const pathFor=ptr=>paths.get(ptr) ?? derivedPath?.(ptr)
	return {document:doc,pathFor,conflicts:clashes,currencies:ccys}
}
