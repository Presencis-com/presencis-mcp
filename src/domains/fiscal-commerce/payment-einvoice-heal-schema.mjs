import {CURRENCY_EXPONENTS as exps,MAX_AMOUNT,MAX_MINOR} from './obligation-netting-schema.mjs'
import {conforms} from './three-way-reconcile-input.mjs'
import {array,choice as one,digest,fixed,integer,keyed,nullable,record} from './three-way-reconcile-schema.mjs'
import {sample,caughtSample} from './payment-einvoice-heal-tables.mjs'

export const API='payment_einvoice_heal'
export const PATH='/v1/finance/payment-einvoice-heal'
export const SCHEMA='presencis-payment-einvoice-heal-v1'
export const AUDIT='presencis-payment-healing-audit-v1'
export const PARSE={exactNumbers:true,exactIntCode:`invalid_${API}_request`,responseExactNumbers:true}
export const HELP='Check and convert a payment or invoice.'
export const HONESTY='This result checks and converts the document you supplied against the supported payment or invoice profile. Submission readiness means the implemented checks passed. It does not confirm account ownership, bank reachability, recipient acceptance, available funds, tax treatment or legal compliance. No payment was initiated, no invoice was sent and no money was moved. A blocked result supplies no submission document.'

export const ISO='iso20022_pain001',SEPA='sepa_sct',FPS='uk_fps',UBL='peppol_ubl_invoice'
export const PROFILES=[ISO,SEPA,FPS,UBL]
export const FORMATS=['json','xml']
export const POLICIES=['strict','header_drift']
export const VERDICTS=['valid_clean','healed_ready','unhealable_blocked']
export const CUSTOMIZATION='urn:cen.eu:en16931:2017#compliant#urn:fdc:peppol.eu:2017:poacc:billing:3.0'
export const PROFILE_ID='urn:fdc:peppol.eu:2017:poacc:billing:01:1.0'
const ublNS='urn:oasis:names:specification:ubl:schema:xsd:'
export const NS={
	p:'urn:iso:std:iso:20022:tech:xsd:pain.001.001.09',
	f:'urn:presencis:finance:uk-fps-instruction:1',
	u:ublNS+'Invoice-2',cac:ublNS+'CommonAggregateComponents-2',
	cbc:ublNS+'CommonBasicComponents-2'
}
const pain='pain.001.001.09'
export const SYNTAX={[ISO]:pain,[SEPA]:pain,[FPS]:'uk-fps-instruction-v1',[UBL]:'ubl-2.1-invoice'}
export const mediaType=rail=>rail === FPS?'application/json':'application/xml'
export const MAX={
	bytes:262144,depth:24,elements:4096,attributes:12,allAttributes:8192,namespaces:8,
	qname:96,attribute:512,leaf:4096,text:196608,items:128,adjustments:128,
	groups:32,repairs:1536,defects:1024,checks:2048,path:384,
	response:1048575
}
export const MAX_LINE=BigInt(MAX_AMOUNT),MAX_TOTAL=BigInt(MAX_MINOR)
const encoder=new TextEncoder()
export const bytes=value=>encoder.encode(value).length
export const {hasOwn:own}=Object
export const end='$'
export const minorPattern='^(?:0|[1-9][0-9]{0,14})'+end
const minor={type:'string',pattern:minorPattern}
export {digest}
export const text=(max,pattern=`^[\\s\\S]{1,${max}}`+end)=>
	({type:'string',minLength:1,maxLength:max,pattern})
export const object=(props,opt=[])=>({
	...record(props),required:Object.keys(props).filter(key=>!opt.includes(key))
})

function fields(pairs) {
	const props={},opt=[]
	for(let [k,v] of Object.entries(pairs)) {
		if(k.endsWith('?')) opt.push(k=k.slice(0,-1))
		props[k]=typeof v === 'number'?text(v):v
	}
	return object(props,opt)
}
const id=35,name=140,date=10,currency=3,amount=22,coord=64,country=2,
	address=fields({street:70,town:id,postal_code:16,country}),
	party=fields({'name?':name,'iban?':coord,'bic?':16,'address?':address})
const ukParty=fields({'name?':name,'sort_code?':16,'account_number?':16}),
	header={message_id:id,created_at:24,execution_date:date},
	count=text(15,'^[0-9]{1,15}'+end)
const controls={'number_of_transactions?':count,'control_sum?':amount},
	txn={end_to_end_id:id,currency,amount},items=pairs=>array(fields(pairs),1,MAX.items)
const iso=fields({
	...header,initiating_party_name:name,payment_information_id:id,'payment_method?':one(['TRF']),
	'service_level?':one(['SEPA']),'charge_bearer?':one(['SLEV','SHAR','DEBT','CRED']),debtor:party,
	...controls,'payment_number_of_transactions?':count,'payment_control_sum?':amount,
	transactions:items({...txn,'instruction_id?':id,creditor:party,'remittance?':280})
})
const fps=fields({
	...header,debtor:ukParty,...controls,
	transactions:items({...txn,creditor:ukParty,reference:36})
})

export const CATEGORIES=['S','Z','E','AE','K','G','O']
const tax=fields({'category?':one(CATEGORIES),'rate?':6,'exemption_reason?':256,'exemption_code?':coord})
const invParty=fields({
	'legal_name?':name,endpoint_id:coord,endpoint_scheme:one(['0088']),registration_id:coord,'vat_id?':32,address
})
const adjList=pairs=>array(fields(pairs),0,MAX.adjustments),
	adj={charge:{type:'boolean'},amount,reason:128}
export const invoiceTotals='line_extension allowance_total charge_total tax_exclusive tax tax_inclusive payable'.split(' ')
const totals=[...invoiceTotals.slice(0,-1),'prepaid','payable']
export const invoiceMinorKeys=['line_total',...invoiceTotals.slice(1,-1),'prepaid','rounding','payable'].map(key=>key+'_minor')
const invoice=fields({
	'customization_id?':256,'profile_id?':256,invoice_id:id,issue_date:date,due_date:date,
	'invoice_type_code?':one(['380']),currency,buyer_reference:id,supplier:invParty,customer:invParty,
	'delivery?':fields({actual_date:date,country}),
	'payment_means?':fields({code:one(['30','58']),account_iban:coord,'account_name?':name,'bic?':16,'payment_id?':id}),
	lines:items({
		line_id:id,name:200,quantity:16,unit_code:3,unit_price:amount,'price_base_quantity?':16,
		'line_extension_amount?':amount,'tax?':tax,'allowances_charges?':adjList(adj)
	}),
	'allowances_charges?':adjList({...adj,'tax?':tax}),
	'tax_subtotals?':array(fields({tax,'taxable_amount?':amount,'tax_amount?':amount}),0,MAX.groups),
	'totals?':fields({...keyed(totals.map(key=>key+'_amount?'),amount),'rounding_amount?':23})
})

export const models={[ISO]:iso,[SEPA]:iso,[FPS]:fps,[UBL]:invoice}
const codes=Object.keys(exps)
export const totalMap=object(keyed(codes,minor),codes)
const history={...array(text(id),0,MAX.items),uniqueItems:true}
export function requestSchema(rail,fmt) {
	return fields({
		profile:fixed(rail),input_format:fixed(fmt),
		document:fmt === 'json'?models[rail]:{type:'string',maxLength:MAX.bytes},
		'repair_policy?':one(POLICIES),'approved_total_minor_by_currency?':totalMap,
		...(rail === UBL?{}:{'seen_message_ids?':history})
	})
}
export const documentSchema={
	type:'object',description:'Payment or invoice with a declared profile and format.',
	examples:[sample,caughtSample],
	oneOf:PROFILES.flatMap(rail=>FORMATS.map(fmt=>requestSchema(rail,fmt)))
}
function struct(s) {
	if(s.enum) return {type:s.type}
	if(s.properties) return {...s,properties:Object.fromEntries(
	Object.entries(s.properties).map(([key,child])=>[key,struct(child)]),
	)}
	return s.items?{...s,items:struct(s.items)}:s
}
export function shape(value,schema,invalid,semantics=true) {
	if(!conforms(value,semantics?schema:struct(schema))) invalid()
}

const rules=list=>list.trim().split(/\s+/u).flatMap(row=>{
	const [prefix,...suffixes]=row.split('/')
	return suffixes.length?suffixes.map(suffix=>prefix+'_'+suffix):row
})
const REPAIRS=rules(`
	IBAN_CANONICAL BIC/UPPERCASE/BRANCH_XXX UK/SORT_CANONICAL/ACCOUNT_CANONICAL
	CURRENCY_UPPERCASE AMOUNT_SCALE DATE_CANONICAL TEXT/LATIN/CONTROL/SPACE/SYMBOL
	TX_COUNT CONTROL_SUM PAYMENT_METHOD SEPA/SERVICE/CHARGES
	UBL/CUSTOMIZATION/PROFILE/TYPE/LINE_EXTENSION/TAXABLE/TAX_AMOUNT/TOTAL VAT/RATE_ZERO/REASON_ALIGNMENT
`)
const limits='amount unit_price line_extension_amount control_sum payable_amount prepaid_amount rounding_amount'
const names='name legal_name initiating_party_name account_name reason street postal_code town'
const identifiers=names+' country unit_code registration_id message_id payment_information_id end_to_end_id instruction_id invoice_id buyer_reference payment_id line_id reference remittance'
const defects=`
	IBAN/MISSING/FORMAT/COUNTRY_LENGTH/CHECKSUM: iban account_iban
	BIC/MISSING/FORMAT: bic
	UK_SORT_FORMAT: sort_code
	UK_ACCOUNT_FORMAT: account_number
	NAME_MISSING: ${names} remittance
	IDENTITY_CHARACTER TEXT_TOO_LONG: ${identifiers}
	CURRENCY/UNKNOWN/RAIL_MISMATCH INVOICE_CURRENCY_CONFLICT: currency
	AMOUNT/NONPOSITIVE/PRECISION/LIMIT ADJUSTMENT_INVALID: ${limits}
	DUPLICATE_MESSAGE_ID: message_id
	DUPLICATE_END_TO_END_ID: end_to_end_id
	DUPLICATE_LINE_ID: line_id
	SELF_PAYMENT: creditor
	DATE_INVALID: created_at execution_date issue_date due_date actual_date
	SERVICE_CONFLICT: payment_method service_level iban code
	CHARGE_BEARER_CONFLICT: charge_bearer
	CONTROL_TOTAL_CONFLICT: ${'control_sum payment_control_sum '+invoiceTotals.map(key=>key+'_amount').join(' ')}
	APPROVED_TOTAL_CONFLICT: approval
	LINE_EXTENSION_CONFLICT: line_extension_amount line
	VAT_CATEGORY_MISSING: tax
	VAT_RATE_CONFLICT: tax rate
	VAT_EXEMPTION_MISSING: tax delivery
	VAT_EXEMPTION_CONFLICT: exemption_reason exemption_code
	VAT_BREAKDOWN_CONFLICT: tax tax_amount taxable_amount subtotal
	VAT_ID_MISSING: vat_id
	ENDPOINT_INVALID: endpoint_id
	PROFILE_ID_CONFLICT: profile_id invoice_type_code
	CUSTOMIZATION_ID_CONFLICT: customization_id
	PAYABLE_CONFLICT: payable_amount
	ROUNDING_UNSUPPORTED: rounding_amount
`.trim().split(/\n\s*/u)
export const defectFields=Object.fromEntries(defects.flatMap(row=>{
	const [ids,fields]=row.split(': ')
	return rules(ids).map(id=>[id,fields.split(' ')])
}))
const DEFECTS=Object.keys(defectFields)
const CHECKS=[...REPAIRS,...DEFECTS],OUTCOMES=['pass','repaired','blocked','not_evaluable']
const amountTags=invoiceTotals.map(key=>key.replaceAll('_','')+'amount')
const standardsByRule={
	IBAN:'ISO7064-MOD97-10',BIC:'ISO9362',UK:'UK-FPS',CURRENCY:'ISO4217',AMOUNT:'ISO4217',
	INVOICE:'ISO4217',SEPA:'EPC-SCT',ENDPOINT:'GS1-GLN'
}
const standards={[ISO]:'ISO20022-PAIN001',[SEPA]:standardsByRule.SEPA,[FPS]:standardsByRule.UK},
	co=index=>'EN16931-BR-CO-'+ (10+index)
const br=n=>'EN16931-BR-'+n
export const vatFamily=code=>code === 'K'?'IC':code
export function citation(rule,path,p,vat) {
	if(vat) return br(vat)
	const standard=standardsByRule[rule.split('_',1)[0]] ?? standards[p]
	if(standard) return standard
	if(/TaxSubtotal|tax_subtotals/u.test(path)) return co(7)
	const key=path.slice(path.lastIndexOf('/')+1).replace(/^cbc:/u,'').replaceAll('_','').toLowerCase(),
	index=amountTags.indexOf(key)
	return index<0?'UBL-2.1':co(index)
}
export const messageFor=rule=>rule === 'IBAN_CHECKSUM'?'The supplied account checksum is invalid.'
	:'The supplied document fails this check.'

const bool={type:'boolean'}
const decision={
	profile:one(PROFILES),input_format:one(FORMATS),repair_policy:one(POLICIES),verdict:one(VERDICTS),
	transaction_or_line_count:integer(1,MAX.items),control_total_minor_by_currency:totalMap,
	payment_calculation_sha256:nullable(digest),healed_payment_document_sha256:nullable(digest),
	submission_ready:bool,payments_executed:fixed(false),honesty_boundary:fixed(HONESTY)
}
export const receiptProperties={
	...decision,repair_count:integer(0,MAX.repairs),blocking_defect_count:integer(0,MAX.defects),
	payment_healing_audit_sha256:digest
}
export const managedTenant='^dev_[A-Za-z0-9_.-]{1,120}'+end
export const standaloneTenant='^(?!dev_)(?!pub[_:])[A-Za-z0-9_.-]{1,128}'+end
export const documentArtifactSchema={
	oneOf:PROFILES.map(rail=>object({
		profile:fixed(rail),syntax:fixed(SYNTAX[rail]),media_type:fixed(mediaType(rail)),
		xml:text(MAX.bytes),structured:models[rail]
	}))
}
const signed=text(16,'^(?:0|-?[1-9][0-9]{0,14})'+end),curr=one(codes)
const index=integer(0,MAX.items-1),
	catSpec={category:one(CATEGORIES),rate_bps:nullable(minor)}
const payment=object({
	type:fixed('payment'),items:items({index,currency:curr,amount_minor:minor}),
	totals_by_currency:totalMap,nominal_control_sum:text(24),transaction_count:integer(1,MAX.items)
})
const minors=keys=>keyed(keys.map(key=>key+'_minor'),minor)
const basis={...minors(['unit_price','allowances','charges']),quantity_scaled:minor,base_quantity_scaled:minor}
const invCalc=object({
	type:fixed('invoice'),currency:curr,
	lines:items({index,...catSpec,...basis,extension_minor:minor}),
	adjustments:array(object({index,charge:bool,amount_minor:minor,...catSpec}),0,MAX.adjustments),
	vat_groups:array(object({...catSpec,taxable_minor:minor,tax_minor:minor}),1,MAX.groups),
	...keyed(invoiceMinorKeys.filter(key=>key !== 'rounding_minor'),minor),
	rounding_minor:signed
})
const rows=(rules,fields,cap,opt)=>
	array(object({path:text(MAX.path),rule:one(rules),citation:text(32),...fields},opt),0,cap)
const change=nullable(text(MAX.leaf))
export const auditArtifactSchema=object({
	schema:fixed(AUDIT),doc_sha256:digest,...decision,
	repairs:rows(REPAIRS,{before:change,after:change},MAX.repairs),
	blocking_defects:rows(DEFECTS,{severity:fixed('blocking'),message:text(80)},MAX.defects),
	checks:rows(CHECKS,{outcome:one(OUTCOMES),prerequisite:one(['PAYMENT_AMOUNTS','INVOICE_AMOUNTS']),
		line_basis:object({currency:curr,...basis})},MAX.checks,['prerequisite','line_basis']),
	calculation:{anyOf:[payment,invCalc,fixed(null)]}
})
