import {
	API,AUDIT,bytes,citation,FORMATS,HONESTY,MAX,messageFor,models,POLICIES,PROFILES,
	requestSchema,SCHEMA,shape,UBL,
} from './payment-einvoice-heal-schema.mjs'
import {decodeXml} from './payment-einvoice-heal-read.mjs'
import {emitDocument} from './payment-einvoice-heal-write.mjs'
import {healInvoice} from './payment-einvoice-heal-invoice.mjs'
import {healPayment} from './payment-einvoice-heal-payment.mjs'
import {currency,minorMap,ordered,wire} from './payment-einvoice-heal-values.mjs'

const bad=()=>{throw Error('Invalid document')}
export const compare=(a,b)=>ordered(a.path,b.path) || ordered(a.rule,b.rule)

function auditFor({profile,input_format,repair_policy},pathFor) {
	const edits=[],blocks=[],rows=[]
	function check(path,rule,outcome,info,vat) {
		path=pathFor?.(path) ?? path
		if(outcome === 'pass') {
			const prior=rows.find(r=>r.path === path && r.rule === rule && r.outcome === 'repaired')
			if(prior) return Object.assign(prior,info)
		}
		if(path.length>MAX.path || rows.length === MAX.checks) bad()
		const row={path,rule,citation:citation(rule,path,profile,vat)}
		rows.push({...row,outcome,...info})
		return row
	}
	return {
		profile,format:input_format,approval:false,
		tolerance() {return repair_policy === 'header_drift' && this.approval && !blocks.length},
		change(row,key,after,path,rule,vat) {
			const before=row[key]
			if(before === after) return
			if(edits.length === MAX.repairs) bad()
			edits.push({...check(path,rule,'repaired',null,vat),before:before ?? null,after:after ?? null})
			if(after === undefined) delete row[key]
			else row[key]=after
		},
		block(path,rule,vat) {
			if(blocks.length === MAX.defects) bad()
			blocks.push({...check(path,rule,'blocked',null,vat),severity:'blocking',message:messageFor(rule)})
			return null
		},
		pass(path,rule,info) {check(path,rule,'pass',info)},
		unavailable(path,rule,prerequisite) {check(path,rule,'not_evaluable',{prerequisite})},
		evidence() {
			edits.sort(compare)
			blocks.sort(compare)
			rows.sort((a,b)=>compare(a,b) || ordered(a.outcome,b.outcome))
			return {repairs:edits,blocking_defects:blocks,checks:rows}
		},
	}
}

function readInput(req,canon) {
	const {profile,input_format:format,document:doc,repair_policy='strict',
		seen_message_ids:history=[],approved_total_minor_by_currency:approved={}}=req ?? {}
	if(!PROFILES.includes(profile) || !FORMATS.includes(format) || !POLICIES.includes(repair_policy)) bad()
	shape(req,requestSchema(profile,format),bad,false)
	if(history.some(id=>!/^[A-Za-z0-9 /?:().,'+\-]{1,35}$/u.test(id) || id.trim() !== id) || !minorMap(approved)) bad()
	if(bytes(canon)>MAX.bytes) bad()
	if(format === 'json') return {document:JSON.parse(canon).document,conflicts:[]}
	const docInfo=decodeXml(doc,profile,bad,bad)
	shape(docInfo.document,models[profile],bad,false)
	return docInfo
}

export function evaluate(req,docInfo) {
	const ev=auditFor(req,docInfo.pathFor)
	for(const [path,value] of docInfo.currencies ?? []) currency({currency:value},ev,path)
	for(const path of docInfo.conflicts) ev.block(path,'INVOICE_CURRENCY_CONFLICT')
	const result=req.profile === UBL?healInvoice(docInfo.document,req,ev,bad,docInfo.conflicts.length>0):healPayment(docInfo.document,req,ev)
	return {result,...ev.evidence()}
}

export function replayRequest(req,h) {
	const canon=h.canonicalize(req)
	const docInfo=readInput(req,canon)
	const hash=value=>h.sha256Hex(h.canonicalize(value))
	const {profile,input_format,repair_policy='strict'}=req
	const {document:doc}=docInfo,{result,...evidence}=evaluate(req,docInfo)
	const {repairs:edits,blocking_defects:blocks}=evidence,ready=!blocks.length
	if(ready && !result) bad()
	const calc=result && wire(result.calculation)
	const decision={
		doc_sha256:h.sha256Hex(canon),profile,input_format,repair_policy,
		verdict:ready?edits.length?'healed_ready':'valid_clean':'unhealable_blocked',
		submission_ready:ready,transaction_or_line_count:(doc.transactions ?? doc.lines).length,
		control_total_minor_by_currency:result?wire(result.totals):{},
		healed_payment_document_sha256:ready?hash(emitDocument(profile,doc,bad)):null,
		payment_calculation_sha256:calc?hash(calc):null,
		payments_executed:false,honesty_boundary:HONESTY,
	}
	return {
		kind:API,schema:SCHEMA,...decision,repair_count:edits.length,blocking_defect_count:blocks.length,
		payment_healing_audit_sha256:hash({schema:AUDIT,...decision,...evidence,calculation:calc}),
	}
}
