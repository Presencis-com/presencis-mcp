import {
	API,auditArtifactSchema,documentArtifactSchema,documentSchema,HELP,HONESTY,MAX,PARSE,PATH,SCHEMA,
} from './payment-einvoice-heal-schema.mjs'
import {bindPaymentEinvoiceHeal} from './payment-einvoice-heal-bind.mjs'
import {auditMatches,documentMatches,receiptIntegersHold,receiptInvariantsHold} from './payment-einvoice-heal-verify.mjs'

const artifacts=[
	['healed_payment_document',documentArtifactSchema,documentMatches,receipt=>receipt.submission_ready === true],
	['payment_healing_audit',auditArtifactSchema,auditMatches,()=>true,['payments_executed']],
].map(([field,schema,matches,due,alwaysFalse])=>({
	fields:{[field]:schema},digestField:field+'_sha256',matches,due,...(alwaysFalse?{alwaysFalse}:{}),
}))

export const paymentEinvoiceHeal={
	type:'stateless',api:API,units:4,
	catalog:{name:'Payment and invoice healing',domain:'fiscal-commerce',note:HELP,limit:'Up to 128 payments or invoice lines'},
	release:{keywords:['payment-einvoice-heal'],scopeNote:HONESTY,capabilityDomain:'fiscal-commerce'},
	operations:[{
		path:PATH,kind:API,schema:SCHEMA,method:'healPaymentOrEinvoice',tool:'heal_payment_or_einvoice',
		command:'heal-payment-einvoice',label:'Payment or invoice',parse:PARSE,maxResponseBytes:MAX.response,
		documentSchema,documentDescription:documentSchema.description,toolDescription:HELP+' '+HONESTY,
		echoes:['profile','input_format'],bind:bindPaymentEinvoiceHeal,
		verifier:{
			graded:true,alwaysFalse:['payments_executed'],
			integers:[{description:'bound exact counts and totals',holds:receiptIntegersHold}],
			invariants:[{description:'validate the decision',holds:receiptInvariantsHold}],
			artifacts,
		},
		cli:{help:HELP},release:{exampleFile:'payment-einvoice-heal.json',boundary:HONESTY},
	}],
}
