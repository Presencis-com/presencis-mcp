import {bytes,MAX,mediaType,NS,SYNTAX} from './payment-einvoice-heal-schema.mjs'
import {getField,grammar} from './payment-einvoice-heal-read.mjs'

const escapes={'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&apos;','\r':'&#13;'}
const escape=value=>String(value).replace(/[&<>"'\r]/gu,char=>escapes[char])

export function emitDocument(profile,doc,limit) {
	const {root,prefixes}=grammar(profile)
	const xmlns=prefixes.map((p,i)=>` xmlns${i?':'+p:''}="${NS[p]}"`).join('')
	function attrValue([name,key,fixed],row) {
		const value=key?row[key]:fixed === '$currency'?doc.currency:fixed === '$unit'?row.unit_code:fixed
		return ` ${name}="${escape(value)}"`
	}
	function element({name,key,value,children,attribute,many},row,rootTag=false) {
		const node=key?getField(row,key):row
		if(node === undefined || (name === 'cac:PartyTaxScheme' && node.vat_id === undefined)) return ''
		function write(item) {
			const inner=children?children.map(child=>element(child,item)).join(''):escape(value ?? item)
			if(children && !inner) return ''
			const attrs=attribute?attrValue(attribute,row):rootTag?xmlns:''
			return `<${name}${attrs}>${inner}</${name}>`
		}
		return many?node.map(write).join(''):write(node)
	}
	const xml='<?xml version="1.0" encoding="UTF-8"?>'+element(root,doc,true)
	if(bytes(xml)>MAX.bytes) limit()
	return {profile,syntax:SYNTAX[profile],media_type:mediaType(profile),xml,structured:doc}
}
