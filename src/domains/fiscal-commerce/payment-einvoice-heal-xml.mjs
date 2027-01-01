import {bytes,MAX,NS} from './payment-einvoice-heal-schema.mjs'

export const invalidXmlChar=/[^\x09\x0a\x0d\x20-\ud7ff\ue000-\ufffd\u{10000}-\u{10ffff}]/u
const name='[A-Za-z_][\\w.-]*(?::[A-Za-z_][\\w.-]*)?',ws='[ \\t\\n]'
const openTag=new RegExp('<('+name+')','y')
const closeTag=new RegExp('</('+name+')'+ws+'*>','y')
const attribute=new RegExp(`${ws}+(${name})${ws}*=${ws}*(?:"([^"<]*)"|'([^'<]*)')`,'y')
const tagEnd=/[ \t\n]*(\/?)>/y
const option=(key,value)=>`${ws}+${key}${ws}*=${ws}*(?:"${value}"|'${value}')`
const header=new RegExp('^<\\?xml'+option('version','1\\.0')+
	'('+option('encoding','UTF-8')+')?('+option('standalone','(?:yes|no)')+')?'+ws+'*\\?>','u')
const white=/^[ \t\n\r]*$/u
const entities={amp:'&',lt:'<',gt:'>',quot:'"',apos:"'"}

function unescape(raw,bad) {
	return raw.replace(/&(?:(amp|lt|gt|quot|apos)|#(?:([0-9]{1,8})|x([0-9A-Fa-f]{1,8})));|&/gu,
	(_,name,digits,hex)=>{
			if(name) return entities[name]
			const scalar=digits?+digits:hex?Number.parseInt(hex,16):Infinity
			if(scalar>0x10ffff) bad()
			const char=String.fromCodePoint(scalar)
			if(invalidXmlChar.test(char)) bad()
			return char
		})
}

export function scanXml(text,ns,bad,limit) {
	if(bytes(text)>MAX.bytes) limit()
	if(invalidXmlChar.test(text)) bad()
	const src=text.replace(/\r\n?/gu,'\n'),approved=ns.map(prefix=>NS[prefix])
	const stack=[]
	let pos=header.exec(src)?.[0].length ?? 0,root
	let elements=0,attrs=0,nsCount=0,totalLeaf=0
	function take(token) {
		token.lastIndex=pos
		const match=token.exec(src)
		if(match) pos=token.lastIndex
		return match
	}

	while(pos<src.length) {
		const owner=stack.at(-1)
		if(src[pos] !== '<') {
			const next=src.indexOf('<',pos)
			const end=next<0?src.length:next,raw=src.slice(pos,end)
			pos=end
			if(!owner || owner.children.length) {
				if(!white.test(raw)) bad()
			} else {
				if(raw.includes(']]>')) bad()
				owner.text=unescape(raw,bad)
			}
			continue
		}
		const end=take(closeTag)
		if(end) {
			if(end[1].length>MAX.qname) limit()
			if(owner?.qname !== end[1]) bad()
			if(!owner.children.length) {
				const size=bytes(owner.text)
				totalLeaf+=size
				if(size>MAX.leaf || totalLeaf>MAX.text) limit()
			}
			stack.pop()
			continue
		}
		const tag=take(openTag)?.[1]
		if(!tag || (root && !owner)) bad()
		if(++elements>MAX.elements || stack.length === MAX.depth || tag.length>MAX.qname) limit()
		const scope=new Map(owner?.scope),names=new Set(),attrMap=new Map()
		for(let match; (match=take(attribute));) {
			const [,key,double,single]=match,raw=double ?? single
			if(names.size === MAX.attributes || ++attrs>MAX.allAttributes || key.length>MAX.qname || raw.length>MAX.attribute) limit()
			if(names.has(key)) bad()
			names.add(key)
			const value=unescape(raw.replace(/[\n\t]/gu,' '),bad)
			if(key === 'xmlns' || key.startsWith('xmlns:')) {
				if(++nsCount>MAX.namespaces) limit()
				const prefix=key === 'xmlns'?'':key.slice(6)
				if(/^xml/iu.test(prefix) || !approved.includes(value)) bad()
				scope.set(prefix,value)
			} else {
				if(key.includes(':')) bad()
				attrMap.set(key,value)
			}
		}
		const finish=take(tagEnd)
		if(!finish) bad()
		const colon=tag.indexOf(':'),uri=scope.get(colon<0?'':tag.slice(0,colon))
		if(!approved.includes(uri)) bad()
		const node={qname:tag,uri,local:tag.slice(colon+1),attrs:attrMap,children:[],scope,text:''}
		if(owner) {
			if(!white.test(owner.text)) bad()
			owner.children.push(node)
		} else root=node
		if(!finish[1]) stack.push(node)
	}
	if(!root || stack.length) bad()
	return root
}
