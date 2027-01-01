import {CURRENCY_EXPONENTS as exponents,compareId as ordered} from './obligation-netting-schema.mjs'
import {decimalText,IBAN_LENGTHS,mod97} from './payment-einvoice-heal-tables.mjs'
import {MAX_LINE,MAX_TOTAL,minorPattern,own,SEPA} from './payment-einvoice-heal-schema.mjs'
import {invalidXmlChar as badChar} from './payment-einvoice-heal-xml.mjs'

const sepa=new Set('AD AL AT BE BG CH CY CZ DE DK EE ES FI FR GB GR HR HU IE IS IT LI LT LU LV MC MD ME MK MT NL NO PL PT RO RS SE SI SK SM'.split(' ')),
	countries=new Set([...IBAN_LENGTHS.keys(),...'AU CA CL CN HK IN JP KR MX MY NZ SG US VN ZA'.split(' ')])
export const countryKnown=s=>countries.has(s)
const latin=new Map([['ß','ss']])
for(const group of 'A:ÀÁÂÃÄÅ C:Ç E:ÈÉÊË I:ÌÍÎÏ N:Ñ O:ÒÓÔÕÖØ U:ÙÚÛÜ Y:ÝŸ AE:Æ OE:Œ L:Ł'.split(' ')) {
	const [val,chars]=group.split(':')
	for(const letter of chars) {
		latin.set(letter,val)
		latin.set(letter.toLowerCase(),val.toLowerCase())
	}
}
const marks={'&':' AND ','@':' AT ','–':'-','—':'-','’':"'"},
	rail=/^[A-Za-z0-9 /?:().,'+\-]+(?![\s\S])/u,minor=new RegExp(minorPattern,'u')
export {exponents as CURRENCY_EXPONENTS,decimalText,ordered}
export {BPS,powerOfTen,sumOf} from './payment-einvoice-heal-tables.mjs'
export const abs=n=>n<0n?-n:n
export const paymentCap=p=>p === SEPA?99_999_999_999n:MAX_LINE
export const wire=val=>JSON.parse(JSON.stringify(val,(_,v)=>typeof v === 'bigint'?String(v):v))

export function validInstant(str) {
	const m=/^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,3}))?Z(?![\s\S])/u.exec(str)
	if(!m || m[1].startsWith('0000')) return false
	const utc=m[1]+'.'+(m[2] ?? '').padEnd(3,'0')+'Z',time=new Date(utc)
	return Number.isFinite(+time) && time.toISOString() === utc
}
const parts=/^(-?)([0-9]{1,15})(?:\.([0-9]{1,6}))?(?![\s\S])/u
export function decimal(str,dp,whole=15,signed=false,places=6) {
	const m=typeof str === 'string' && parts.exec(str)
	if(!m || (m[1] && !signed)) return null
	const digits=m[3] ?? ''
	if(m[2].length>whole || digits.length>places || /[^0]/u.test(digits.slice(dp))) return null
	const n=BigInt(m[2]+digits.slice(0,dp).padEnd(dp,'0'))
	return m[1]?n?-n:null:n
}
export function currency(row,ev,p,need) {
	const s=/^[a-zA-Z]{3}$/u.test(row.currency)?row.currency.toUpperCase():''
	if(!own(exponents,s)) return ev.block(p,'CURRENCY_UNKNOWN')
	if(need && need !== s) return ev.block(p,'CURRENCY_RAIL_MISMATCH')
	ev.change(row,'currency',s,p,'CURRENCY_UPPERCASE')
	return exponents[s]
}
export function money(row,key,dp,ev,p,{positive,signed,cap=paymentCap(ev.profile),invoice:ubl}={}) {
	const n=decimal(row[key],dp ?? 6,15,signed || positive)
	if(positive && n !== null && n<=0n) return ev.block(p,'AMOUNT_NONPOSITIVE')
	if(dp === null) return null
	if(n === null || (ubl && dp === 3 && n%10n)) return ev.block(p,'AMOUNT_PRECISION')
	if(abs(n)>cap) return ev.block(p,'AMOUNT_LIMIT')
	if(signed && abs(n)>1n) ev.block(p,'ROUNDING_UNSUPPORTED')
	else ev.change(row,key,decimalText(n,dp,ubl?2:dp),p,'AMOUNT_SCALE')
	return n
}
export function minorMap(totals,invoice) {
	let sum=0n
	for(const [s,n] of Object.entries(totals)) {
		if(!own(exponents,s) || typeof n !== 'string' || !minor.test(n) ||
			invoice && exponents[s] === 3 && !n.endsWith('0')) return false
		sum+=BigInt(n)
	}
	return sum<=MAX_TOTAL
}
export function approvalMatches(val,totals,ev) {
	if(val === undefined) return
	ev.approval=Object.keys(val).length === Object.keys(totals).length &&
		Object.entries(totals).every(([s,amount])=>val[s] === String(amount))
	if(!ev.approval) ev.block('/approved_total_minor_by_currency','APPROVED_TOTAL_CONFLICT')
}
export function rollup(row,key,exact,dp,ev,p,rule,error,{tolerant,invoice:ubl,optional,checkOnly}={}) {
	const raw=row[key],old=decimal(raw,dp)
	if(raw === undefined && optional) return
	if(old === exact) rule='AMOUNT_SCALE'
	else if(raw !== undefined && !(tolerant && old !== null && abs(exact-old)<=1n)) {
		ev.block(p,error)
		return
	}
	if(!checkOnly) ev.change(row,key,decimalText(exact,dp,ubl?2:dp),p,rule)
}
export function fixed(row,key,val,ev,p,rule,error) {
	if(!own(row,key)) ev.change(row,key,val,p,rule)
	else if(row[key] !== val) ev.block(p,error)
}
export function date(row,key,ev,p,earliest) {
	const val=row[key].replace(/^(\d{4})(\d\d)(\d\d)(?![\s\S])/u,'$1-$2-$3')
	if(!validInstant(val+'T00:00:00Z') || earliest && val<earliest) return ev.block(p,'DATE_INVALID')
	ev.change(row,key,val,p,'DATE_CANONICAL')
	return val
}
const idError='IDENTITY_CHARACTER'
export function reference(id,ev,p,max=35) {
	if(!rail.test(id) || id.trim() !== id || !/[A-Za-z0-9]/u.test(id) || id.toUpperCase() === 'NOTPROVIDED' ||
		ev.profile === SEPA && /^\/|\/$|\/\//u.test(id)) return ev.block(p,idError)
	return id.length<=max?id:ev.block(p,'TEXT_TOO_LONG')
}
export function freeText(row,key,ev,p,max,{required:must=true,rail:ascii,remittance}={}) {
	const raw=row[key]
	if(raw === undefined && must === false) return null
	if(!raw?.trim()) return ev.block(p,'NAME_MISSING')
	if(/[\p{Cf}\u2028\u2029]/u.test(raw)) return ev.block(p,idError)
	const clean=ev.format === 'json'?raw.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/gu,''):raw,
	chars=ascii?[...clean.normalize('NFC')].map(c=>latin.get(c) ?? c).join(''):clean,
	marked=remittance?chars.replace(/[&@–—’]/gu,c=>marks[c]):chars
	const text=ascii?marked.replace(/[ \r\n\t]+/gu,' ').trim():marked
	if(!text.trim() || badChar.test(text) || (ascii && !rail.test(text))) return ev.block(p,idError)
	if([...text].length>max) return ev.block(p,'TEXT_TOO_LONG')
	const stages=[clean,chars,marked,text];
	['CONTROL','LATIN','SYMBOL','SPACE'].forEach((stage,i)=>ev.change(row,key,stages[i],p,'TEXT_'+stage))
	return text
}

export function iban(row,key,ev,p) {
	const raw=row[key]
	if(raw === undefined) return ev.block(p,'IBAN_MISSING')
	const s=raw.replace(/[ \r\n\t-]/gu,'').toUpperCase(),cc=s.slice(0,2)
	const foreign=ev.profile === SEPA && /^[A-Z]{2}$/u.test(cc) && !sepa.has(cc)
	if(foreign) ev.block(p,'SERVICE_CONFLICT')
	if(/[^A-Za-z0-9 \r\n\t-]/u.test(raw) || !/^[A-Z]{2}\d{2}[A-Z0-9]+$/u.test(s)) return ev.block(p,'IBAN_FORMAT')
	const check=Number(s.slice(2,4))
	if(s.length !== IBAN_LENGTHS.get(cc) || cc === 'GB' && !/^GB\d\d[A-Z]{4}\d{14}$/u.test(s))
		return ev.block(p,'IBAN_COUNTRY_LENGTH')
	const rule='IBAN_CHECKSUM'
	if(check<2 || check>98 || mod97(s) !== 1) return ev.block(p,rule)
	if(foreign) return null
	ev.change(row,key,s,p,'IBAN_CANONICAL')
	ev.pass(p,rule)
	return s
}
export function bic(row,key,ev,p,need=true) {
	const raw=row[key]
	if(raw === undefined) return need?ev.block(p,'BIC_MISSING'):null
	const s=raw.toUpperCase(),rule='BIC_FORMAT'
	if(/[^A-Za-z0-9]/u.test(raw) || !/^[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?$/u.test(s) ||
			!countryKnown(s.slice(4,6))) return ev.block(p,rule)
	ev.change(row,key,s,p,'BIC_UPPERCASE')
	if(s.length === 8) ev.change(row,key,s+'XXX',p,'BIC_BRANCH_XXX')
	ev.pass(p,rule)
	return row[key]
}
export function ukCoordinate(row,key,ev,p,sort) {
	const val=(row[key] ?? '').replace(sort?/[ -]/gu:/ /gu,''),
	rule=sort?'UK_SORT':'UK_ACCOUNT'
	if(val.length !== (sort?6:8) || /[^0-9]/u.test(val) || !/[1-9]/u.test(val)) return ev.block(p,rule+'_FORMAT')
	ev.change(row,key,val,p,rule+'_CANONICAL')
	return val
}

export function address(row,ev,p,rail) {
	for(const [key,max] of [['street',70],['town',35],['postal_code',16]]) {
		freeText(row,key,ev,p+'/'+key,max,{rail})
	}
	if(!countryKnown(row.country)) ev.block(p+'/country',idError)
}
