import {finding, mergeFindings} from './payee-fraud-gate-schema.mjs';
const spoof = /[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}]/gu;
const rightToLeft = /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/u;
const neutral = /[\p{sc=Common}\p{sc=Inherited}\p{sc=Unknown}]/gu;
const nameLetter = /^(?=\p{L})[\p{sc=Latn}\p{sc=Grek}\p{sc=Cyrl}]$/u;
const scripts = `Latn Grek Cyrl Adlm Aghb Ahom Arab Armi Armn Avst Bali Bamu Bass Batk Beng Berf
Bhks Bopo Brah Brai Bugi Buhd Cakm Cans Cari Cham Cher Chrs Copt Cpmn Cprt Deva
Diak Dogr Dsrt Dupl Egyp Elba Elym Ethi Gara Geor Glag Gong Gonm Goth Gran Gujr
Gukh Guru Hang Hani Hano Hatr Hebr Hira Hluw Hmng Hmnp Hung Ital Java Kali Kana
Kawi Khar Khmr Khoj Kits Knda Krai Kthi Lana Laoo Lepc Limb Lina Linb Lisu Lyci
Lydi Mahj Maka Mand Mani Marc Medf Mende_Kikakui Merc Mero Mlym Modi Mong Mroo Mtei Mult
Mymr Nagm Nand Narb Nbat Newa Nkoo Nshu Ogam Olck Onao Orkh Orya Osge Osma Ougr
Palm Pauc Perm Phag Phli Phlp Phnx Plrd Prti Rjng Rohg Runr Samr Sarb Saur Sgnw
Shaw Shrd Sidd Sidt Sind Sinh Sogd Sogo Sora Soyo Sund Sunu Sylo Syrc Tagb Takr
Tale Talu Taml Tang Tavt Tayo Telu Tfng Tglg Thaa Thai Tibt Tirh Tnsa Todr Tols
Toto Tutg Ugar Vaii Vith Wara Wcho Xpeo Xsux Yezi Yiii Zanb`.split(/\s+/u).flatMap(name => {
	const property = '\\p{sc=' + name + '}';
	try {
		new RegExp(property, 'u');
		return ['(' + property + ')'];
	} catch {
		return [];
	}
});
const scriptClassifier = new RegExp(scripts.join('|'), 'u');

function mixedScript(value) {
	const classes = new Set(Array.from(new Set(value.replace(neutral, '')),
		point => scriptClassifier.exec(point)?.slice(1).findIndex(Boolean) ?? -1));
	return classes.size > 1 && classes.values().next().value !== -1;
}
const confusables = new Map([
	['\u0430\u0435\u043e\u0440\u0441\u0445\u0443\u0456\u0458\u0455\u0501\u04cf\u04bb\u0432\u043a\u043c\u043d\u0442', 'aeopcxyijsdlhbkmht'],
	['\u03b1\u03b2\u03b5\u03b6\u03b7\u03b9\u03ba\u03bc\u03bd\u03bf\u03c1\u03c4\u03c5\u03c7', 'abezhikmvoptyx'],
	['\u057801', 'nol'],
].flatMap(([source, target]) => [...source].map((character, i) => [character, target[i]])));
function skeleton(normalized) {
	const folded = [...normalized.normalize('NFD').replace(/\p{M}/gu, '')]
		.map(character => confusables.get(character) ?? character).join('');
	return [...folded.replaceAll('rn', 'm').replace(/[^\p{L}\p{N}]/gu, '')];
}

function spelling(value, domain = false) {
	const findings = [];
	const stripped = value.replace(spoof, '');
	const rawNfc = value.normalize('NFC');
	const exact = domain ? value.toLowerCase() : rawNfc.toLowerCase().replace(/ +/gu, ' ');
	const folded = stripped.normalize('NFKC').toLowerCase();
	if(rightToLeft.test(value)) findings.push('BIDI_CONTROL');
	if(stripped !== value) findings.push('INVISIBLE_OR_CONTROL');
	if(mixedScript(value)) findings.push('MIXED_SCRIPT');
	let supported;
	if(domain) {
		supported = /^[A-Za-z0-9.-]+$/u.test(value) && exact.includes('.') &&
			exact.split('.').every(label => !label.startsWith('xn--') && /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u.test(label));
	} else {
		const letters = [...value].filter(character => !/[0-9 .,&'()-]/u.test(character));
		supported = letters.length > 0 && letters.every(character => nameLetter.test(character)) && value.trim() === value &&
			rawNfc === value && value.normalize('NFKC') === rawNfc;
	}
	if(!supported) findings.push('UNSUPPORTED_IDENTITY_TEXT');
	if([folded, folded.normalize('NFD'), exact].some(form => [...form].length > 128)) {
		findings.push('IDENTITY_EXPANSION_LIMIT');
		return {exact, findings, letters: [], labels: []};
	}
	return {exact, findings, letters: skeleton(folded), labels: domain ? folded.split('.').map(skeleton) : []};
}

export function knownNames(vendor) {
	const legal = spelling(vendor.legal_name);
	const beneficiary = vendor.legal_name === vendor.beneficiary_name ? legal : spelling(vendor.beneficiary_name);
	const domain = spelling(vendor.sender_domain, true);
	if([legal, beneficiary, domain].some(form => form.findings.length) || domain.exact !== vendor.sender_domain) return null;
	return {legal, beneficiary, domain};
}

function distance(a, b, budget) {
	const refused = budget + 1;
	if(!a.length || !b.length || Math.abs(a.length - b.length) > budget) return refused;
	const rows = [new Uint8Array(b.length + 2), new Uint8Array(b.length + 2)];
	for(let col = 0; col <= b.length; col++) rows[0][col] = Math.min(col, refused);
	for(let row = 1; row <= a.length; row++) {
		const previous = rows[(row - 1) % 2];
		const current = rows[row % 2];
		const low = Math.max(1, row - budget);
		const high = Math.min(b.length, row + budget);
		current[low - 1] = low > 1 ? refused : row;
		current[high + 1] = refused;
		for(let col = low; col <= high; col++) {
			current[col] = Math.min(previous[col] + 1, current[col - 1] + 1,
				previous[col - 1] + (a[row - 1] === b[col - 1] ? 0 : 1), refused);
		}
	}
	return rows[a.length % 2][b.length];
}
function similarName(a, b) {
	const budget = Math.min(a.letters.length, b.letters.length) < 5 ? 1 : 2;
	return a.exact === b.exact || distance(a.letters, b.letters, budget) <= budget;
}
function senderRelationship(a, b) {
	if(a.exact === b.exact) return {exact: true, lookalike: false, brand: false};
	const [brand] = b.labels;
	const letters = brand.join('');
	return {
		exact: false,
		lookalike: distance(a.letters, b.letters, 2) <= 2,
		brand: ('.' + a.exact + '.').includes('.' + b.exact + '.') || a.labels.some(label =>
			(brand.length >= 4 && label.join('').includes(letters)) || distance(label, brand, 1) <= 1),
	};
}

export function compareInstruction(row, index, vendors, projected) {
	const fields = {
		legal_name: ['legal', 'LEGAL_NAME_MISMATCH'],
		beneficiary_name: ['beneficiary', 'BENEFICIARY_NAME_MISMATCH'],
		invoice_sender_domain: ['domain', 'SENDER_DOMAIN_MISMATCH'],
	};
	const result = [];
	const report = (code, subject, field, ids = []) =>
		result.push(finding(code, subject, '/payments/' + index + '/' + field, ids));
	const directory = new Map(vendors.map(vendor => [vendor.vendor_id, vendor]));
	const own = directory.get(row.vendor_id)?.names;
	const others = vendors.filter(vendor => vendor.vendor_id !== row.vendor_id);
	if(!own) report('UNKNOWN_VENDOR', 'vendor', 'vendor_id');
	for(const [field, [role, mismatch]] of Object.entries(fields)) {
		const domain = role === 'domain';
		const subject = domain ? 'domain' : 'name';
		const current = spelling(row[field], domain);
		for(const code of current.findings) report(code, subject, field);
		if(own && own[role].exact !== current.exact) {
			report(mismatch, subject, field);
			if(domain) {
				const similarity = senderRelationship(current, own.domain);
				if(similarity.lookalike) report('LOOKALIKE_DOMAIN', subject, field);
				if(similarity.brand) report('BRAND_IMPERSONATION', subject, field);
			} else if(similarName(current, own[role])) report('CONFUSABLE_NAME', subject, field);
		}
		for(const vendor of others) {
			const {legal, beneficiary, domain: pinned } = vendor.names;
			const similar = domain ? Object.values(senderRelationship(current, pinned)).some(Boolean)
				: [legal, beneficiary].some(name => similarName(current, name));
			if(similar) report(domain ? 'CROSS_VENDOR_DOMAIN_COLLISION' : 'CROSS_VENDOR_NAME_COLLISION',
				subject, field, [vendor.vendor_id]);
		}
	}
	const account = projected[index].account_sha256;
	if(account) {
		const match = bank => bank?.account_sha256 === account;
		const ids = [
			...others.filter(vendor => match(vendor.current) || match(vendor.pending)),
			...projected.filter(other => other.vendor_id !== row.vendor_id && match(other)),
		].map(other => other.vendor_id);
		if(ids.length) report('CROSS_VENDOR_ACCOUNT_COLLISION', 'account', 'bank',
			[...new Set(ids.filter(id => directory.has(id)))].sort());
	}
	return mergeFindings(result);
}
