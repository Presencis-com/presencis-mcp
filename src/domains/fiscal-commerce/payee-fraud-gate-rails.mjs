import {finding, IBAN_LENGTHS, mergeFindings, SCHEMA} from './payee-fraud-gate-schema.mjs';
const ibanIssues = {IBAN_FORMAT: 'iban', IBAN_COUNTRY_LENGTH: 'iban', IBAN_CHECKSUM: 'iban'};
const accountIssues = {
	iban: ibanIssues, swift: ibanIssues, sepa: ibanIssues,
	uk_fps: {UK_SORT_CODE_FORMAT: 'sort_code', UK_ACCOUNT_FORMAT: 'account_number'},
	us_ach: {ABA_PREFIX_OR_CHECKSUM: 'routing_number', US_ACCOUNT_FORMAT: 'account_number'},
};

const domesticRail = rail => rail === 'uk_fps' || rail === 'us_ach';
const railCurrencies = {uk_fps: 'GBP', us_ach: 'USD', sepa: 'EUR'};

const euroProfile = ('AD AL AT BE BG CH CY CZ DE DK EE ES FI FR GB GI GR HR HU IE IS IT LI LT LU LV MC MD ME ' +
	'MK MT NL NO PL PT RO RS SE SI SK SM VA').split(' ');
const ukBban = /^GB\d{2}[A-Z]{4}(\d{6})(\d{8})$/u;
const bicPattern = /^[A-Za-z]{6}[A-Za-z\d]{2}(?:[A-Za-z\d]{3})?$/u;

function remainder(compact) {
	let result = 0;
	for(const char of compact.slice(4) + compact.slice(0, 4)) {
		const digit = Number.parseInt(char, 36);
		result = (result * (digit < 10 ? 10 : 100) + digit) % 97;
	}
	return result;
}

const digits = (value, min, max = min) => value.length >= min && value.length <= max && !/[^0-9]/u.test(value);
function grouped(text, width, count, separator) {
	if(digits(text, width * count)) return text;
	if(separator !== ' ' && separator !== '-') return '';
	const parts = text.split(separator);
	return parts.length === count && parts.every(part => digits(part, width)) ? parts.join('') : '';
}
function aba(route) {
	if(!digits(route, 9) || +route === 0) return false;
	const prefix = +route.slice(0, 2);
	if(!(prefix <= 12 || prefix >= 21 && prefix <= 32 || prefix >= 61 && prefix <= 72 || prefix === 80)) return false;
	const [a, b, c, d, e, f, g, h, i] = Array.from(route, Number);
	return (3 * (a + d + g) + 7 * (b + e + h) + c + f + i) % 10 === 0;
}

function domestic({rail, country, sort_code, routing_number, account_number}, issue) {
	const uk = rail === 'uk_fps';
	const routing = uk ? grouped(sort_code, 2, 3, sort_code[2]) : routing_number;
	const account = uk ? grouped(account_number, 4, 2, ' ') : account_number;
	const routeValid = uk ? +routing !== 0 : aba(routing);
	const accountValid = (uk || digits(account, 4, 17)) && /[1-9]/u.test(account);
	const parts = [routing, account];
	const [routeIssue, accountIssue] = Object.entries(accountIssues[rail]);
	if(!routeValid) issue(...routeIssue);
	if(!accountValid) issue(...accountIssue);
	if(country !== (uk ? 'GB' : 'US')) issue('BANK_COUNTRY_MISMATCH', 'country');
	return {account: routeValid && accountValid ? [rail, ...parts] : null, parts};
}

function external(bank, issue) {
	const {country, rail } = bank;
	const compact = bank.iban.replaceAll(' ', '').toUpperCase();
	const ibanCountry = compact.substring(0, 2);
	const structural = !/[^A-Za-z0-9 ]/u.test(bank.iban) && /^[A-Z]{2}\d{2}[A-Z0-9]+$/u.test(compact);
	const uk = ukBban.exec(compact);
	let account = null;
	if(!structural) issue('IBAN_FORMAT', 'iban');
	else {
		const length = compact.length === IBAN_LENGTHS[ibanCountry];
		const digits = Number(compact.substring(2, 4));
		const checksum = digits >= 2 && digits <= 98 && remainder(compact) === 1;
		if(!length) issue('IBAN_COUNTRY_LENGTH', 'iban');
		if(!checksum) issue('IBAN_CHECKSUM', 'iban');
		if(ibanCountry === 'GB' && !uk) issue('IBAN_FORMAT', 'iban');
		if(ibanCountry !== country) issue('BANK_COUNTRY_MISMATCH', 'country');
		if(length && checksum && (uk || ibanCountry !== 'GB')) account = uk ? ['uk_fps', ...uk.slice(1)] : ['iban', compact];
	}
	let bic = null;
	if(bank.bic && bicPattern.exec(bank.bic)?.[0] === bank.bic) {
		bic = bank.bic.toUpperCase() + (bank.bic.length === 8 ? 'XXX' : '');
		if(bic.substring(4, 6) !== country) issue('BANK_COUNTRY_MISMATCH', 'bic');
	} else if(bank.bic !== null || rail === 'swift') issue('BIC_FORMAT', 'bic');
	if(rail === 'sepa' && (!euroProfile.includes(country) || (structural && !euroProfile.includes(ibanCountry)))) {
		issue('SEPA_COUNTRY_CONFLICT', 'country');
	}
	return {account, parts: [compact, bic]};
}

export function bankEvidence(bank, currency, paymentPath, hash) {
	const findings = [];
	const issue = (code, member) => findings.push(finding(code, 'rail', paymentPath + '/bank/' + member));
	const {rail, country } = bank;
	const {account, parts } = domesticRail(rail) ? domestic(bank, issue) : external(bank, issue);
	const permitted = railCurrencies[rail];
	if(currency !== null && permitted && permitted !== currency) {
		findings.push(finding('RAIL_CURRENCY_MISMATCH', 'rail', paymentPath + '/currency'));
	}
	return {
		account_sha256: account === null ? null : hash([SCHEMA, 'account', account]),
		coordinate_sha256: findings.length ? null : hash([SCHEMA, 'coordinate', [rail, country, ...parts]]),
		findings: mergeFindings(findings),
	};
}

export const collapse = text => text.normalize('NFKC').toUpperCase().replace(/[^A-Z0-9]/gu, '');
const secretLengths = {iban: 15, sort_code: 6, account_number: 4, routing_number: 9, bic: 8};
export function secrets(banks) {
	return new Set(banks.flatMap(bank => Object.entries(secretLengths).flatMap(([field, length]) => {
		if(bank[field] == null) return [];
		const value = collapse(bank[field]);
		if(value.length < length) return [];
		if(field === 'bic') return [value, value.slice(0, 8)];
		if(field !== 'iban') return [value];
		const domestic = /^(?:GB|IE)\d{2}[A-Z]{4}(\d{6})(\d{8})$/u.exec(value);
		return [value, value.slice(4), ...(domestic?.slice(1) ?? [])];
	})));
}

export function projectedRailHolds(payment, vendor, path) {
	const {rail, currency, rail_findings: findings} = payment;
	const required = new Map();
	if(railCurrencies[rail] && railCurrencies[rail] !== currency) required.set('RAIL_CURRENCY_MISMATCH', '/currency');
	if(vendor && !vendor.allowed_currencies.includes(currency)) required.set('VENDOR_CURRENCY_DISALLOWED', '/currency');
	const codes = new Set(findings.map(row => row.code));
	let hasAccount = true, hasCoordinate = true;
	for(const {code, subject, evidence_path, related_vendor_ids} of findings) {
		if(subject !== 'rail' || related_vendor_ids.length) return false;
		if(code !== 'VENDOR_CURRENCY_DISALLOWED') hasCoordinate = false;
		const field = accountIssues[rail][code];
		let suffix = required.get(code);
		if(field) {
			hasAccount = false;
			suffix = '/bank/' + field;
		} else if(code === 'BANK_COUNTRY_MISMATCH') {
			suffix = !domesticRail(rail) && !codes.has('BIC_FORMAT') && evidence_path === path + '/bank/bic'
				? '/bank/bic' : '/bank/country';
		} else if(code === 'BIC_FORMAT' && !domesticRail(rail)) suffix = '/bank/bic';
		else if(code === 'SEPA_COUNTRY_CONFLICT' && rail === 'sepa') suffix = '/bank/country';
		if(!suffix || evidence_path !== path + suffix) return false;
	}
	return hasAccount === Boolean(payment.account_sha256) && hasCoordinate === Boolean(payment.coordinate_sha256) &&
		[...required.keys()].every(code => codes.has(code));
}

export function bankDigestsHold(rows, history = []) {
	const accounts = new Map(), coordinates = new Map();
	for(const row of rows) {
		const {account_sha256: account, coordinate_sha256: coordinate, rail} = row;
		if(coordinate) {
			const prior = coordinates.get(coordinate);
			if(prior && (account !== prior.account || rail && prior.rail && rail !== prior.rail)) return false;
			coordinates.set(coordinate, {account, rail: rail || prior?.rail});
		}
		if(account) {
			if(!accounts.has(account)) accounts.set(account, []);
			accounts.get(account).push(row);
		}
	}
	for(const [account, group] of accounts) {
		const rails = new Set(group.flatMap(({rail}) => rail ? [rail] : []));
		const count = rows => new Set(rows.map(row => row.coordinate_sha256).filter(Boolean)).size;
		if(rails.has('us_ach')) {
			if(rails.size > 1 || count(group) > 1 ||
				history.some(row => row.account_sha256 === account && row.currency !== 'USD')) return false;
		}
		if(count(group.filter(row => row.rail === 'uk_fps')) > 1) return false;
	}
	return true;
}
