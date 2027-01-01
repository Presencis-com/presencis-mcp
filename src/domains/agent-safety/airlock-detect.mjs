import { BOUNDS, LIMIT, label, plain, requireAirlock } from './airlock-contract.mjs';
import { medicalLabel, secretLabel, ssn, tagged, taggedLabel } from './airlock-formats.mjs';

const IBAN_LENGTHS = Object.freeze({
  AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22, BH: 22, BI: 27, BR: 29, BY: 28, CH: 21, CR: 22,
  CY: 28, CZ: 24, DE: 22, DJ: 27, DK: 18, DO: 28, EE: 20, EG: 29, ES: 24, FI: 18, FK: 18, FO: 18, FR: 27, GB: 22,
  GE: 22, GI: 23, GL: 18, GR: 27, GT: 28, HN: 28, HR: 21, HU: 28, IE: 22, IL: 23, IQ: 23, IS: 26, IT: 27, JO: 30, KW: 30,
  KZ: 20, LB: 28, LC: 32, LI: 21, LT: 20, LU: 20, LV: 21, LY: 25, MC: 27, MD: 24, ME: 22, MK: 19, MN: 20, MR: 27,
  MT: 31, MU: 30, NI: 28, NL: 18, NO: 15, OM: 23, PK: 24, PL: 28, PS: 29, PT: 25, QA: 29, RO: 24, RS: 22, RU: 33,
  SA: 24, SC: 31, SD: 18, SE: 24, SI: 19, SK: 24, SM: 27, SO: 23, ST: 25, SV: 28, TL: 23, TN: 24, TR: 26, UA: 29,
  VA: 22, VG: 24, XK: 20, YE: 30,
});
const countries = new Set(('AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ ' +
  'CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR ' +
  'GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP ' +
  'KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ ' +
  'NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ ' +
  'TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW').split(' '));

const digit = c => c !== undefined && c >= '0' && c <= '9';
const word = /[A-Za-z0-9_]/;
const alnum = /[A-Za-z0-9]/;
const local = /[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]/;
const cardSep = /[ -]/;
const ipChar = /[A-Fa-f0-9:.]/;
const body = /[A-Za-z0-9_+/=.-]/;
const bearerBody = /[A-Za-z0-9_+/=.~-]/;
function luhn(digits) {
  let sum = 0;
  for (let i = digits.length - 1; i >= 0; i--) {
    const value = Number(digits[i]) * ((digits.length - 1 - i) % 2 + 1);
    sum += value > 9 ? value - 9 : value;
  }
  return sum % 10 === 0 && new Set(digits).size > 1;
}
function nhs(digits) {
  let sum = 0;
  for (let i = 0; i < 9; i++) sum += Number(digits[i]) * (10 - i);
  return (11 - sum % 11) % 11 === Number(digits[9]);
}
function mod97(text, rotation = 0) {
  let remainder = 0;
  for (const c of text.slice(rotation) + text.slice(0, rotation)) {
    remainder = digit(c) ? (remainder * 10 + Number(c)) % 97 : (remainder * 100 + c.charCodeAt(0) - 55) % 97;
  }
  return remainder;
}
function ipv4(text) {
  const parts = text.split('.');
  return parts.length === 4 && parts.every(part => /^(?:0|[1-9][0-9]{0,2})$/.test(part) && Number(part) <= 255)
    ? parts.map(Number) : null;
}
function local4(parts) {
  if (!parts) return false;
  const [a, b] = parts;
  return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) || (a === 169 && b === 254);
}
function local6(text) {
  const embedded = text.includes('.') ? ipv4(text.slice(text.lastIndexOf(':') + 1)) : null;
  if (text.includes('.') && !embedded) return false;
  const address = embedded ? text.slice(0, text.lastIndexOf(':') + 1) + '0:0' : text;
  const halves = address.split('::');
  if (halves.length > 2) return false;
  const groups = halves.map(half => half ? half.split(':') : []);
  const width = groups.flat().length;
  if ((halves.length === 1 ? width !== 8 : width >= 8) ||
      !groups.flat().every(group => /^[a-f0-9]{1,4}$/i.test(group))) return false;
  const numbers = groups[0].map(group => Number.parseInt(group, 16));
  if (halves.length === 2) numbers.push(...Array(8 - width).fill(0), ...groups[1].map(group => Number.parseInt(group, 16)));
  const head = numbers[0];
  return (head & 0xfe00) === 0xfc00 || (head & 0xffc0) === 0xfe80 ||
    (numbers.slice(0, 7).every(n => n === 0) && numbers[7] === 1 && !embedded) ||
    (numbers.slice(0, 5).every(n => n === 0) && [0, 0xffff].includes(numbers[5]) && local4(embedded));
}

const decoder = new TextDecoder('utf-8', { fatal: true });
function base64Url(part) {
  if (part.length % 4 === 1) throw new Error('Invalid encoding.');
  const standard = part.replace(/-/g, '+').replace(/_/g, '/');
  const bytes = atob(standard);
  if (btoa(bytes).replace(/=+$/, '') !== standard) throw new Error('Invalid encoding.');
  return bytes;
}
function jwt(text, headerOnly = false) {
  const parts = text.split('.');
  if (parts.length !== 3 || !parts.every(part => /^[A-Za-z0-9_-]+$/.test(part))) return false;
  try {
    const parse = part => JSON.parse(decoder.decode(Uint8Array.from(base64Url(part), c => c.charCodeAt(0))));
    const header = parse(parts[0]);
    if (!plain(header) || !Object.hasOwn(header, 'alg')) return false;
    if (headerOnly) return true;
    base64Url(parts[2]);
    return plain(parse(parts[1]));
  } catch { return false; }
}

const address = /[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9.-]{1,253}/y;
const group = /[A-Z]{2}[0-9]{2}(?:[A-Z0-9]| (?=[A-Z0-9])){1,64}/y;
const bic = /[A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?/y;
const lei = /[A-Z0-9]{18}[0-9]{2}/y;
const nino = /[A-Z]{2} ?[0-9]{2} ?[0-9]{2} ?[0-9]{2}(?: ?[A-D])?/y;
const us = /[0-9]{3}-[0-9]{2}-[0-9]{4}/y;
const uk = /(?:[0-9]{3} [0-9]{3} [0-9]{4}|[0-9]{10})/y;
const phone = /\+[1-9][0-9]{7,14}/y;
const fixed = /(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{35}/y;
const prefixed = /(?:github_pat_|gh[pousr]_|[spr]k_live_|sk_test_|sk-|sk_(?!(?:live|test)_)|glpat-|npm_|hf_)(?=[A-Za-z0-9_-]{8})/y;
const bearer = /Bearer[ \t]+(?=[A-Za-z0-9+/_.~-])/iy;
const basic = /Basic[ \t]+(?=[A-Za-z0-9+/_.-])/iy;
const url = /[a-z][a-z0-9+.-]{0,15}:\/\//iy;
const assignment = /[A-Za-z][A-Za-z0-9_-]{0,31}(?: [A-Za-z]{1,16}){0,2}[ \t]*[:=][ \t]*/y;
const pem = /-----BEGIN (PRIVATE KEY|ENCRYPTED PRIVATE KEY|RSA PRIVATE KEY|EC PRIVATE KEY|DSA PRIVATE KEY|OPENSSH PRIVATE KEY)/y;
const jsonWeb = /[A-Za-z0-9_-]/;

// Receipt tenant names use a small alphabet. Share their sensitive-shape
// screen with OpenAPI alongside exact detection at receipt validation.
const tenantBoundary = String.raw`(?:^(?:dev_)?|[^A-Za-z0-9_])`;
const tenantEnd = '(?![A-Za-z0-9])';
const tenantSsn = '(?<![0-9])' + us.source + '(?![0-9])';
const tenantIban = Object.entries(IBAN_LENGTHS).map(([country, length]) => country + '[0-9]{2}[A-Z0-9]{' + (length - 4) + '}');
const tenantBic = '[A-Z]{4}(?:' + [...countries].join('|') + ')[A-Z0-9]{2}(?:[A-Z0-9]{3})?';
const octet = '(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])';
const tenantIp = '(?:(?:10|127)\\.' + octet + '|172\\.(?:1[6-9]|2[0-9]|3[01])|192\\.168|169\\.254)(?:\\.' + octet + '){2}';
const tenantJwt = String.raw`(?:(?:IC|CS|Ci|DS)[A-D]|(?:IA|CQ|Cg|DQ|ew)[k-r0-3]|(?:IH|CX|Cn|DX)[s-v]|ey[A-DI-L]|77u_)[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`;
export const tenantDataPattern = tenantBoundary + '(?:' + [
  prefixed.source, '(?:' + fixed.source + ')' + tenantEnd, tenantJwt,
  '(?:' + [uk.source, nino.source, lei.source, tenantBic, tenantIp,
    String.raw`[0-9](?:-?[0-9]){12,18}`, ...tenantIban].join('|') + ')' + tenantEnd,
].join('|') + ')|' + tenantSsn;
const tenantData = new RegExp(tenantDataPattern, 'u');

export function tenantHasSensitiveData(tenant) {
  let found = false;
  detect(tenant.startsWith('dev_') ? tenant.slice(4) : tenant, '', null, () => { found = true; });
  return found || tenantData.test(tenant);
}

function match(regex, text, at) {
  regex.lastIndex = at;
  return regex.exec(text)?.[0];
}

export function literalTrie(literals) {
  const root = new Map();
  for (const literal of literals) {
    let node = root;
    for (let i = 0; i < literal.length; i++) {
      const char = literal[i];
      if (!node.has(char)) node.set(char, new Map());
      node = node.get(char);
    }
    node.set(null, true);
  }
  return root;
}

function run(text, at, chars) {
  while (at < text.length && chars.test(text[at])) at++;
  return at;
}

const quotedBody = { '"': /[^"\r\n]/, "'": /[^'\r\n]/ };
const assignedBody = /[^\s,;\]}<>"']/;
const medicalBody = /[!-~]/;

export function detect(text, field, trie, emit) {
  function add(category, start, end, password) {
    if (['provider_secret', 'pem_private_key', 'jwt_token'].includes(category)) {
      requireAirlock(end - start <= LIMIT.credential, BOUNDS);
    }
    emit(category, start, end, password);
  }
  // Overlapping assignments reuse the end of each character run.
  const runEnds = new Map();
  function endOf(start, chars) {
    let end = runEnds.get(chars) ?? 0;
    if (start >= end) runEnds.set(chars, end = run(text, start, chars));
    return end;
  }
  const leading = text.length - text.trimStart().length;
  if (taggedLabel(field)) tagged(field, text, leading, text.trimEnd().length, add);
  let protectedEnd = 0;
  let ipEnd = 0;
  let jwtEnd = 0;
  let cardEnd = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i], prev = text[i - 1] ?? '';
    for (let j = i, node = trie; (node = node?.get(text[j])); j++) {
      if (node.has(null)) add('custom_literal', i, j + 1);
    }
    if (c === '-' && i >= protectedEnd && text.startsWith('-----BEGIN ', i)) {
      pem.lastIndex = i;
      const start = pem.exec(text);
      if (start) {
        const content = pem.lastIndex + 5;
        const close = '-----END ' + start[1] + '-----';
        const end = text.indexOf(close, content);
        requireAirlock(text.startsWith('-----', pem.lastIndex) && end > content &&
          !text.slice(content, end).includes('-----BEGIN '), 'incomplete_secret_material');
        protectedEnd = end + close.length;
        add('pem_private_key', i, protectedEnd);
      }
    }
    if (!word.test(prev)) {
      let value = match(fixed, text, i);
      if (value && !word.test(text[i + value.length] ?? '')) add('provider_secret', i, i + value.length);
      const bearerPrefix = match(bearer, text, i);
      value = bearerPrefix ?? match(prefixed, text, i) ?? match(basic, text, i);
      if (value) {
        const start = i + value.length;
        add('provider_secret', i, endOf(start, bearerPrefix ? bearerBody : body));
      }
      value = match(url, text, i);
      if (value) {
        const start = i + value.length;
        const end = run(text, start, /[^\s/@<>?#"\\]/);
        if (end > start && text[end] === '@') {
          const colon = text.slice(start, end).indexOf(':');
          if (colon >= 0 || !value.toLowerCase().startsWith('ssh:')) {
            const password = colon >= 0 && start + colon + 1 < end ? start + colon + 1 : undefined;
            add('provider_secret', start, end, password);
          }
        }
      }
      value = match(assignment, text, i);
      if (value) {
        const name = label(value.replace(/[\s:=]+$/, ''));
        const start = i + value.length;
        const quote = text[start];
        if (taggedLabel(name)) {
          const quoted = quote === '"' || quote === "'";
          if (medicalLabel(name)) {
            const end = endOf(start, medicalBody);
            const wrapped = quoted && end > start + 1 && text[end - 1] === quote;
            tagged(name, text, wrapped ? start + 1 : start, wrapped ? end - 1 : end, add);
          } else if (quoted) {
            const end = endOf(start + 1, quotedBody[quote]);
            if (text[end] === quote || secretLabel(name)) tagged(name, text, start + 1, end, add);
          } else tagged(name, text, start, endOf(start, assignedBody), add);
        }
      }
      if (/[A-Z]/.test(c)) {
        value = match(group, text, i);
        if (value) {
          const length = IBAN_LENGTHS[value.slice(0, 2)];
          let end = 0, chars = 0;
          while (end < value.length && chars < length) if (value[end++] !== ' ') chars++;
          const candidate = value.slice(0, end).replaceAll(' ', '');
          if (candidate.length === length && !alnum.test(text[i + end] ?? '') &&
              Number(candidate.slice(2, 4)) >= 2 && Number(candidate.slice(2, 4)) <= 98 && mod97(candidate, 4) === 1) {
            add('iban', i, i + end);
          }
        }
        value = match(bic, text, i);
        if (value && countries.has(value.slice(4, 6)) && !alnum.test(text[i + value.length] ?? '')) add('bic_swift', i, i + value.length);
        value = match(nino, text, i);
        if (value && !/[DFIQUV]/.test(value[0]) && !/[DFIOQUV]/.test(value[1]) &&
            !['BG', 'GB', 'NK', 'KN', 'TN', 'NT', 'ZZ'].includes(value.slice(0, 2)) &&
            !alnum.test(text[i + value.length] ?? '')) add('uk_nino', i, i + value.length);
      }
      if (/[A-Z0-9]/.test(c)) {
        value = match(lei, text, i);
        if (value && !alnum.test(text[i + 20] ?? '') && mod97(value) === 1) add('lei', i, i + 20);
      }
      value = c === '+' && match(phone, text, i);
      if (value && !digit(text[i + value.length])) add('phone_e164', i, i + value.length);
    }
    if (digit(c) && !digit(prev)) {
      let value = match(us, text, i);
      if (value && !digit(text[i + value.length]) && ssn(value.replaceAll('-', ''))) add('us_ssn', i, i + value.length);
      value = match(uk, text, i);
      if (value && !digit(text[i + value.length]) && nhs(value.replaceAll(' ', ''))) add('uk_nhs', i, i + value.length);
      if (i >= cardEnd) {
        let j = i, digits = '';
        do {
          if (digits.length < 20) digits += text[j];
          j += cardSep.test(text[j + 1] ?? '') && digit(text[j + 2]) ? 2 : 1;
        } while (digit(text[j]));
        cardEnd = j;
        if (digits.length >= 13 && digits.length <= 19 && luhn(digits)) add('payment_card', i, j);
      }
    }
    if (local.test(c) && !local.test(prev)) {
      const value = match(address, text, i)?.replace(/\.$/, '');
      if (value?.length <= 254) {
        const [name, domain] = value.split('@');
        const labels = domain.split('.');
        if (!name.startsWith('.') && !name.endsWith('.') && !name.includes('..') && labels.length >= 2 &&
            labels.every(s => /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(s)) &&
            /^[A-Za-z]{2,63}$/.test(labels.at(-1)) && !/[A-Za-z0-9-]/.test(text[i + value.length] ?? '')) {
          add('email', i, i + value.length);
        }
      }
    }
    if (i >= ipEnd && ipChar.test(c) && (!ipChar.test(prev) || prev === ':')) {
      // A single leading colon cannot start IPv6. Leave following digits to IPv4.
      if (c === ':' && digit(text[i + 1])) continue;
      ipEnd = run(text, i, ipChar);
      if (!word.test(prev) && !word.test(text[ipEnd] ?? '') && ipEnd - i <= 46) {
        const value = text.slice(i, ipEnd).replace(/\.$/, '');
        const host = value.replace(/^(\d+(?:\.\d+){3}):\d+$/, '$1');
        if (local4(ipv4(host))) add('ipv4_private', i, i + host.length);
        else if (value.includes(':') && local6(value)) add('ipv6_local', i, i + value.length);
      }
    }
    if (i >= jwtEnd && jsonWeb.test(c) && !word.test(prev) && prev !== '.' && prev !== '-') {
      jwtEnd = run(text, i, /[A-Za-z0-9_.-]/);
      const end = text[jwtEnd - 1] === '.' ? jwtEnd - 1 : jwtEnd;
      if (jwt(text.slice(i, end), end - i > LIMIT.credential)) add('jwt_token', i, end);
    }
  }
}
