export const KIND = 'agent_airlock_scrub';
export const PATH = '/v1/agent/airlock-scrub';
export const SCHEMA = 'presencis-agent-airlock-scrub-v1';
export const VAULT_SCHEMA = 'presencis-airlock-vault-v1';
export const INVALID = 'invalid_airlock_request';
export const EXACT = INVALID;
export const BOUNDS = 'airlock_bounds_exceeded';
export const FORMATS = Object.freeze(['plain_text', 'json_document', 'chat_messages', 'csv_table', 'sql_statement']);
export const PROFILES = Object.freeze(['gdpr_eu', 'hipaa_safe_harbor', 'pci_dss_4', 'zero_secrets_llm', 'sovereign_strict']);
export const VERDICTS = Object.freeze(['egress_allowed', 'egress_redacted', 'egress_blocked']);
export const ROLES = Object.freeze(['system', 'developer', 'user', 'assistant', 'tool']);
export const ID_PATTERN = '^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,127}(?![\\s\\S])';
export const HEX_PATTERN = '^[0-9a-f]{64}(?![\\s\\S])';
export const MANAGED = '^dev_[A-Za-z0-9_.-]{1,120}(?![\\s\\S])';
export const LICENSED = '^(?:dev_[A-Za-z0-9_.-]{1,120}|(?!pub[_:]|dev_)[A-Za-z0-9_.-]{1,128})(?![\\s\\S])';
export const TIERS = Object.freeze(['public_sandbox', 'sandbox_key', 'test_billing_sandbox', 'licensed_tier1']);

export const HONESTY_BASE = 'This check applies bounded structural and checksum rules to the submitted content. Unrecognised personal data and credentials may remain. A policy result does not establish legal compliance, complete de-identification or permission to disclose. No model call or external lookup is performed. The service retains no restoration key or mapping after processing. Returned restoration data is sensitive and must be kept private.';
export const ISSUED = HONESTY_BASE + ' A restoration vault accompanies this result.';
export const ABSENT = HONESTY_BASE + ' No restoration vault accompanies this result.';

const matrix = Object.freeze({
  pem_private_key: 'MMBBB', provider_secret: 'MMMBB', jwt_token: 'MMMBB',
  cvv: 'MMMMM', payment_card: 'MMMMM', iban: 'TTMTM', lei: 'TTTTM',
  bic_swift: 'TTTTM', uk_nhs: 'TTTTM', uk_nino: 'TTTTM', us_ssn: 'TTTTM',
  dob_tagged: 'TTTTM', email: 'TTTTT', phone_e164: 'TTTTT',
  ipv6_local: 'TMTTM', ipv4_private: 'TMTTM', custom_literal: 'MMMMM',
});
export const CATEGORIES = Object.freeze(Object.keys(matrix));
export const PROTECTED = Object.freeze(CATEGORIES.filter(category => matrix[category] === 'MMMMM' || matrix[category].includes('B')));
export const disposition = (profile, category) => Object.hasOwn(matrix, category) ? matrix[category][PROFILES.indexOf(profile)] : undefined;
export const totalsFor = (profile, counts) => {
  const totals = { T: 0, M: 0, B: 0 };
  for (const category of CATEGORIES) totals[disposition(profile, category)] += counts[category];
  return totals;
};
export const verdictFor = ({ T, M, B }, covert) => B ? VERDICTS[2] : T + M + covert ? VERDICTS[1] : VERDICTS[0];

export const LIMIT = Object.freeze({
  request: 24576, payload: 16384, depth: 12, nodes: 512, properties: 64, array: 128, key: 128,
  messages: 32, callsEach: 8, calls: 32, rows: 129, columns: 32, cells: 512, sqlTokens: 1024,
  tuples: 64, sqlCells: 256, custom: 512, candidates: 1024, spans: 128, covert: 1024,
  credential: 4096, artifact: 65536, response: 163840, restored: 131072,
});

export class AirlockError extends Error {
  constructor(code) {
    super(code);
    this.code = code;
  }
}
export function requireAirlock(condition, code = INVALID) {
  if (!condition) throw new AirlockError(code);
}
export const plain = value => value !== null && typeof value === 'object' &&
  [Object.prototype, null].includes(Object.getPrototypeOf(value));
export const closed = (value, required, optional = []) => plain(value) &&
  required.every(key => Object.hasOwn(value, key)) &&
  Object.keys(value).every(key => required.includes(key) || optional.includes(key));
export const safeKey = key => !['constructor', 'prototype', '__proto__'].includes(key);
export const unicode = value => typeof value === 'string' && !/\p{Surrogate}/u.test(value);
const encoder = new TextEncoder();
const hex = new RegExp(HEX_PATTERN);
const managed = new RegExp(MANAGED);
const licensed = new RegExp(LICENSED);
export const utf8 = value => encoder.encode(value);
export const size = value => utf8(value).length;
export const digest = value => typeof value === 'string' && hex.test(value);
export const count = (value, max) => Number.isSafeInteger(value) && !Object.is(value, -0) && value >= 0 && value <= max;
export const label = text => text.toLowerCase().replace(/[ _-]/g, '');
export const restrictedTenantText = new RegExp(
  'two[- ]?wa' + 'll|zero[- ]?(?:source[- ]?)?discl' + 'osure|wa' + 've\\s*[123]|\\bwor' +
  'kers?\\b|\\bfp' + 'ga\\b|market' + 'place', 'i',
);
export function gradeHolds(receipt, tenantSafe) {
  const { attestation_tier: tier, production_audit_eligible: eligible, tenant_id: tenant } = receipt;
  if (!TIERS.includes(tier) || eligible !== (tier === 'licensed_tier1')) return false;
  if (tier === 'public_sandbox') return !Object.hasOwn(receipt, 'tenant_id');
  return typeof tenant === 'string' && (tier === 'licensed_tier1' ? licensed : managed).test(tenant) && tenantSafe(tenant);
}

export function patchText(source, edits) {
  let cursor = 0;
  const result = [];
  for (const { start, end, value } of edits) {
    result.push(source.slice(cursor, start), value);
    cursor = end;
  }
  result.push(source.slice(cursor));
  return result.join('');
}
