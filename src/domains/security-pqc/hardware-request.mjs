import { IDENTIFIER_PATTERN, INSTANT_PATTERN, SHA256_PATTERN, strictInstantMs } from './hardware-platform.mjs';

export const kind = 'hardware_chain_verify';
export const schema = 'presencis-hardware-chain-v1';
export const invalidRequest = 'invalid_hardware_chain_request';
export const profiles = Object.freeze([
  'intel_sgx_pck', 'intel_tdx_pck', 'amd_sev_snp_vcek', 'tpm2_ek', 'custom_hardware_root',
]);
export const modes = Object.freeze(['pinned_vendor_only', 'caller_anchors_only', 'pinned_or_caller']);
const certLimit = 16384;
const crlLimit = 65536;
const instantLimit = 24;
const b64 = '[A-Za-z0-9+/]';
const ending = `(?:${b64}{4}|${b64}{2}[AEIMQUYcgkosw048]=|${b64}[AQgw]==)`;
const exact = pattern => `${pattern.replace(/\$$/u, '')}(?![\\s\\S])`;
const pemPattern = label => `^(?:${['\\n', '\\r\\n'].map(nl =>
  `-----BEGIN ${label}-----${nl}(?:${b64}{64}${nl})*(?:${b64}{4}){0,15}${ending}${nl}-----END ${label}-----(?:${nl})?`,
).join('|')})(?![\\s\\S])`;
const pemCert = { type: 'string', maxLength: certLimit, pattern: pemPattern('CERTIFICATE') };
const pemCrl = { type: 'string', maxLength: crlLimit, pattern: pemPattern('X509 CRL') };

export const identifierSchema = { type: 'string', minLength: 1, maxLength: 128, pattern: exact(IDENTIFIER_PATTERN) };
export const instantSchema = { type: 'string', format: 'date-time', maxLength: instantLimit, pattern: exact(INSTANT_PATTERN) };
export const digestSchema = { type: 'string', pattern: exact(SHA256_PATTERN) };

const required = ['verify_id', 'hardware_profile', 'evaluated_at', 'leaf_cert_pem'];
const properties = {
  verify_id: identifierSchema,
  hardware_profile: { type: 'string', enum: [...profiles] },
  evaluated_at: instantSchema,
  leaf_cert_pem: pemCert,
  intermediate_certs_pem: { type: 'array', minItems: 0, maxItems: 6, items: pemCert },
  trust_anchors_pem: { type: 'array', minItems: 1, maxItems: 4, items: pemCert },
  trust_mode: { type: 'string', enum: [...modes] },
  crl_snapshots_pem: { type: 'array', minItems: 0, maxItems: 4, items: pemCrl },
  require_crl: { type: 'boolean', default: false },
  expected_leaf_spki_sha256: digestSchema,
};

export const inputSchema = {
  type: 'object', additionalProperties: false, required: [...required], properties,
  anyOf: [
    {
      properties: { trust_mode: { const: 'caller_anchors_only' } },
      required: ['trust_mode', 'trust_anchors_pem'],
    },
    {
      properties: { hardware_profile: { const: 'custom_hardware_root' } },
      required: ['trust_anchors_pem'], not: { required: ['trust_mode'] },
    },
    {
      properties: { hardware_profile: { enum: profiles.slice(0, -1) }, trust_mode: { const: 'pinned_vendor_only' } },
      not: { required: ['trust_anchors_pem'] },
    },
    {
      properties: { hardware_profile: { enum: profiles.slice(0, -1) }, trust_mode: { const: 'pinned_or_caller' } },
      required: ['trust_mode'],
    },
  ],
};

const identifier = new RegExp(identifierSchema.pattern, 'u');
const digest = new RegExp(digestSchema.pattern, 'u');
const certPattern = new RegExp(pemCert.pattern, 'u');
const crlPattern = new RegExp(pemCrl.pattern, 'u');
const fields = new Set(Object.keys(properties));

export const record = value => value !== null && typeof value === 'object' &&
  [null, Object.prototype].includes(Object.getPrototypeOf(value));
export const isIdentifier = value => typeof value === 'string' && identifier.test(value);
export const isDigest = value => typeof value === 'string' && digest.test(value);
export const isInstant = value => typeof value === 'string' && value.length <= instantLimit &&
  !/[^0-9.T:Z-]/u.test(value) && Number.isFinite(strictInstantMs(value));
export const defaultMode = profile => profile === 'custom_hardware_root' ? 'caller_anchors_only' : 'pinned_vendor_only';
export const modeAllowed = (profile, mode) => modes.includes(mode) &&
  (profile !== 'custom_hardware_root' || mode === 'caller_anchors_only');

export class RequestError extends Error {}

function requireInput(ok, code = invalidRequest) {
  if (!ok) throw new RequestError(code);
}

function decodePem(value, limit, pattern) {
  requireInput(typeof value === 'string' && value.length <= limit && pattern.test(value));
  const lines = value.split(/\r?\n/u);
  if (lines.at(-1) === '') lines.pop();
  const binary = atob(lines.slice(1, -1).join(''));
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

function pemList(document, key, min, max, limit, pattern) {
  if (!Object.hasOwn(document, key)) return [];
  const list = document[key];
  requireInput(Array.isArray(list) && list.length >= min && list.length <= max);
  return Array.from(list, value => decodePem(value, limit, pattern));
}

export function parseHardwareRequest(document) {
  requireInput(record(document) && required.every(key => Object.hasOwn(document, key)) &&
    Object.keys(document).every(key => fields.has(key)), 'invalid_fields');
  const { verify_id, hardware_profile, evaluated_at } = document;
  requireInput(isIdentifier(verify_id) && profiles.includes(hardware_profile) && isInstant(evaluated_at));
  const trust_mode = Object.hasOwn(document, 'trust_mode') ? document.trust_mode : defaultMode(hardware_profile);
  const require_crl = Object.hasOwn(document, 'require_crl') ? document.require_crl : false;
  const expected = Object.hasOwn(document, 'expected_leaf_spki_sha256') ? document.expected_leaf_spki_sha256 : null;
  requireInput(modeAllowed(hardware_profile, trust_mode) && typeof require_crl === 'boolean');
  requireInput(!Object.hasOwn(document, 'expected_leaf_spki_sha256') || isDigest(expected));
  const anchors = pemList(document, 'trust_anchors_pem', 1, 4, certLimit, certPattern);
  requireInput((trust_mode !== 'pinned_vendor_only' || anchors.length === 0) &&
    (trust_mode !== 'caller_anchors_only' || anchors.length > 0));
  return {
    verify_id, hardware_profile, evaluated_at, trust_mode, require_crl,
    evaluatedMs: strictInstantMs(evaluated_at), expected, anchors,
    leaf: decodePem(document.leaf_cert_pem, certLimit, certPattern),
    intermediates: pemList(document, 'intermediate_certs_pem', 0, 6, certLimit, certPattern),
    snapshots: pemList(document, 'crl_snapshots_pem', 0, 4, crlLimit, crlPattern),
  };
}
