import {
  digestSchema, identifierSchema, instantSchema, kind, modes, profiles, schema,
} from './hardware-request.mjs';
import { fixed, honesty, refusalCodes } from './hardware-result.mjs';

const integer = maximum => ({ type: 'integer', minimum: 0, maximum });
const octet = integer(255);
const fixedHex = digits => ({ type: 'string', pattern: `^[0-9a-f]{${digits}}(?![\\s\\S])` });
const nullable = value => ({ anyOf: [value, { type: 'null' }] });
const closed = (properties, required = Object.keys(properties)) => ({
  type: 'object', additionalProperties: false, properties, required,
});

export const intelFields = {
  component_svns: { type: 'array', minItems: 16, maxItems: 16, items: octet },
  pce_svn: integer(65535), cpu_svn: fixedHex(32), pce_id: fixedHex(4), fmspc: fixedHex(12), sgx_type: integer(1),
};
export const amdFields = { bootloader: octet, tee: octet, snp: octet, microcode: octet };
const extracted = { anyOf: [
  closed({}), closed(intelFields, ['component_svns', 'pce_svn', 'cpu_svn']), closed(amdFields),
] };
export const anchorSources = Object.freeze(['pinned_vendor_root', 'caller_anchored_root']);
export const coverages = Object.freeze(['none', 'partial', 'complete']);
export const grades = Object.freeze(['public_sandbox', 'sandbox_key', 'test_billing_sandbox', 'licensed_tier1']);

export const receiptProperties = {
  kind: { const: kind },
  schema: { const: schema },
  doc_sha256: digestSchema,
  verify_id: identifierSchema,
  hardware_profile: { type: 'string', enum: [...profiles] },
  evaluated_at: instantSchema,
  trust_mode: { type: 'string', enum: [...modes] },
  require_crl: { type: 'boolean' },
  verdict: { type: 'string', enum: ['verified', 'refused'] },
  refusal_codes: { type: 'array', maxItems: 1, items: { type: 'string', enum: [...refusalCodes] } },
  chain_depth: { anyOf: [{ const: 0 }, { type: 'integer', minimum: 2, maximum: 8 }] },
  anchor_source: nullable({ type: 'string', enum: [...anchorSources] }),
  anchor_fingerprint_sha256: nullable(digestSchema),
  leaf_fingerprint_sha256: digestSchema,
  leaf_spki_sha256: nullable(digestSchema),
  leaf_spki_matched: { type: ['boolean', 'null'] },
  chain_fingerprints: { type: 'array', items: digestSchema, maxItems: 8, uniqueItems: true },
  extracted_extensions: extracted,
  crl_checked: { type: 'boolean' },
  crl_coverage: { type: 'string', enum: [...coverages] },
  crl_revoked_match: { type: ['boolean', 'null'] },
  ...Object.fromEntries(Object.keys(fixed).map(key => [key, { const: false }])),
  honesty_boundary: { type: 'string', enum: profiles.map(honesty) },
};
export const signedProperties = {
  observed_at: instantSchema,
  attestation_tier: { type: 'string', enum: [...grades] },
  production_audit_eligible: { type: 'boolean' },
  tenant_id: { type: 'string', minLength: 1 },
  key_id: digestSchema,
  receipt_sha256: digestSchema,
  signatures: closed({ ed25519: fixedHex(128), ml_dsa_65: fixedHex(6618) }),
};
const signedReceipt = closed({ ...receiptProperties, ...signedProperties },
  [...Object.keys(receiptProperties), ...Object.keys(signedProperties).filter(key => key !== 'tenant_id')]);
export const responseSchema = closed({ receipt: signedReceipt, key_id: digestSchema }, ['receipt']);
