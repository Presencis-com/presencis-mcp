export const kind = 'pqc_migrate';
export const schema = 'presencis-pqc-migrate-v1';
export const route = '/v1/security/pqc-migrate';
export const invalidRequest = 'invalid_pqc_migrate_request';
export const maxInputBytes = 524288;
export const policyVersion = 'presencis-pqc-planning-v1';
export const boundary = 'Planning for the declared inventory and modeled profile. Dates are planning targets. Transport negotiation, implementation assurance, and legal conformity need independent evidence.';

const { hasOwn } = Object;
const idPattern = '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$';
const id = new RegExp(idPattern);
const invisible = /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u;
const textPattern = '^[^\\u0000-\\u001f\\u007f-\\u009f\\u2028\\u2029]+$';
const hostLabel = '[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?';
const word = '[0-9a-fA-F]{1,4}';
const octet = '(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])';
const lastWords = `(?:${word}:${word}|(?:${octet}\\.){3}${octet})`;
const addressForms = [
  `(?:${word}:){6}${lastWords}`, `::(?:${word}:){5}${lastWords}`,
  ...Array.from({ length: 5 }, (_, n) => `(?:(?:${word}:){0,${n}}${word})?::(?:${word}:){${4 - n}}${lastWords}`),
  `(?:(?:${word}:){0,5}${word})?::${word}`, `(?:(?:${word}:){0,6}${word})?::`,
];
const hostPattern = `^(?:${hostLabel}(?:\\.${hostLabel})*\\.?|${addressForms.join('|')})$`;
const hostRegex = new RegExp(hostPattern);
const identifier = value => typeof value === 'string' && id.exec(value)?.[0] === value;
const ascii = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const cleanText = (value, max) => typeof value === 'string' && value.length > 0 && [...value].length <= max && !invisible.test(value);
const listHas = (values, value) => values.includes(value);

function row(roles, family, options = {}) {
  return Object.freeze({ roles: Object.freeze(roles), family, ...options });
}

const slh = ['SHA2', 'SHAKE'].flatMap(family => [[128, 1], [192, 3], [256, 5]].flatMap(([set, category]) =>
  ['s', 'f'].map(variant => [`SLH-DSA-${family}-${set}${variant}`, row(['signature'], 'slh', { category })])));

export const algorithms = Object.freeze(Object.fromEntries([
  ...[[512, 1], [768, 3], [1024, 5]].map(([set, category]) => [`ML-KEM-${set}`, row(['kex'], 'kem', { category })]),
  ...[[44, 2], [65, 3], [87, 5]].map(([set, category]) => [`ML-DSA-${set}`, row(['signature'], 'mldsa', { category })]),
  ...slh,
  ['X25519MLKEM768', row(['kex'], 'hybrid', { kemCategory: 3 })],
  ['SecP256r1MLKEM768', row(['kex'], 'hybrid', { kemCategory: 3 })],
  ['SecP384r1MLKEM1024', row(['kex'], 'hybrid', { kemCategory: 5 })],
  ['X25519MLKEM1024', row(['kex'], 'inventory_only')],
  ...[128, 192, 256].flatMap(bits => [
    [`AES-${bits}-GCM`, row(['symmetric'], 'aead', { bits })],
    [`AES-${bits}-CBC`, row(['symmetric'], 'block-cipher', { bits })],
  ]),
  ...['ChaCha20-Poly1305', 'XChaCha20-Poly1305'].map(name => [name, row(['symmetric'], 'aead', { bits: 256 })]),
  ['3DES', row(['symmetric'], 'block-cipher', { bits: 192, deprecated: true })],
  ['RC4', row(['symmetric'], 'stream-cipher', { variableBits: true, deprecated: true })],
  ...[224, 256, 384, 512].map(strength => [`SHA-${strength}`, row(['hash'], 'hash', { strength })]),
  ...[256, 384, 512].map(strength => [`SHA3-${strength}`, row(['hash'], 'hash', { strength })]),
  ...['SHA-1', 'MD5'].map(name => [name, row(['hash'], 'hash', { deprecated: true })]),
  ...[256, 384, 512].map(strength => [`HKDF-SHA${strength}`, row(['kdf'], 'kdf', { strength })]),
  ['PBKDF2-SHA256', row(['kdf'], 'password')],
  ...[['X25519', 256], ['X448', 448], ...[256, 384, 521].map(bits => [`ECDHE-P${bits}`, bits]),
    ...[1024, 2048, 3072, 4096].map(bits => [`DH-${bits}`, bits])]
    .map(([name, bits]) => [name, row(['kex'], 'key-agree', { bits, classical: true, deprecated: bits === 1024 })]),
  ...[1024, 2048, 3072, 4096].map(bits =>
    [`RSA-${bits}`, row(['kex', 'signature'], 'pke', { bits, classical: true, deprecated: bits === 1024 })]),
  ...[['Ed25519', 256], ['Ed448', 448], ...[256, 384, 521].map(bits => [`ECDSA-P${bits}`, bits]),
    ...[1024, 2048, 3072].map(bits => [`DSA-${bits}`, bits])]
    .map(([name, bits]) => [name, row(['signature'], 'signature', { bits, classical: true, deprecated: bits === 1024 })]),
  ...['TLS_1_3_CNSA_2_0', 'TLS_1_3_HYBRID_PQC', 'TLS_1_3_CLASSICAL', 'TLS_1_2_ECDHE', 'TLS_1_2_UNSPECIFIED',
    'TLS_1_2_RSA_KEX', 'TLS_1_1', 'TLS_1_0'].map((name, i) =>
    [name, row(['tls_profile'], 'protocol', { classical: i >= 2, deprecated: i >= 5 })]),
]));

const fold = value => value.toUpperCase().replace(/[ _]/g, '-');
const aliases = new Map();
function addAlias(token, name) {
  const key = fold(token);
  if (aliases.has(key) && aliases.get(key) !== name) throw new Error('Conflicting cryptographic algorithm alias.');
  aliases.set(key, name);
}

const extraAliases = {
  MLKEM512: 'ML-KEM-512', MLKEM768: 'ML-KEM-768', MLKEM1024: 'ML-KEM-1024',
  MLDSA44: 'ML-DSA-44', MLDSA65: 'ML-DSA-65', MLDSA87: 'ML-DSA-87',
  SHA1: 'SHA-1', SHA224: 'SHA-224', SHA256: 'SHA-256', SHA384: 'SHA-384', SHA512: 'SHA-512',
  'HKDF-SHA-256': 'HKDF-SHA256', 'HKDF-SHA-384': 'HKDF-SHA384', 'HKDF-SHA-512': 'HKDF-SHA512',
  'PBKDF2-HMAC-SHA256': 'PBKDF2-SHA256', 'DES-EDE3-CBC': '3DES', 'TRIPLE-DES': '3DES',
  'AES128-GCM': 'AES-128-GCM', 'AES192-GCM': 'AES-192-GCM', 'AES256-GCM': 'AES-256-GCM',
  'AES128-CBC': 'AES-128-CBC', 'AES192-CBC': 'AES-192-CBC', 'AES256-CBC': 'AES-256-CBC',
  'CHACHA20-POLY1305@OPENSSH.COM': 'ChaCha20-Poly1305',
  'AES128-GCM@OPENSSH.COM': 'AES-128-GCM', 'AES256-GCM@OPENSSH.COM': 'AES-256-GCM',
  'CURVE25519-SHA256': 'X25519', 'CURVE25519-SHA256@LIBSSH.ORG': 'X25519',
  'ECDH-SHA2-NISTP256': 'ECDHE-P256', 'ECDH-SHA2-NISTP384': 'ECDHE-P384', 'ECDH-SHA2-NISTP521': 'ECDHE-P521',
  'ECDSA-SHA2-NISTP256': 'ECDSA-P256', 'ECDSA-SHA2-NISTP384': 'ECDSA-P384', 'ECDSA-SHA2-NISTP521': 'ECDSA-P521',
  'DIFFIE-HELLMAN-GROUP14-SHA256': 'DH-2048', 'DIFFIE-HELLMAN-GROUP16-SHA512': 'DH-4096',
  'DIFFIE-HELLMAN-GROUP1-SHA1': 'DH-1024', 'SSH-ED25519': 'Ed25519',
  TLSV1: 'TLS_1_0', 'TLSV1.0': 'TLS_1_0', 'TLS1.0': 'TLS_1_0', 'TLS1.1': 'TLS_1_1', 'TLSV1.1': 'TLS_1_1',
  'TLS1.2': 'TLS_1_2_UNSPECIFIED', 'TLSV1.2': 'TLS_1_2_UNSPECIFIED',
  'TLS1.3': 'TLS_1_3_CLASSICAL', 'TLSV1.3': 'TLS_1_3_CLASSICAL',
  'TLSV1-0': 'TLS_1_0', 'TLSV1-1': 'TLS_1_1', 'TLSV1-2': 'TLS_1_2_UNSPECIFIED', 'TLSV1-3': 'TLS_1_3_CLASSICAL',
  'TLS-1.0': 'TLS_1_0', 'TLS-1.1': 'TLS_1_1', 'TLS-1.2': 'TLS_1_2_UNSPECIFIED', 'TLS-1.3': 'TLS_1_3_CLASSICAL',
  'TLS-1-0': 'TLS_1_0', 'TLS-1-1': 'TLS_1_1', 'TLS-1-2': 'TLS_1_2_UNSPECIFIED', 'TLS-1-3': 'TLS_1_3_CLASSICAL',
};
for (const name of Object.keys(algorithms)) addAlias(name, name);
for (const [token, name] of Object.entries(extraAliases)) addAlias(token, name);

export function canonicalAlgorithm(value) {
  return typeof value === 'string' && /^[A-Za-z0-9._@ -]{1,64}$/.exec(value)?.[0] === value
    ? aliases.get(fold(value)) ?? null : null;
}

const policies = Object.freeze({
  cnsa_2_0: { category: 5, hybrid: false, year: 2030, scope: 'National Security Systems', reference: 'https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/' },
  nist_ir_8547: { category: 3, hybrid: true, year: 2035, scope: 'Initial public draft on transition planning', reference: 'https://doi.org/10.6028/NIST.IR.8547.ipd' },
  eu_cra_2027: { category: 3, hybrid: true, year: 2027, scope: 'Regulation (EU) 2024/2847, Article 71 and Annex I', reference: 'https://eur-lex.europa.eu/eli/reg/2024/2847/oj' },
  bsi_tr_02102: { category: 3, hybrid: true, year: 2030, scope: 'BSI TR-02102 cryptographic guidance', reference: 'https://www.bsi.bund.de/' },
  anssi_pqc: { category: 3, hybrid: true, year: 2030, scope: 'ANSSI post-quantum transition guidance', reference: 'https://cyber.gouv.fr/' },
});
export const profiles = Object.freeze(Object.keys(policies));
const primitives = ['kex', 'signature', 'symmetric', 'hash', 'kdf', 'tls_profile'];
const exposures = ['external', 'internal', 'offline_archive'];
const statuses = ['deprecated_broken', 'quantum_vulnerable', 'policy_upgrade_required', 'policy_compliant'];
const priorities = ['P0_immediate', 'P1_urgent', 'P2_planned', 'P3_scheduled', 'none'];
const risks = ['none', 'harvest_now_decrypt_later', 'critical_seize_and_decrypt'];
const efforts = ['low', 'medium', 'high', 'critical'];
const verdicts = ['critical_action_required', 'migration_required', 'policy_compliant'];
const cautionValues = ['host_operator_not_assessed', 'tls_evidence_incomplete', 'hybrid_group_not_admitted', 'archive_security_margin'];

const integer = (minimum, maximum, defaultValue) => ({
  type: 'integer', minimum, maximum, ...(defaultValue === undefined ? {} : { default: defaultValue }),
});
const nullable = item => ({ anyOf: [item, { type: 'null' }] });
const enumeration = (values, defaultValue) => ({
  type: 'string', enum: [...values], ...(defaultValue === undefined ? {} : { default: defaultValue }),
});
const array = (items, minItems, maxItems, uniqueItems = false) => ({
  type: 'array', items, minItems, maxItems, ...(uniqueItems ? { uniqueItems } : {}),
});
const object = (properties, required = Object.keys(properties)) => ({ type: 'object', properties, required, additionalProperties: false });
const shortText = (maxLength, pattern = textPattern) => ({ type: 'string', minLength: 1, maxLength, pattern });
const str = { type: 'string' }, bool = { type: 'boolean' };
const identifierSchema = shortText(128, idPattern);
const hostSchema = shortText(253, hostPattern);
const assetInput = object({
  asset_id: identifierSchema, name: shortText(128), primitive: enumeration(primitives),
  algorithm: shortText(64, '^[A-Za-z0-9._@ -]{1,64}$'), key_bits: integer(64, 16384),
  shelf_life_years: integer(0, 100), host: hostSchema, exposure: enumeration(exposures, 'internal'),
  usage_count: integer(1, 10000, 1), depends_on: array(identifierSchema, 0, 16, true),
  source_ref: shortText(160),
}, ['asset_id', 'name', 'primitive', 'algorithm', 'shelf_life_years']);
const parameters = {
  system_id: identifierSchema, policy_profile: enumeration(profiles), assessment_year: integer(2025, 2040, 2026),
  quantum_horizon_years: integer(1, 50, 10), migration_years: integer(0, 30, 3), prefer_hybrid: bool,
};
export const inputSchema = object({ ...parameters, assets: array(assetInput, 1, 64) }, ['system_id', 'policy_profile', 'assets']);
const hash = { type: 'string', pattern: '^[a-f0-9]{64}$' };
const assessmentFields = {
  compliance_status: enumeration(statuses), mosca_excess_years: nullable(integer(-50, 129)), mosca_breach: bool,
  deadline_breach: bool, hndl_fusion_risk: enumeration(risks), dependent_asset_count: integer(0, 63),
  migration_wave: nullable(integer(1, 64)), urgency_score: integer(0, 1000), priority_tier: enumeration(priorities),
  effort_tier: enumeration(efforts), caution_flags: array(enumeration(cautionValues), 0, cautionValues.length, true),
};
const assetProperties = {
  ...assetInput.properties, algorithm: enumeration(Object.keys(algorithms)), host: nullable(hostSchema),
  operator_id: nullable(identifierSchema), jurisdiction: nullable({ type: 'string', pattern: '^[A-Z]{2}$' }),
  resolution: nullable(enumeration(['catalogued', 'not_assessed'])),
  disclosure_reach: nullable(enumeration(['yes', 'no', 'contested'])), ...assessmentFields,
};
const assessedAsset = object(assetProperties, Object.keys(assetProperties).filter(k => k !== 'key_bits' && k !== 'source_ref'));
const counts = values => object(Object.fromEntries(values.map(value => [value, integer(0, 64)])));
const assessmentProperties = {
  ...parameters, policy_version: { const: policyVersion }, planning_target_year: integer(2027, 2035),
  projected_completion_year: integer(2025, 2070),
  keys_custodied: { const: false }, code_executed: { const: false },
  asset_count: integer(1, 64), remediation_count: integer(0, 64), compliant_count: integer(0, 64),
  mosca_breach_count: integer(0, 64), deadline_breach_count: integer(0, 64),
  compliance_counts: counts(statuses), priority_counts: counts(priorities), risk_counts: counts(risks),
  wave_count: integer(0, 64), assets: array(assessedAsset, 1, 64),
  caution_flags: assessmentFields.caution_flags, verdict: enumeration(verdicts), honesty_boundary: { const: boundary },
};
export const artifacts = Object.freeze([
  Object.freeze({ field: 'migration_cbom', digestField: 'migration_cbom_sha256' }),
  Object.freeze({ field: 'remediation_plan', digestField: 'remediation_plan_sha256' }),
]);
export const receiptProperties = {
  ...assessmentProperties, ...Object.fromEntries(artifacts.map(({ digestField }) => [digestField, hash])),
};
const actionProperties = {
  asset_id: identifierSchema, primitive: enumeration(primitives), current_algorithm: enumeration(Object.keys(algorithms)),
  ...assessmentFields, planning_target_year: integer(2027, 2035),
  action: enumeration(['replace', 'review_password_derivation', 'review_transport_binding']),
  target: nullable(enumeration(Object.keys(algorithms))), reason_codes: array(str, 1, 8, true),
  prerequisites: array(str, 1, 4), implementation: str, interoperability_test: str, rollback: str,
};
export const responseProperties = {
  migration_cbom: object({
    bomFormat: { const: 'CycloneDX' }, specVersion: { const: '1.6' }, version: integer(1, 1),
    components: array(object({
      type: { const: 'cryptographic-asset' }, 'bom-ref': str, name: str, description: str,
      cryptoProperties: { oneOf: [
        object({ assetType: { const: 'algorithm' }, algorithmProperties: object({
          primitive: str, cryptoFunctions: array(str, 1, 2), nistQuantumSecurityLevel: integer(1, 5),
        }, ['primitive', 'cryptoFunctions']) }),
        object({ assetType: { const: 'protocol' }, protocolProperties: object({ type: { const: 'tls' }, version: str }) }),
      ] },
      properties: array(object({ name: str, value: str }), 1, 4),
    }), 1, 64),
    dependencies: array(object({ ref: str, dependsOn: array(str, 0, 16, true) }), 1, 64),
  }),
  remediation_plan: object({
    ...Object.fromEntries(Object.entries(assessmentProperties).filter(([key]) => key !== 'assets')),
    planning_basis: object({ designation: { const: 'planning_target' }, scope: str, reference: str }),
    standards: array(object({ publication: str, reference: str, applicability: str }), 3, 4),
    actions: array(object(actionProperties), 0, 64),
    waves: array(object({ migration_wave: integer(1, 64), asset_ids: array(identifierSchema, 1, 64, true) }), 0, 64),
  }),
};

export const sample = {
  system_id: 'gateway-demo', policy_profile: 'nist_ir_8547', assets: [
    { asset_id: 'exchange', name: 'Gateway key exchange', primitive: 'kex', algorithm: 'X25519',
      exposure: 'external', shelf_life_years: 12, key_bits: 256, host: 'gateway.example.com' },
    { asset_id: 'transport', name: 'Gateway transport', primitive: 'tls_profile', algorithm: 'TLS_1_2_UNSPECIFIED',
      exposure: 'external', shelf_life_years: 12, depends_on: ['exchange'] },
    { asset_id: 'signing', name: 'Signing service', primitive: 'signature', algorithm: 'ML-DSA-87', shelf_life_years: 0 },
    { asset_id: 'agreement', name: 'Recovery key exchange', primitive: 'kex', algorithm: 'X25519',
      shelf_life_years: 8, host: 'auth.example.com' },
  ],
};

export class MigrationInputError extends Error {}
function requireInput(condition, field) {
  if (!condition) throw new MigrationInputError(field);
}

const plain = value => value !== null && typeof value === 'object' &&
  [Object.prototype, null].includes(Object.getPrototypeOf(value));

function accepts(spec, value) {
  if (spec.anyOf) return spec.anyOf.some(choice => accepts(choice, value));
  if (hasOwn(spec, 'const')) return Object.is(value, spec.const);
  if (spec.enum) return listHas(spec.enum, value);
  switch (spec.type) {
    case 'boolean': return typeof value === 'boolean';
    case 'null': return value === null;
    case 'integer': return Number.isSafeInteger(value) && value >= spec.minimum && value <= spec.maximum;
    case 'string': return (spec.maxLength === undefined ? typeof value === 'string' : cleanText(value, spec.maxLength)) &&
      (spec.pattern === undefined || new RegExp(spec.pattern).exec(value)?.[0] === value);
    case 'array': return Array.isArray(value) && value.length >= spec.minItems && value.length <= spec.maxItems &&
      Reflect.ownKeys(value).length === value.length + 1 &&
      Array.from(value).every((item, index) => hasOwn(value, index) && accepts(spec.items, item)) &&
      (!spec.uniqueItems || new Set(value).size === value.length);
    case 'object': return plain(value) && spec.required.every(key => hasOwn(value, key)) &&
      Reflect.ownKeys(value).every(key => hasOwn(spec.properties, key) && accepts(spec.properties[key], value[key]));
    default: return false;
  }
}

export function sourceReference(value) {
  if (!cleanText(value, 160) || /[\\%?#]/u.test(value) || /^(?:[A-Za-z]|https?|file|ftp|ssh|data):/i.test(value)) return false;
  const match = /^([^:]+)(?::[1-9][0-9]*)?$/.exec(value);
  return match?.[0] === value && match[1].split('/').every(part => part !== '' && part !== '.' && part !== '..');
}

export function unassessedHost(raw) {
  if (!cleanText(raw, 253) || hostRegex.exec(raw)?.[0] !== raw) return null;
  return { host: raw.toLowerCase().replace(/\.$/, ''), resolution: 'not_assessed', operator_id: null,
    jurisdiction: null, disclosure_reach: null };
}

function hostEvidence(raw, observed) {
  const normalized = unassessedHost(raw);
  if (normalized === null || observed?.host !== normalized.host) return false;
  if (observed.resolution === 'not_assessed') {
    return observed.operator_id === null && observed.jurisdiction === null && observed.disclosure_reach === null;
  }
  return observed.resolution === 'catalogued' && identifier(observed.operator_id) &&
    typeof observed.jurisdiction === 'string' && /^[A-Z]{2}$/.test(observed.jurisdiction) &&
    listHas(['no', 'yes', 'contested'], observed.disclosure_reach) &&
    !normalized.host.includes(':') && !normalized.host.split('.').every(label => /^\d+$/.test(label));
}

function normalizedInventory(doc, resolve) {
  requireInput(accepts(inputSchema, doc), 'Request fields or bounds are invalid.');
  const policy = policies[doc.policy_profile], prefer_hybrid = doc.prefer_hybrid ?? policy.hybrid;
  requireInput(doc.policy_profile !== 'cnsa_2_0' || !prefer_hybrid, 'CNSA 2.0 requires the modeled standalone groups.');
  const settings = {
    system_id: doc.system_id, policy_profile: doc.policy_profile, assessment_year: doc.assessment_year ?? 2026,
    quantum_horizon_years: doc.quantum_horizon_years ?? 10, migration_years: doc.migration_years ?? 3, prefer_hybrid,
  };
  const assets = new Map();
  for (const asset of doc.assets) {
    const { asset_id, primitive, key_bits, source_ref } = asset, algorithm = canonicalAlgorithm(asset.algorithm);
    const entry = algorithms[algorithm];
    requireInput(!assets.has(asset_id), 'Asset identifiers must be unique.');
    requireInput(entry?.roles.includes(primitive), 'Algorithm or primitive is unsupported.');
    requireInput(key_bits === undefined || entry.variableBits || key_bits === entry.bits, 'Key size contradicts the algorithm.');
    requireInput(source_ref === undefined || sourceReference(source_ref), 'Source reference must be a relative file and optional line.');
    const evidence = asset.host === undefined ? null : resolve(asset.host, asset_id);
    requireInput(asset.host === undefined || hostEvidence(asset.host, evidence), 'Host syntax or evidence is invalid.');
    assets.set(asset_id, {
      ...asset, algorithm, host: evidence?.host ?? null, operator_id: evidence?.operator_id ?? null,
      jurisdiction: evidence?.jurisdiction ?? null, resolution: evidence?.resolution ?? null,
      disclosure_reach: evidence?.disclosure_reach ?? null, exposure: asset.exposure ?? 'internal',
      usage_count: asset.usage_count ?? 1, depends_on: [...(asset.depends_on ?? [])].sort(ascii),
    });
  }
  return { settings, policy, assets: new Map([...assets].sort(([a], [b]) => ascii(a, b))) };
}

function topologicalOrder(assets) {
  const active = new Set(), done = new Set(), order = [], children = new Map([...assets.keys()].map(key => [key, []]));
  for (const asset of assets.values()) {
    for (const dep of asset.depends_on) {
      requireInput(assets.has(dep) && dep !== asset.asset_id, 'Dependency must reference a different asset in the inventory.');
      children.get(dep).push(asset.asset_id);
    }
  }
  function visit(key) {
    if (done.has(key)) return;
    requireInput(!active.has(key), 'Dependencies contain a cycle.');
    active.add(key);
    assets.get(key).depends_on.forEach(visit);
    active.delete(key);
    done.add(key);
    order.push(key);
  }
  for (const key of assets.keys()) visit(key);
  const dependents = new Map();
  for (const key of [...order].reverse()) {
    const downstream = new Set();
    for (const child of children.get(key)) {
      downstream.add(child);
      for (const desc of dependents.get(child)) downstream.add(desc);
    }
    dependents.set(key, downstream);
  }
  return { order, dependents };
}

function classification(asset, settings, policy, byId) {
  const entry = algorithms[asset.algorithm], cnsa = settings.policy_profile === 'cnsa_2_0';
  if (entry.deprecated) return statuses[0];
  if (entry.classical) return statuses[1];
  let approved = false;
  switch (asset.primitive) {
    case 'kex':
      approved = cnsa ? asset.algorithm === 'ML-KEM-1024' : (entry.category ?? entry.kemCategory ?? 0) >= policy.category;
      break;
    case 'signature':
      approved = cnsa ? asset.algorithm === 'ML-DSA-87' : entry.category >= policy.category;
      break;
    case 'symmetric':
      approved = entry.family === 'aead' && entry.bits >= 256 && (!cnsa || asset.algorithm === 'AES-256-GCM');
      break;
    case 'hash':
      approved = entry.strength >= 384 && (!cnsa || listHas(['SHA-384', 'SHA-512'], asset.algorithm));
      break;
    case 'kdf':
      approved = entry.family === 'kdf' && entry.strength >= 384;
      break;
    case 'tls_profile':
      approved = asset.algorithm === (cnsa ? 'TLS_1_3_CNSA_2_0' : 'TLS_1_3_HYBRID_PQC') && asset.depends_on.some(dep => {
        const exchange = byId.get(dep);
        return exchange.primitive === 'kex' && (cnsa ? exchange.algorithm === 'ML-KEM-1024' :
          algorithms[exchange.algorithm].kemCategory >= policy.category);
      });
      break;
  }
  return approved ? statuses[3] : statuses[2];
}

const endpoint = asset => asset.primitive === 'tls_profile' || asset.primitive === 'kex';
const canMatch = (a, b) => a.host === null || b.host === null || a.host === b.host;
const reachIsCritical = item => item.disclosure_reach === 'yes' || item.disclosure_reach === 'contested';

function assess(assets, settings, policy, graph) {
  const classifications = new Map([...assets].map(([key, asset]) => [key, classification(asset, settings, policy, assets)]));
  const exposedEndpoints = [...assets.values()].filter(item => endpoint(item) && item.exposure === 'external' &&
    classifications.get(item.asset_id) !== statuses[3]);
  const assessed = new Map(), completion = new Map();
  const projected = settings.assessment_year + settings.migration_years;
  for (const key of graph.order) {
    const asset = assets.get(key), entry = algorithms[asset.algorithm];
    const carriers = asset.primitive === 'symmetric' && asset.exposure !== 'offline_archive'
      ? exposedEndpoints.filter(other => canMatch(asset, other)) : [];
    const archive = asset.primitive === 'symmetric' && asset.exposure === 'offline_archive' && (asset.key_bits ?? entry.bits ?? 256) < 256;
    const relevant = endpoint(asset) || carriers.length > 0 || archive;
    const excess = relevant ? asset.shelf_life_years + settings.migration_years - settings.quantum_horizon_years : null;
    const breach = excess > 0 && (archive || carriers.length > 0 || exposedEndpoints.includes(asset));
    const critical = breach && ((exposedEndpoints.includes(asset) || carriers.length > 0) && reachIsCritical(asset) ||
      carriers.some(reachIsCritical));
    let status = classifications.get(key);
    if (status === statuses[3] && breach) status = statuses[2];
    const remediation = status !== statuses[3], deadline = remediation && projected > policy.year;
    const dependent = graph.dependents.get(key).size;
    const previous = Math.max(0, ...asset.depends_on.map(dep => completion.get(dep)));
    const wave = previous + Number(remediation);
    completion.set(key, wave);
    const score = remediation ? Math.min(1000, Math.max(status === statuses[0] || critical ? 800 : 0,
      [600, 300, 150][statuses.indexOf(status)] + (breach ? Math.min(200, 20 * excess) : 0) + (deadline ? 200 : 0) +
      (critical ? 100 : 0) + ({ external: 80, offline_archive: 40 }[asset.exposure] ?? 0) +
      2 * dependent + Math.min(50, asset.usage_count - 1))) : 0;
    const cautions = [
      asset.resolution === 'not_assessed' && cautionValues[0],
      asset.primitive === 'tls_profile' && status !== statuses[3] && cautionValues[1],
      entry.family === 'inventory_only' && cautionValues[2],
      archive && cautionValues[3],
    ].filter(Boolean);
    assessed.set(key, {
      ...asset, compliance_status: status, mosca_excess_years: excess, mosca_breach: breach, deadline_breach: deadline,
      hndl_fusion_risk: critical ? risks[2] : breach ? risks[1] : risks[0], dependent_asset_count: dependent,
      migration_wave: remediation ? wave : null, urgency_score: score,
      priority_tier: priorities[score >= 800 ? 0 : score >= 500 ? 1 : score >= 250 ? 2 : score > 0 ? 3 : 4],
      effort_tier: efforts[dependent >= 16 ? 3 : endpoint(asset) || asset.primitive === 'signature' || dependent >= 4 ? 2 :
        asset.primitive === 'symmetric' || asset.primitive === 'kdf' || dependent > 0 ? 1 : 0],
      caution_flags: cautions,
    });
  }
  return [...assets.keys()].map(key => assessed.get(key));
}

const standards = [
  { publication: 'FIPS 203', reference: 'https://doi.org/10.6028/NIST.FIPS.203', applicability: 'ML-KEM key encapsulation' },
  { publication: 'FIPS 204', reference: 'https://doi.org/10.6028/NIST.FIPS.204', applicability: 'ML-DSA signatures' },
  { publication: 'FIPS 205', reference: 'https://doi.org/10.6028/NIST.FIPS.205', applicability: 'SLH-DSA signatures' },
];
const hybridEvidence = { publication: 'IETF TLS ECDHE-MLKEM working-group specification',
  reference: 'https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/',
  applicability: 'Named hybrid groups for TLS 1.3. The category applies to ML-KEM within the group.' };

function replacement(asset, settings, assets) {
  const { algorithm, primitive } = asset, entry = algorithms[algorithm];
  const cnsa = settings.policy_profile === 'cnsa_2_0';
  switch (primitive) {
    case 'kex': {
      if (cnsa) return 'ML-KEM-1024';
      const compatible = assets.some(item => item.primitive === 'tls_profile' && item.depends_on.includes(asset.asset_id)) &&
        ['X25519', 'ECDHE-P256', 'ECDHE-P384'].includes(algorithm);
      if (settings.prefer_hybrid && compatible) {
        return ({ X25519: 'X25519MLKEM768', 'ECDHE-P256': 'SecP256r1MLKEM768', 'ECDHE-P384': 'SecP384r1MLKEM1024' })[algorithm];
      }
      return 'ML-KEM-768';
    }
    case 'signature':
      return cnsa ? 'ML-DSA-87' : entry.family === 'slh' ? algorithm.replace(/128([sf])$/, '192$1') : 'ML-DSA-65';
    case 'symmetric': return entry.family === 'aead' && entry.bits === 256 && (!cnsa || algorithm === 'AES-256-GCM')
      ? null : 'AES-256-GCM';
    case 'hash': return !cnsa && algorithm.startsWith('SHA3-') ? 'SHA3-384' : 'SHA-384';
    case 'kdf': return entry.family === 'password' ? null : 'HKDF-SHA384';
    case 'tls_profile': return cnsa ? 'TLS_1_3_CNSA_2_0' : settings.prefer_hybrid ? 'TLS_1_3_HYBRID_PQC' : null;
  }
}

const steps = {
  kex: ['Upgrade peer libraries and replace the key-establishment operation. Bind the shared secret to the protocol transcript.',
    'Exercise encapsulation and decapsulation across each peer pair. Check negotiated groups and rejected fallback.'],
  signature: ['Add the target key type and signature format to the signing and verification paths. Rotate signer keys after verifiers are ready.',
    'Verify new signatures across all relying parties and reject a substituted algorithm identifier.'],
  symmetric: ['Introduce an authenticated envelope with unique nonces. Rotate keys and re-encrypt retained data as needed.',
    'Test decrypting the new format and rejecting modified ciphertext, associated data, and tags.'],
  hash: ['Version the digest format and recalculate commitments under the target hash before switching readers.',
    'Compare cross-platform test vectors and verify readers distinguish old and new digest formats.'],
  kdf: ['Version the derivation profile and preserve salt and context separation. Re-derive keys through the versioned interface.',
    'Verify cross-implementation derivation and separation between contexts.'],
  tls_profile: ['Configure TLS 1.3 on both peers and confirm authentication separately.',
    'Capture negotiated groups in a controlled handshake with each supported peer and check fallback rejection.'],
};

function makeAction(asset, summary, assets) {
  const target = replacement(asset, summary, assets);
  const password = asset.algorithm === 'PBKDF2-SHA256';
  const group = target === 'TLS_1_3_CNSA_2_0' ? 'ML-KEM-1024' : target === 'TLS_1_3_HYBRID_PQC' ? 'X25519MLKEM768' : target;
  const [implementation, interoperability_test] = password
    ? ['Benchmark a password-specific derivation profile with unique salts and calibrated cost. Migrate stored verifiers on successful authentication.',
      'Verify old and upgraded password records and check the configured resource and rate limits.']
    : target === null
      ? ['Trace the confidentiality path and configure a supported TLS 1.3 key-establishment group with each peer.',
        'Confirm negotiated key establishment across the actual consumers and check fallback rejection.']
      : steps[asset.primitive];
  return {
    asset_id: asset.asset_id, primitive: asset.primitive, current_algorithm: asset.algorithm,
    ...Object.fromEntries(Object.keys(assessmentFields).map(key => [key, asset[key]])),
    planning_target_year: summary.planning_target_year,
    action: password ? 'review_password_derivation' : target === null ? 'review_transport_binding' : 'replace', target,
    reason_codes: [asset.compliance_status, ...(asset.mosca_breach ? [asset.hndl_fusion_risk] : []),
      ...(asset.deadline_breach ? ['completion_after_planning_target'] : []), ...asset.caution_flags],
    prerequisites: ['Inventory dependent consumers and validate their supported algorithms and formats.',
      ...(endpoint(asset) ? ['Confirm protocol and peer support for ' + (group ?? 'the selected group') + '.'] : []),
      ...(asset.depends_on.length ? ['Complete prerequisite changes before this change.'] : [])],
    implementation, interoperability_test,
    rollback: 'Keep versioned recovery configuration. Restore in an isolated environment until the migration passes interoperability checks.',
  };
}

const sign = ['sign', 'verify'];
const cdxUses = {
  kem: ['kem', ['encapsulate', 'decapsulate']], hybrid: ['combiner', ['encapsulate', 'decapsulate']],
  inventory_only: ['other', ['other']], aead: ['ae', ['encrypt', 'decrypt']],
  'block-cipher': ['block-cipher', ['encrypt', 'decrypt']], 'stream-cipher': ['stream-cipher', ['encrypt', 'decrypt']],
  hash: ['hash', ['digest']], kdf: ['kdf', ['keyderive']], password: ['kdf', ['keyderive']],
  'key-agree': ['key-agree', ['keyderive']], pke: ['pke', ['encrypt', 'decrypt']],
};

function makeCbom(assets) {
  const ref = key => 'crypto/' + key;
  return {
    bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
    components: assets.map(asset => {
      const entry = algorithms[asset.algorithm];
      const [primitive, cryptoFunctions] = asset.primitive === 'signature' ? ['signature', sign] : cdxUses[entry.family] ?? [];
      const cryptoProperties = entry.family === 'protocol'
        ? { assetType: 'protocol', protocolProperties: { type: 'tls', version: asset.algorithm.slice(4, 7).replace('_', '.') } }
        : { assetType: 'algorithm', algorithmProperties: { primitive, cryptoFunctions,
          ...(entry.category === undefined ? {} : { nistQuantumSecurityLevel: entry.category }) } };
      return {
        type: 'cryptographic-asset', 'bom-ref': ref(asset.asset_id), name: asset.algorithm, description: asset.name,
        cryptoProperties,
        properties: [
          { name: 'presencis:use', value: asset.primitive },
          { name: 'presencis:compliance_status', value: asset.compliance_status },
          { name: 'presencis:mosca_breach', value: String(asset.mosca_breach) },
        ],
      };
    }),
    dependencies: assets.map(asset => ({ ref: ref(asset.asset_id), dependsOn: asset.depends_on.map(ref) })),
  };
}

function tally(assets, field, values) {
  const result = Object.fromEntries(values.map(value => [value, 0]));
  for (const asset of assets) result[asset[field]]++;
  return result;
}

export function planMigration(doc, resolve = unassessedHost) {
  const { settings, policy, assets } = normalizedInventory(doc, resolve);
  const assessed = assess(assets, settings, policy, topologicalOrder(assets));
  const pending = assessed.filter(asset => asset.migration_wave !== null)
    .sort((a, b) => a.migration_wave - b.migration_wave || b.urgency_score - a.urgency_score || ascii(a.asset_id, b.asset_id));
  const priority_counts = tally(assessed, 'priority_tier', priorities);
  const wave_count = Math.max(0, ...pending.map(asset => asset.migration_wave));
  const summary = {
    ...settings, policy_version: policyVersion,
    planning_target_year: policy.year, projected_completion_year: settings.assessment_year + settings.migration_years,
    keys_custodied: false, code_executed: false,
    asset_count: assessed.length, remediation_count: pending.length, compliant_count: assessed.length - pending.length,
    mosca_breach_count: assessed.filter(item => item.mosca_breach).length,
    deadline_breach_count: assessed.filter(item => item.deadline_breach).length,
    compliance_counts: tally(assessed, 'compliance_status', statuses), priority_counts,
    risk_counts: tally(assessed, 'hndl_fusion_risk', risks), wave_count,
    caution_flags: cautionValues.filter(flag => assessed.some(item => item.caution_flags.includes(flag))),
    verdict: verdicts[priority_counts.P0_immediate ? 0 : pending.length ? 1 : 2], honesty_boundary: boundary,
  };
  const actions = pending.map(asset => makeAction(asset, summary, assessed));
  return {
    assessment: { ...summary, assets: assessed },
    migration_cbom: makeCbom(assessed),
    remediation_plan: {
      ...summary, planning_basis: { designation: 'planning_target', scope: policy.scope, reference: policy.reference },
      standards: [...standards, ...(settings.prefer_hybrid ? [hybridEvidence] : [])], actions,
      waves: Array.from({ length: wave_count }, (_, index) => ({
        migration_wave: index + 1, asset_ids: actions.filter(action => action.migration_wave === index + 1).map(action => action.asset_id),
      })),
    },
  };
}

const tiers = ['public_sandbox', 'sandbox_key', 'test_billing_sandbox', 'licensed_tier1'];
const MANAGED_TENANT_RE = /^dev_[A-Za-z0-9_.-]{1,120}$/;
const STANDALONE_TENANT_RE = /^[A-Za-z0-9_.-]{1,128}$/;
const RESERVED_TENANT_RE = /^(?:pub[_:]|dev_)/;
const hexString = length => ({ type: 'string', pattern: `^[a-f0-9]{${length}}$` });
const envelopeFields = {
  kind: { const: kind }, schema: { const: schema }, doc_sha256: hash, receipt_sha256: hash, key_id: hash,
  observed_at: str, attestation_tier: enumeration(tiers), production_audit_eligible: bool,
  signatures: object({ ed25519: hexString(128), ml_dsa_65: hexString(6618) }),
  ...receiptProperties,
};
const publicReceipt = object(envelopeFields);
const keyedReceipt = object({ ...envelopeFields, tenant_id: shortText(128) });

function validReceiptShape(receipt) {
  const tier = receipt?.attestation_tier;
  if (!accepts(tier === 'public_sandbox' ? publicReceipt : keyedReceipt, receipt)) return false;
  if (tier !== 'public_sandbox') {
    const tenant = receipt.tenant_id;
    if (!MANAGED_TENANT_RE.test(tenant) &&
      !(tier === 'licensed_tier1' && STANDALONE_TENANT_RE.test(tenant) && !RESERVED_TENANT_RE.test(tenant))) return false;
  }
  const time = /^(\d{4}-\d{2}-\d{2})T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/
    .exec(receipt.observed_at);
  if (time?.[0] !== receipt.observed_at || !Number.isFinite(Date.parse(receipt.observed_at))) return false;
  const date = new Date(time[1]);
  return Number.isFinite(date.valueOf()) && date.toISOString().slice(0, 10) === time[1] &&
    receipt.production_audit_eligible === (tier === 'licensed_tier1');
}

const hostKeys = ['host', 'operator_id', 'jurisdiction', 'resolution', 'disclosure_reach'];
const requestFields = (value, properties) => Object.fromEntries(Object.keys(properties)
  .filter(key => hasOwn(value, key) && value[key] !== null).map(key => [key, value[key]]));
const comparable = (receipt, expected, canonicalize) => Object.keys(expected).every(key =>
  hasOwn(receipt, key) && canonicalize(receipt[key]) === canonicalize(expected[key]));

function attributedHosts(receipt) {
  const evidence = new Map(receipt.assets.map(asset => [asset.asset_id, Object.fromEntries(hostKeys.map(key => [key, asset[key]]))]));
  return (_raw, key) => evidence.get(key);
}

function fromReceipt(receipt) {
  return planMigration({ ...requestFields(receipt, parameters),
    assets: receipt.assets.map(asset => requestFields(asset, assetInput.properties)),
  }, attributedHosts(receipt));
}

export function validAssessment(receipt, { canonicalize }) {
  if (!validReceiptShape(receipt)) return false;
  return comparable(receipt, fromReceipt(receipt).assessment, canonicalize);
}

export function bindRequest(doc, _body, { canonicalize }) {
  return receipt => {
    if (!validReceiptShape(receipt)) return 'Signed assessment has an invalid receipt envelope.';
    try {
      const { settings, assets } = normalizedInventory(doc, unassessedHost);
      topologicalOrder(assets);
      const project = asset => requestFields(asset, assetInput.properties);
      const expected = [...assets.values()].map(project);
      return comparable(receipt, settings, canonicalize) && Array.isArray(receipt.assets) &&
        canonicalize(receipt.assets.map(project)) === canonicalize(expected)
        ? null : 'Signed assessment differs from the submitted inventory.';
    } catch (error) {
      if (!(error instanceof MigrationInputError)) throw error;
      return 'Submitted inventory cannot be assessed.';
    }
  };
}

export function matchesArtifact(field, digestField, receipt, supplied, { canonicalize, sha256Hex }) {
  if (!validReceiptShape(receipt)) return false;
  const text = canonicalize(supplied[field]);
  if (sha256Hex(text) !== receipt[digestField]) return false;
  // The registry reports a separate refusal for impossible custody flags.
  const checked = field === 'remediation_plan' ? { ...supplied[field], keys_custodied: false, code_executed: false } : supplied[field];
  return canonicalize(checked) === canonicalize(fromReceipt(receipt)[field]);
}

function integerShapes(spec) {
  if (spec.type === 'integer') return spec;
  if (spec.anyOf?.some(choice => choice.type === 'integer')) return spec;
  if (spec.type === 'array') {
    const items = integerShapes(spec.items);
    return items ? { ...spec, items } : null;
  }
  if (spec.type !== 'object') return null;
  const properties = Object.fromEntries(Object.entries(spec.properties)
    .map(([key, value]) => [key, integerShapes(value)]).filter(([, value]) => value !== null));
  return Object.keys(properties).length ? object(properties, spec.required.filter(key => hasOwn(properties, key))) : null;
}

const integerRule = integerShapes(object(assessmentProperties));
function integersHold(spec, value) {
  if (spec.type === 'array') return Array.isArray(value) && Array.from(value).every(item => integersHold(spec.items, item));
  if (spec.type !== 'object') return accepts(spec, value);
  return plain(value) && Object.entries(spec.properties).every(([key, item]) =>
    !hasOwn(value, key) && !spec.required.includes(key) || integersHold(item, value[key]));
}
export const validIntegers = receipt => integersHold(integerRule, receipt);
