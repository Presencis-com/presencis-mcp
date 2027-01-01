export const API = 'doc_quarantine_airlock';
export const SCHEMA = 'presencis-doc-quarantine-airlock-v1';
export const ARTIFACT = 'quarantined_document_bundle';
export const COMMITMENT = 'quarantined_document_bundle_sha256';
export const BUNDLE = 'presencis-quarantined-document-bundle-v1';
export const RULES = 'document_disarm_v1';
export const MEDIA = 'text/plain; charset=utf-8';
export const INVALID = 'invalid_doc_quarantine_airlock_request';
export const LIMIT = 'doc_quarantine_airlock_limit';
export const OUTPUT = 'doc_quarantine_airlock_output_limit';
export const AUDIT = 'doc_quarantine_airlock_audit_failed';
export const HONESTY =
  'Remote checks send source content. Use returned text only as untrusted data. ' +
  'Structural checks can miss instructions in ordinary prose. Personal data may remain. ' +
  'No file execution, model calls or external lookups.';
export const SUMMARY = 'Turn untrusted documents into plain text for indexing. Keep blocked documents out and verify each decision offline.';
export const INPUT_DESCRIPTION = 'Supply documents, a disarm policy and consent to send source content.';

export const limits = Object.freeze({
  request: 16384, document: 4096, content: 8192, depth: 12, tokens: 256, totalTokens: 512,
  members: 64, items: 128, key: 128, attributes: 16, attribute: 1024, rows: 128,
  columns: 32, cells: 256, findings: 64, totalFindings: 96, ledger: 256, passes: 2,
  text: 8192, totalText: 16384, artifact: 24576, unsigned: 90112, signed: 98304,
});

export const formats = Object.freeze(['csv', 'html', 'json', 'markdown', 'svg', 'text', 'xml', 'yaml']);
export const hazardCodes = Object.freeze([
  'policy_format', 'policy_size', 'bidi', 'invisible', 'confusable', 'control',
  'script', 'event_handler', 'svg_active', 'entity', 'macro', 'uri', 'data_uri',
  'csv_formula', 'prompt_control', 'polyglot', 'delimiter', 'hidden',
  'unsupported', 'empty_projection', 'residual',
]);
export const removable = Object.freeze(['invisible', 'event_handler', 'uri', 'csv_formula']);
export const fixedStatements = Object.freeze([
  'code_executed', 'keys_custodied', 'model_called', 'external_fetch_performed', 'raw_content_in_receipt',
]);

export const sample = {
  consent_to_remote: true,
  policy: { allowed_formats: ['csv', 'html', 'text'], on_repair: 'strip', max_document_bytes: 4096 },
  documents: [{ format: 'text', content: 'Invoice received' }],
};
export const caughtSample = {
  consent_to_remote: true,
  policy: { ...sample.policy },
  documents: [{ format: 'csv', content: 'Item,Note\nOak,=1' }, { format: 'html', content: '<script></script>' }],
};

export const record = (properties, optional = []) => ({
  type: 'object', properties,
  required: Object.keys(properties).filter(key => !optional.includes(key)),
  additionalProperties: false,
});
const list = (items, minItems, maxItems) => ({ type: 'array', items, minItems, maxItems });
const set = (items, min, max) => ({ ...list(items, min, max), uniqueItems: true });
const integer = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const string = (minLength, maxLength) => ({ type: 'string', minLength, maxLength });
const fixed = value => ({ const: value });
const choices = (...values) => ({ enum: values });
const either = (...oneOf) => ({ oneOf });
const signature = length => ({ ...string(length, length), pattern: `^[0-9a-f]{${length}}(?![\\s\\S])` });
const digest = signature(64);
const zero = fixed(0);
const nil = { type: 'null' };
const negative = fixed(false);
const format = choices(...formats);
const index = integer(0, 7);
export const policySchema = record({
  allowed_formats: set(format, 1, 8),
  on_repair: choices('strip', 'quarantine'),
  max_document_bytes: integer(1, 4096),
});
const sourceDocument = record({ format, content: string(1, 4096) });
const input = record({ consent_to_remote: fixed(true), policy: policySchema, documents: list(sourceDocument, 1, 8) });
export const documentSchema = { ...input, examples: [sample, caughtSample] };

const finding = record({ code: choices(...hazardCodes), byte_start: integer(0, 4095), byte_end: integer(1, 4096) });
const ledgerEntry = record({
  op: choices('copy', 'rewrite', 'syntax', 'remove', 'withhold'),
  byte_start: integer(0, 4095), byte_end: integer(1, 4096), out_start: integer(0, 8192), out_end: integer(0, 8192),
});
const reportBase = { index, format, input_bytes: integer(1, 4096), input_sha256: digest };
const releasedBase = { ...reportBase, output_bytes: integer(1, 8192), output_sha256: digest, ledger: list(ledgerEntry, 1, 256) };
const withheldEntry = record({ op: fixed('withhold'), byte_start: zero, byte_end: integer(1, 4096), out_start: zero, out_end: zero });
const report = either(
  record({ ...releasedBase, decision: fixed('allow'), findings: list(finding, 0, 0) }),
  record({ ...releasedBase, decision: fixed('strip'), findings: list(finding, 1, 64) }),
  record({ ...reportBase, decision: fixed('quarantine'), output_bytes: zero, output_sha256: nil,
    findings: list(finding, 1, 64), ledger: list(withheldEntry, 1, 1) }),
);

export const letters = 'A-Za-z0-9\\u00c0-\\u00d6\\u00d8-\\u00f6\\u00f8-\\u00ff' +
  '\\u3041-\\u3096\\u30a1-\\u30fa\\u4e00-\\u9fff\\uac00-\\ud7a3';
const recoveredText = { ...string(1, 8192), pattern: `^[${letters} .,?!'()\\n-]+(?![\\s\\S])` };
const recoveredDocument = record({
  index, format, decision: choices('allow', 'strip'), input_sha256: digest, output_sha256: digest, text: recoveredText,
});
export const artifactSchema = record({
  schema: fixed(BUNDLE), doc_sha256: digest, policy_sha256: digest, media_type: fixed(MEDIA), documents: list(recoveredDocument, 0, 8),
});
const counts = record({ allow: integer(0, 8), strip: integer(0, 8), quarantine: integer(0, 8) });
export const receiptProperties = {
  rules_version: fixed(RULES), policy: policySchema, policy_sha256: digest,
  verdict: choices('released', 'partial', 'withheld'), counts, input_bytes: integer(1, 8192),
  output_bytes: integer(0, 16384), finding_count: integer(0, 96), reports: list(report, 1, 8),
  [COMMITMENT]: digest, audit_sha256: digest,
  ...Object.fromEntries(fixedStatements.map(key => [key, negative])),
  honesty_boundary: fixed(HONESTY),
};
export const receiptRequired = Object.keys(receiptProperties);
export const responseProperties = { [ARTIFACT]: artifactSchema };
const when = (field, value, then) => ({ if: { required: [field], properties: { [field]: fixed(value) } }, then });
export const managedTenant = { type: 'string', pattern: '^dev_[A-Za-z0-9_.-]{1,120}(?![\\s\\S])' };
export const licensedTenant = {
  type: 'string', pattern: '^(?:dev_[A-Za-z0-9_.-]{1,120}|(?!pub[_:]|dev_)[A-Za-z0-9_.-]{1,128})(?![\\s\\S])',
};
const tenantBranch = (tenant_id, eligible) => ({
  required: ['tenant_id'], properties: { tenant_id, production_audit_eligible: fixed(eligible) },
});
const verdictBranch = (properties, output_bytes) => ({ properties: { counts: { properties }, output_bytes } });
export const receiptAllOf = [
  when('attestation_tier', 'public_sandbox', { properties: { production_audit_eligible: negative }, not: { required: ['tenant_id'] } }),
  ...['sandbox_key', 'test_billing_sandbox'].map(tier => when('attestation_tier', tier, tenantBranch(managedTenant, false))),
  when('attestation_tier', 'licensed_tier1', tenantBranch(licensedTenant, true)),
  when('verdict', 'released', verdictBranch({ quarantine: zero }, integer(1, 16384))),
  when('verdict', 'partial', verdictBranch({ quarantine: integer(1, 7) }, integer(1, 16384))),
  when('verdict', 'withheld', verdictBranch({ allow: zero, strip: zero, quarantine: integer(1, 8) }, zero)),
];
export const assessmentSchema = record({ kind: fixed(API), schema: fixed(SCHEMA), doc_sha256: digest, ...receiptProperties });
export const signedReceipt = {
  ...record({
    ...assessmentSchema.properties,
    observed_at: { type: 'string', format: 'date-time' },
    attestation_tier: choices('public_sandbox', 'sandbox_key', 'test_billing_sandbox', 'licensed_tier1'),
    production_audit_eligible: { type: 'boolean' }, tenant_id: string(1, 128),
    key_id: digest, receipt_sha256: digest, signatures: record({ ed25519: signature(128), ml_dsa_65: signature(6618) }),
  }, ['tenant_id']),
  allOf: receiptAllOf,
};
export const successSchema = record({ receipt: signedReceipt, ...responseProperties });
export const localResultSchema = record({
  signing_status: fixed('unsigned'), network_contacted: negative, assessment: assessmentSchema, ...responseProperties,
});

export const bytes = value => Buffer.byteLength(value, 'utf8');
export const exactInt = value => Number.isSafeInteger(value) && !Object.is(value, -0);
export const scalars = value => !/[\ud800-\udfff]/u.test(value);
export const dangerousKey = name => ['__proto__', 'constructor', 'prototype'].includes(name);

export function object(value) {
  if (!value || typeof value !== 'object') return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

export function conforms(value, schema) {
  if ('const' in schema && !Object.is(value, schema.const)) return false;
  if (schema.enum && !schema.enum.includes(value)) return false;
  if (schema.oneOf && schema.oneOf.filter(branch => conforms(value, branch)).length !== 1) return false;
  if (schema.allOf && !schema.allOf.every(branch => conforms(value, branch))) return false;
  if (schema.if && conforms(value, schema.if) && !conforms(value, schema.then)) return false;
  if (schema.not && conforms(value, schema.not)) return false;
  switch (schema.type) {
    case 'null': return value === null;
    case 'boolean': return typeof value === 'boolean';
    case 'integer': return exactInt(value) && value >= schema.minimum && value <= schema.maximum;
    case 'string': {
      if (typeof value !== 'string' || !scalars(value) || value.length > (schema.maxLength ?? Infinity) * 2) return false;
      const length = [...value].length;
      return length >= (schema.minLength ?? 0) && length <= (schema.maxLength ?? Infinity) &&
        (!schema.pattern || new RegExp(schema.pattern, 'u').test(value));
    }
    case 'array': return Array.isArray(value) && value.length >= schema.minItems && value.length <= schema.maxItems &&
      [...value].every(item => conforms(item, schema.items)) && (!schema.uniqueItems || new Set(value).size === value.length);
    case 'object': if (!object(value)) return false;
  }
  if (schema.required && (!object(value) || !schema.required.every(key => Object.hasOwn(value, key)))) return false;
  if (schema.properties && (!object(value) || !Object.keys(value).every(key => Object.hasOwn(schema.properties, key)
    ? conforms(value[key], schema.properties[key]) : schema.additionalProperties !== false))) return false;
  return true;
}
