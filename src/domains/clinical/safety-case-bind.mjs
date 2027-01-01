const KIND = 'clinical_safety_case_bind';
const SCHEMA = 'presencis-clinical-safety-case-bind-v1';
const REQUEST_ERROR = 'invalid_clinical_safety_case_bind_request';
const STATEMENT_VERSION = 'clinical-safety-case-binding/v1';
const ENVELOPE_VERSION = 'clinical-safety-case-envelope/v1';
const CATALOG_SHA256 = 'c967fb921a1a6863e64992941649c4b1b91547d1e932e9c6346c0d442d6f579c';
const CONTROL_LIST_SHA256 = '61a8592cf341eccf3fb055613c849d4dcb03ecaeda0af6d412319841f306fc0d';
const FRAMEWORKS = ['dcb0129', 'dcb0160'];
const COMBINED = 'dcb0129_and_dcb0160';
const STANDARDS = [...FRAMEWORKS, COMBINED];
const ARTIFACT_KINDS = ['api_receipt', 'release_bundle', 'ontology_snapshot', 'cds_guideline_table', 'oem_software_component'];
const REGISTRATION_BODIES = ['gmc', 'nmc', 'gphc', 'hcpc', 'gdc', 'other_statutory'];
const FIXED = { service_verified_cso_identity: false, constitutes_cso_approval: false, constitutes_samd_clearance: false };
const FALSE_FIELDS = Object.keys(FIXED);
export const HONESTY_BOUNDARY = "NHS clinical-safety-aligned design (DCB0129/0160); decision-support evidence — does not replace licensed clinical judgement or constitute a CSO-approved clinical safety case. Binds declared digests, control IDs and sign-off at the caller's evaluated_at only. The service verifies no evidence content, linked receipt, CSO identity, registration or personal signature. An active binding confers no deployment authority, CSO approval, SaMD clearance, ISO 13485 or IEC 62304 certification. Predictable references can be guessed from their digests.";
const INVALID_BINDING = 'Signed clinical safety-case receipt cannot bind to an invalid request.';
const BINDING_MISMATCH = 'Signed clinical safety-case receipt disagrees with the submitted request.';

function freezeTree(value) {
  if (value && ['object', 'function'].includes(typeof value) && !Object.isFrozen(value)) {
    Object.values(value).forEach(freezeTree);
    Object.freeze(value);
  }
  return value;
}

const controls = freezeTree({
  dcb0129: [
    'CRMS-1', 'CRMS-2', 'CRMS-3', 'CRMS-4', 'CRMS-5', 'CRMS-6',
    'DOCS-1', 'DOCS-2', 'DOCS-3', 'DOCS-4', 'DOCS-5', 'DOCS-6',
    'ANALYSIS-1', 'ANALYSIS-2', 'ANALYSIS-3', 'ANALYSIS-4', 'EVAL-1',
    'CONTROL-1', 'CONTROL-2', 'CONTROL-3', 'LIFECYCLE-1', 'LIFECYCLE-2', 'LIFECYCLE-3',
  ],
  dcb0160: [
    'DCB0160-CRMS-01', 'DCB0160-CRMS-02', 'DCB0160-CSO-01', 'DCB0160-CSO-02', 'DCB0160-CRMP-01',
    'DCB0160-HAZID-01', 'DCB0160-HAZID-02', 'DCB0160-RISKAN-01', 'DCB0160-RISKEV-01',
    'DCB0160-RISKCTL-01', 'DCB0160-RISKCTL-02', 'DCB0160-DEPLOY-01', 'DCB0160-DEPLOY-02', 'DCB0160-DEPLOY-03',
    'DCB0160-CSC-01', 'DCB0160-CRMF-01', 'DCB0160-CSCR-01', 'DCB0160-PDM-01', 'DCB0160-PDM-02', 'DCB0160-PDM-03',
  ],
});
const allControls = Object.freeze(FRAMEWORKS.flatMap(standard => controls[standard]));
const universe = standard => standard === COMBINED ? allControls : controls[standard];
const frameworks = standard => standard === COMBINED ? FRAMEWORKS : [standard];
// This digest pins both framework cardinalities and the sequence of every control.
const catalogHolds = ({ canonicalize, sha256Hex }) => sha256Hex(canonicalize(controls)) === CONTROL_LIST_SHA256;

export const G1 = freezeTree({
  binding_id: 'safety-g1',
  evaluated_at: '2026-06-30T12:00:00Z',
  target_artifact: {
    artifact_kind: 'release_bundle', artifact_sha256: 'a'.repeat(64), artifact_version: '2.0.0',
  },
  safety_case: {
    standard: 'dcb0129',
    clinical_safety_case_sha256: 'b'.repeat(64),
    hazard_log_sha256: 'c'.repeat(64),
    clinical_risk_management_plan_sha256: '1'.repeat(64),
    release_scope_version: '2.0.0',
    effective_from: '2026-01-01T00:00:00Z',
    review_due_at: '2026-12-31T23:59:59Z',
    open_unacceptable_hazards_count: 0,
    evidenced_control_ids: controls.dcb0129,
  },
  cso_signoff: {
    cso_ref: 'cso-fixture-01', registration_body: 'gmc', signed_off_at: '2026-01-02T09:00:00.125Z',
    signoff_statement_sha256: 'd'.repeat(64), deployment_approved: true,
  },
  linked_receipt_sha256s: ['4'.repeat(64), '3'.repeat(64)],
});
export const G2 = freezeTree({
  binding_id: 'safety-g2',
  evaluated_at: G1.evaluated_at,
  target_artifact: G1.target_artifact,
  safety_case: {
    standard: 'dcb0160',
    clinical_safety_case_sha256: 'e'.repeat(64),
    hazard_log_sha256: 'f'.repeat(64),
    release_scope_version: '1.9.0',
    effective_from: G1.safety_case.effective_from,
    review_due_at: G1.safety_case.review_due_at,
    open_unacceptable_hazards_count: 2,
    evidenced_control_ids: [...controls.dcb0160].reverse(),
  },
  cso_signoff: {
    ...G1.cso_signoff, cso_ref: 'cso-fixture-02', signoff_statement_sha256: '2'.repeat(64),
  },
});

const DIGEST_PATTERN = '^[a-f0-9]{64}$';
const IDENTIFIER_PATTERN = '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$';
const INSTANT_PATTERN = '^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\\.[0-9]{1,3})?Z$';
const NO_CONTROL_PATTERN = '^[^\\u0000-\\u001f\\u007f]+$';
const VISIBLE_PATTERN = '[^\\s\\p{White_Space}\\p{Z}\\p{C}\\p{Default_Ignorable_Code_Point}\\u2800]';
const EXTRA_LINE_BREAK_OR_SURROGATE = '[\\u0085\\u2028\\u2029\\p{Cs}]';
const CHRONOLOGY_CODES = ['review_due_not_after_effective', 'signoff_after_evaluation', 'evaluation_before_effective'];
const FINDING_CODES = ['chronology_invalid', 'version_scope_mismatch', 'unacceptable_residual_risk', 'cso_not_approved', 'safety_case_expired'];
const CAUTION_CODES = ['incomplete_control_coverage', 'open_tolerable_hazards'];

const constant = value => ({ const: value });
const flag = { type: 'boolean' };
const digest = { type: 'string', pattern: DIGEST_PATTERN, minLength: 64, maxLength: 64 };
const instant = { type: 'string', format: 'date-time', pattern: INSTANT_PATTERN, minLength: 20, maxLength: 24 };
const enumeration = values => ({ type: 'string', enum: values });
const integer = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const record = (properties, optional = []) => ({
  type: 'object', additionalProperties: false, properties, required: Object.keys(properties).filter(key => !optional.includes(key)),
});
const list = (items, maxItems, minItems = 0) => ({ type: 'array', items, minItems, maxItems, uniqueItems: true });
const identifier = { type: 'string', minLength: 1, maxLength: 128, pattern: IDENTIFIER_PATTERN,
  allOf: [{ pattern: VISIBLE_PATTERN }] };
const ref = { type: 'string', minLength: 1, maxLength: 128, pattern: NO_CONTROL_PATTERN,
  allOf: [{ pattern: VISIBLE_PATTERN }, { not: { pattern: EXTRA_LINE_BREAK_OR_SURROGATE } }] };
const standardSchema = enumeration(STANDARDS);
const artifactKind = enumeration(ARTIFACT_KINDS);
const registrationBody = enumeration(REGISTRATION_BODIES);
const hazardCount = integer(0, 10_000);
const linkedDigests = list(digest, 16);
const controlIds = list(enumeration(allControls), 43);

const membership = (standard, ...arrayFields) => ({
  standard: constant(standard),
  ...Object.fromEntries(arrayFields.map(key => [key, { items: enumeration(universe(standard)) }])),
});
const artifactInput = record({ artifact_kind: artifactKind, artifact_sha256: digest, artifact_version: identifier });
const caseInput = {
  ...record({
    standard: standardSchema,
    clinical_safety_case_sha256: digest,
    hazard_log_sha256: digest,
    clinical_risk_management_plan_sha256: digest,
    release_scope_version: identifier,
    effective_from: instant,
    review_due_at: instant,
    open_unacceptable_hazards_count: hazardCount,
    open_tolerable_hazards_count: hazardCount,
    evidenced_control_ids: controlIds,
  }, ['clinical_risk_management_plan_sha256', 'open_tolerable_hazards_count', 'evidenced_control_ids']),
  oneOf: STANDARDS.map(standard => ({ properties: membership(standard, 'evidenced_control_ids') })),
};
const signoffInput = record({
  cso_ref: ref, registration_body: registrationBody, signed_off_at: instant,
  signoff_statement_sha256: digest, deployment_approved: flag,
});
const documentSchema = {
  ...record({
    binding_id: identifier, evaluated_at: instant, target_artifact: artifactInput,
    safety_case: caseInput, cso_signoff: signoffInput, linked_receipt_sha256s: linkedDigests,
  }, ['linked_receipt_sha256s']),
  examples: [G1, G2],
};

const coverageProperties = {
  required_control_count: integer(20, 43),
  evidenced_control_count: integer(0, 43),
  missing_control_count: integer(0, 43),
  missing_control_ids: controlIds,
  control_coverage_bps: integer(0, 10_000),
};
function coverageMembership(standard, ...arrayFields) {
  const count = universe(standard).length;
  return {
    ...membership(standard, ...arrayFields),
    required_control_count: constant(count),
    evidenced_control_count: { maximum: count },
    missing_control_count: { maximum: count },
  };
}
const standardCoverage = {
  ...record({ ...coverageProperties, standard: enumeration(FRAMEWORKS) }),
  oneOf: FRAMEWORKS.map(standard => ({ properties: coverageMembership(standard, 'missing_control_ids') })),
};
const declarationProperties = {
  binding_id_sha256: digest, evaluated_at: instant, artifact_kind: artifactKind, artifact_sha256: digest,
  artifact_version_sha256: digest, standard: standardSchema, clinical_safety_case_sha256: digest, hazard_log_sha256: digest,
  clinical_risk_management_plan_sha256: { anyOf: [digest, { type: 'null' }] }, release_scope_version_sha256: digest,
  effective_from: instant, review_due_at: instant,
  open_unacceptable_hazards_count: hazardCount, open_tolerable_hazards_count: hazardCount, evidenced_control_ids: controlIds,
  cso_ref_sha256: digest, registration_body: registrationBody, signed_off_at: instant, signoff_statement_sha256: digest,
  deployment_approved: flag, linked_receipt_sha256s: linkedDigests, catalog_sha256: constant(CATALOG_SHA256),
  ...Object.fromEntries(FALSE_FIELDS.map(key => [key, constant(false)])),
};
const envelopeProperties = {
  envelope_version: constant(ENVELOPE_VERSION), doc_sha256: digest,
  ...declarationProperties, ...coverageProperties,
  binding_statement_sha256: digest,
  coverage_by_standard: list(standardCoverage, 2, 1),
  chronology_codes: list(enumeration(CHRONOLOGY_CODES), CHRONOLOGY_CODES.length),
  finding_codes: list(enumeration(FINDING_CODES), FINDING_CODES.length),
  caution_codes: list(enumeration(CAUTION_CODES), CAUTION_CODES.length),
  verdict: enumeration(['bound_active', ...FINDING_CODES.map(code => 'refuse_' + code)]),
  bound_active: flag,
  honesty_boundary: constant(HONESTY_BOUNDARY),
};
const frameworkItems = standard => ({ items: { properties: membership(standard) } });
const outputMembership = {
  oneOf: STANDARDS.map(standard => ({
    properties: {
      ...coverageMembership(standard, 'evidenced_control_ids', 'missing_control_ids'),
      coverage_by_standard: standard === COMBINED
        ? { minItems: 2, not: { anyOf: FRAMEWORKS.map(frameworkItems) } }
        : { maxItems: 1, ...frameworkItems(standard) },
    },
  })),
};
const envelopeSchema = { ...record(envelopeProperties), ...outputMembership };

const declarationFields = Object.keys(declarationProperties);
const commonFields = envelopeSchema.required.filter(key => key !== 'envelope_version');
const commitment = 'safety_case_envelope_sha256';
const bodyFields = ['kind', 'schema', ...commonFields, commitment];
const receiptFields = ['kind', 'schema', ...commonFields, 'observed_at', 'attestation_tier',
  'production_audit_eligible', 'key_id', 'receipt_sha256', 'signatures'];
const allowedReceiptFields = [...receiptFields, commitment, 'tenant_id'];
const pick = (value, keys) => Object.fromEntries(keys.map(key => [key, value[key]]));
const closed = (value, required, allowed, { isPlainObject }) =>
  isPlainObject(value) && required.every(key => Object.hasOwn(value, key)) && Object.keys(value).every(key => allowed.includes(key));
const requestRecord = (value, schema, helpers) => closed(value, schema.required, Object.keys(schema.properties), helpers);
const listOf = (value, maximum, holds) => Array.isArray(value) && value.length <= maximum &&
  new Set(value).size === value.length && Array.from(value).every(holds);
const within = (value, minimum, maximum) => Number.isSafeInteger(value) && value >= minimum && value <= maximum;
const matchesPattern = pattern => {
  const expression = new RegExp(pattern, 'u');
  return value => typeof value === 'string' && expression.exec(value)?.[0] === value;
};
const isDigest = matchesPattern(DIGEST_PATTERN);
const isIdentifier = matchesPattern(IDENTIFIER_PATTERN);
const isLine = matchesPattern(NO_CONTROL_PATTERN);
const isInstant = matchesPattern(INSTANT_PATTERN);
const visible = new RegExp(VISIBLE_PATTERN, 'u');
const forbiddenInRef = new RegExp(EXTRA_LINE_BREAK_OR_SURROGATE, 'u');
const hazardFields = ['open_unacceptable_hazards_count', 'open_tolerable_hazards_count'];
const timeFields = ['evaluated_at', 'effective_from', 'review_due_at', 'signed_off_at'];
const digestFields = [...declarationFields.filter(key => declarationProperties[key] === digest), 'doc_sha256', 'binding_statement_sha256'];

function instantMs(value) {
  if (!isInstant(value)) return NaN;
  const full = value.replace(/(?:\.(\d+))?Z$/u, (_, fraction = '') => '.' + fraction.padEnd(3, '0') + 'Z');
  const ms = Date.parse(full);
  return Number.isFinite(ms) && new Date(ms).toISOString() === full ? ms : NaN;
}

const optional = (obj, key, holds) => !Object.hasOwn(obj, key) || holds(obj[key]);
function validRequest(doc, helpers) {
  if (!requestRecord(doc, documentSchema, helpers)) return false;
  const { target_artifact: target, safety_case: safety, cso_signoff: cso } = doc;
  return requestRecord(target, artifactInput, helpers) && requestRecord(safety, caseInput, helpers) &&
    requestRecord(cso, signoffInput, helpers) &&
    [doc.binding_id, target.artifact_version, safety.release_scope_version].every(isIdentifier) &&
    [doc.evaluated_at, safety.effective_from, safety.review_due_at, cso.signed_off_at].every(value => Number.isFinite(instantMs(value))) &&
    ARTIFACT_KINDS.includes(target.artifact_kind) && STANDARDS.includes(safety.standard) &&
    REGISTRATION_BODIES.includes(cso.registration_body) && typeof cso.deployment_approved === 'boolean' &&
    [target.artifact_sha256, safety.clinical_safety_case_sha256, safety.hazard_log_sha256, cso.signoff_statement_sha256].every(isDigest) &&
    optional(safety, 'clinical_risk_management_plan_sha256', isDigest) &&
    hazardFields.every(key => optional(safety, key, value => within(value, 0, 10_000))) &&
    optional(safety, 'evidenced_control_ids', ids => listOf(ids, 43, id => universe(safety.standard).includes(id))) &&
    optional(doc, 'linked_receipt_sha256s', ids => listOf(ids, 16, isDigest)) &&
    isLine(cso.cso_ref) && [...cso.cso_ref].length <= 128 && visible.test(cso.cso_ref) && !forbiddenInRef.test(cso.cso_ref);
}

function coverage(ids, evidence) {
  const missing_control_ids = ids.filter(id => !evidence.has(id));
  const required_control_count = ids.length;
  const missing_control_count = missing_control_ids.length;
  const evidenced_control_count = required_control_count - missing_control_count;
  return {
    required_control_count, evidenced_control_count, missing_control_count, missing_control_ids,
    control_coverage_bps: Number(BigInt(evidenced_control_count) * 10_000n / BigInt(required_control_count)),
  };
}

function coverageFor(standard, evidence) {
  return {
    ...coverage(universe(standard), evidence),
    coverage_by_standard: frameworks(standard).map(name => ({ standard: name, ...coverage(controls[name], evidence) })),
  };
}

function adjudicate(declaration, missing, versionsMatch) {
  const [evaluated, effective, due, signed] = timeFields.map(key => instantMs(declaration[key]));
  const select = (codes, conditions) => codes.filter((_, i) => conditions[i]);
  const chronology_codes = select(CHRONOLOGY_CODES, [due <= effective, signed > evaluated, evaluated < effective]);
  const finding_codes = select(FINDING_CODES, [
    chronology_codes.length > 0, !versionsMatch, declaration.open_unacceptable_hazards_count > 0,
    !declaration.deployment_approved, evaluated > due,
  ]);
  const caution_codes = select(CAUTION_CODES, [missing > 0, declaration.open_tolerable_hazards_count > 0]);
  return {
    chronology_codes, finding_codes, caution_codes,
    verdict: finding_codes.length ? 'refuse_' + finding_codes[0] : 'bound_active',
    bound_active: finding_codes.length === 0,
  };
}

const statementHash = (declaration, { canonicalize, sha256Hex }) =>
  sha256Hex(SCHEMA + '\n' + canonicalize({ statement_version: STATEMENT_VERSION, ...declaration }));
const envelopeFromReceipt = receipt => ({ envelope_version: ENVELOPE_VERSION, ...pick(receipt, commonFields) });

function replay(doc, canonicalBody, helpers) {
  const { canonicalize, sha256Hex } = helpers;
  const { target_artifact: target, safety_case: safety, cso_signoff: cso } = doc;
  const evidence = new Set(safety.evidenced_control_ids ?? []);
  const declaration = {
    evaluated_at: doc.evaluated_at, ...pick(target, ['artifact_kind', 'artifact_sha256']),
    ...pick(safety, ['standard', 'clinical_safety_case_sha256', 'hazard_log_sha256', 'effective_from', 'review_due_at',
      'open_unacceptable_hazards_count']),
    ...pick(cso, ['registration_body', 'signed_off_at', 'signoff_statement_sha256', 'deployment_approved']),
    binding_id_sha256: sha256Hex(doc.binding_id),
    artifact_version_sha256: sha256Hex(target.artifact_version),
    release_scope_version_sha256: sha256Hex(safety.release_scope_version),
    cso_ref_sha256: sha256Hex(cso.cso_ref),
    clinical_risk_management_plan_sha256: safety.clinical_risk_management_plan_sha256 ?? null,
    open_tolerable_hazards_count: safety.open_tolerable_hazards_count ?? 0,
    evidenced_control_ids: universe(safety.standard).filter(id => evidence.has(id)),
    linked_receipt_sha256s: [...(doc.linked_receipt_sha256s ?? [])].sort(),
    catalog_sha256: CATALOG_SHA256,
    ...FIXED,
  };
  const counts = coverageFor(declaration.standard, evidence);
  const body = {
    kind: KIND, schema: SCHEMA, ...declaration, ...counts,
    ...adjudicate(declaration, counts.missing_control_count, target.artifact_version === safety.release_scope_version),
    doc_sha256: sha256Hex(canonicalBody),
    binding_statement_sha256: statementHash(declaration, helpers),
    honesty_boundary: HONESTY_BOUNDARY,
  };
  return { ...body, [commitment]: sha256Hex(canonicalize(envelopeFromReceipt(body))) };
}

function bind(document, canonicalBody, helpers) {
  const { canonicalize, parseJsonStrict, maxBodyBytes } = helpers;
  let expected;
  try {
    if (typeof canonicalBody !== 'string' || new TextEncoder().encode(canonicalBody).length > maxBodyBytes ||
        canonicalize(document) !== canonicalBody) {
      return () => INVALID_BINDING;
    }
    const parsed = parseJsonStrict(canonicalBody, { exactNumbers: true });
    if (!catalogHolds(helpers) || !validRequest(parsed, helpers)) return () => INVALID_BINDING;
    expected = canonicalize(replay(parsed, canonicalBody, helpers));
  } catch {
    return () => INVALID_BINDING;
  }
  return receipt => {
    try {
      if (receiptShape(receipt, helpers) && canonicalize(pick(receipt, bodyFields)) === expected) return null;
    } catch {
      // Keep malformed values out of errors.
    }
    return BINDING_MISMATCH;
  };
}

function receiptShape(receipt, helpers) {
  // The shared digest check owns missing and malformed envelope commitments.
  return closed(receipt, receiptFields, allowedReceiptFields, helpers) &&
    receipt.kind === KIND && receipt.schema === SCHEMA;
}

const managedTenant = matchesPattern('^dev_[A-Za-z0-9_.-]{1,120}$');
const standaloneTenant = matchesPattern('^(?!dev_|pub[_:])[A-Za-z0-9_.-]{1,128}$');
function gradeHolds(receipt) {
  const { attestation_tier: tier, production_audit_eligible: eligible, tenant_id: tenant } = receipt;
  switch (tier) {
    case 'public_sandbox': return eligible === false && !Object.hasOwn(receipt, 'tenant_id');
    case 'sandbox_key':
    case 'test_billing_sandbox': return eligible === false && Object.hasOwn(receipt, 'tenant_id') && managedTenant(tenant);
    case 'licensed_tier1': return eligible === true && Object.hasOwn(receipt, 'tenant_id') &&
      (managedTenant(tenant) || standaloneTenant(tenant));
    default: return false;
  }
}

function declarationHolds(receipt) {
  return STANDARDS.includes(receipt.standard) && ARTIFACT_KINDS.includes(receipt.artifact_kind) &&
    REGISTRATION_BODIES.includes(receipt.registration_body) &&
    typeof receipt.deployment_approved === 'boolean' &&
    timeFields.every(key => Number.isFinite(instantMs(receipt[key]))) &&
    digestFields.every(key => isDigest(receipt[key])) &&
    (receipt.clinical_risk_management_plan_sha256 === null || isDigest(receipt.clinical_risk_management_plan_sha256)) &&
    listOf(receipt.linked_receipt_sha256s, 16, isDigest) &&
    receipt.linked_receipt_sha256s.every((id, i, ids) => i === 0 || ids[i - 1] < id);
}

const same = (left, right, { canonicalize }) => canonicalize(left) === canonicalize(right);
const agrees = (receipt, expected, helpers) => same(pick(receipt, Object.keys(expected)), expected, helpers);
function coverageHolds(receipt, helpers) {
  if (!STANDARDS.includes(receipt.standard)) return false;
  const ids = universe(receipt.standard);
  if (!listOf(receipt.evidenced_control_ids, 43, id => ids.includes(id))) return false;
  const evidence = new Set(receipt.evidenced_control_ids);
  const expected = coverageFor(receipt.standard, evidence);
  return same(receipt.evidenced_control_ids, ids.filter(id => evidence.has(id)), helpers) &&
    agrees(receipt, expected, helpers);
}

const coverageIntegers = row => row != null && Object.entries(coverageProperties)
  .every(([key, schema]) => schema.type !== 'integer' || within(row[key], schema.minimum, schema.maximum));

function validEnvelopeShape(envelope, helpers) {
  return requestRecord(envelope, envelopeSchema, helpers) && envelope.envelope_version === ENVELOPE_VERSION &&
    Array.isArray(envelope.coverage_by_standard) &&
    envelope.coverage_by_standard.every(row => requestRecord(row, standardCoverage, helpers));
}

const checks = entries => entries.map(([description, holds]) => ({ description, holds }));
const domain = 'Clinical & Healthcare Safety';
const scopeNote = 'Bind declared clinical safety evidence and sign-off to an artifact version at a supplied evaluation time.';
export default freezeTree({
  type: 'stateless', api: KIND, units: 3,
  catalog: { name: 'Clinical Safety-Case Binding', domain, note: scopeNote, limit: '43 controls, 16 linked receipts, 524,288 UTF-8 bytes' },
  release: { keywords: ['clinical', 'safety-case', 'dcb0129', 'dcb0160'], scopeNote, capabilityDomain: domain },
  operations: [{
    path: '/v1/clinical/safety-case-bind', kind: KIND, schema: SCHEMA,
    method: 'bindClinicalSafetyCase', tool: 'bind_clinical_safety_case', command: 'bind-clinical-safety-case',
    label: 'Clinical safety-case binding',
    parse: { exactNumbers: true, exactIntCode: REQUEST_ERROR, responseExactNumbers: true },
    echoes: ['evaluated_at'], optionalEchoes: [], openObjects: [],
    documentSchema,
    toolDescription: scopeNote,
    documentDescription: 'Supply artifact digests, a declared safety case and sign-off. Use an opaque, non-personal CSO reference.',
    cli: { help: 'bind-clinical-safety-case <file|->' },
    release: { exampleFile: 'clinical-safety-case-bind.json', fixedStatements: FALSE_FIELDS, boundary: HONESTY_BOUNDARY },
    bind,
    verifier: {
      graded: true,
      alwaysFalse: FALSE_FIELDS,
      invariants: checks([
        ['use the closed receipt shape and grade', (r, h) =>
          receiptShape(r, h) && gradeHolds(r) && Number.isFinite(instantMs(r.observed_at))],
        ['include fixed clinical statements', r => FALSE_FIELDS.every(key => r[key] === false)],
        ['use the pinned control catalog', (r, h) => r.catalog_sha256 === CATALOG_SHA256 && catalogHolds(h)],
        ['declare valid digests, enums and UTC times', declarationHolds],
        ['report exact control coverage and order', coverageHolds],
        ['report valid chronology, findings and verdict', (r, h) => {
          const expected = adjudicate(r, r.missing_control_count, r.artifact_version_sha256 === r.release_scope_version_sha256);
          return agrees(r, expected, h);
        }],
        ['commit to the binding statement', (r, h) =>
          statementHash(pick(r, declarationFields), h) === r.binding_statement_sha256],
        ['commit to the reconstructed envelope', (r, h) =>
          !isDigest(r[commitment]) || h.sha256Hex(h.canonicalize(envelopeFromReceipt(r))) === r[commitment]],
        ['include the clinical honesty boundary', r => r.honesty_boundary === HONESTY_BOUNDARY],
      ]),
      integers: checks([
        ['use exact hazard counts', r => hazardFields.every(key => within(r[key], 0, 10_000))],
        ['use exact aggregate coverage integers', coverageIntegers],
        ['use exact per-standard coverage integers', r => Array.isArray(r.coverage_by_standard) &&
          r.coverage_by_standard.every(coverageIntegers)],
      ]),
      artifacts: [{
        fields: { safety_case_envelope: envelopeSchema },
        digestField: commitment,
        due: () => true,
        alwaysFalse: FALSE_FIELDS,
        matches(receipt, supplied, helpers) {
          const envelope = supplied.safety_case_envelope;
          if (!validEnvelopeShape(envelope, helpers)) return false;
          const actualText = helpers.canonicalize(envelope);
          return actualText === helpers.canonicalize(envelopeFromReceipt(receipt)) &&
            helpers.sha256Hex(actualText) === receipt[commitment];
        },
      }],
    },
  }],
});
