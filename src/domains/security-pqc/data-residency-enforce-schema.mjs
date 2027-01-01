export const API = 'data_residency_enforce';
export const PATH = '/v1/security/data-residency-enforce';
export const SCHEMA = 'presencis-data-residency-enforce-v1';
export const POLICY = 'residency_enforce_v1';
export const INVALID = 'invalid_data_residency_enforce_request';
export const errors = Object.freeze({
  input: 'data_residency_enforce_input_limit',
  work: 'data_residency_enforce_work_limit',
  output: 'data_residency_enforce_output_limit',
  inconsistent: 'data_residency_enforce_inconsistent',
});
export const limits = Object.freeze({
  input: 24576, decision: 32768, routing: 49152, receipt: 49152, response: 147456,
  vectors: 2187, routes: 139968, findings: 256,
});
export const SUMMARY = 'Check every declared transfer and return the smallest permitted route in the supplied graph.';
export const INPUT_DESCRIPTION = 'Data classification, subject jurisdictions, transfer evidence, processing stages, ownership and available key controls. Supply structural indicators without personal record values.';
export const REPLAY_DESCRIPTION = 'Receipts include the accepted infrastructure declarations.';
export const HONESTY = 'This check evaluates declared transfers, ownership, safeguards and evidence at the supplied time. It does not inspect records, authenticate legal instruments or hardware, move data, change routes or provide legal advice. An alternative is minimal within the supplied routing choices.';
export const fixedStatements = Object.freeze([
  'network_changes_applied', 'data_transferred', 'raw_payload_inspected',
  'legal_evidence_authenticated', 'hardware_attestation_verified', 'keys_custodied', 'model_invoked',
]);
export const fixedFalse = Object.freeze(Object.fromEntries(fixedStatements.map(key => [key, false])));
export const privacy = Object.freeze(['eu_gdpr', 'uk_gdpr', 'ch_fadp']);
export const regimes = Object.freeze([...privacy, 'us_fed', 'de_bsi_c5', 'fr_secnum']);
export const europe = Object.freeze('AT BE BG CY CZ DE DK EE ES FI FR GR HR HU IE IS IT LI LT LU LV MT NL NO PL PT RO SE SI SK'.split(' '));
export const countries = Object.freeze([...europe, ...'AU BR CA CH GB IN JP SG US'.split(' ')].sort());
export const subjects = Object.freeze([...europe, 'CH', 'GB', 'US'].sort());
export const tiers = Object.freeze(['public', 'internal', 'personal_pii', 'regulated_financial', 'special_category_phi', 'sovereign_restricted']);
export const indicators = Object.freeze([
  'email_field', 'phone_field', 'government_id_field', 'patient_id_field',
  'diagnosis_field', 'biometric_field', 'account_field', 'sovereign_marking',
]);
export const roles = Object.freeze(['source', 'transit', 'processing', 'storage', 'model_endpoint', 'backup']);
export const custodyKinds = Object.freeze(['customer_hsm_local', 'sovereign_kms', 'provider_managed']);
export const instruments = Object.freeze(['eu_scc', 'uk_idta', 'uk_addendum', 'ch_terms']);
export const mechanisms = Object.freeze(['adequacy_decision', 'scc_with_tia', 'bcr', 'none']);
export const codes = Object.freeze([
  'destination_not_allowed', 'localization_required', 'foreign_control_prohibited', 'at_rest_unencrypted',
  'nonlocal_key', 'exposed_provider_key', 'controlled_key_required', 'customer_hsm_required',
  'tee_missing', 'tee_failed', 'tee_not_yet_valid', 'tee_expired', 'transit_unencrypted',
  'basis_missing', 'basis_not_yet_valid', 'basis_expired', 'basis_unapproved', 'instrument_mismatch',
  'tia_missing_or_failed', 'bcr_group_mismatch',
]);
export const ruleIds = Object.freeze(codes.map((_, index) => 'DR' + String(index + 1).padStart(2, '0')));
export const objectiveFields = Object.freeze([
  'changed_stage_count', 'changed_endpoint_count', 'changed_custody_count',
  'changed_link_count', 'cross_country_link_count',
]);
export const decisionField = 'residency_enforcement_decision';
export const routingField = 'sovereign_routing_plan';
export const decisionDigest = 'residency_enforcement_decision_sha256';
export const routingDigest = 'sovereign_routing_plan_sha256';
export const decisionFormat = 'presencis-residency-enforcement-decision-v1';
export const routingFormat = 'presencis-sovereign-routing-plan-v1';
export const outcomes = Object.freeze(['keep_proposed', 'reroute_required', 'no_compliant_route_available']);

const record = (properties, required = Object.keys(properties)) =>
  ({ type: 'object', properties, required, additionalProperties: false });
const list = (items, minItems, maxItems, uniqueItems = false) => ({
  type: 'array', items, minItems, maxItems, ...(uniqueItems && { uniqueItems }),
});
const integer = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const enumOf = values => ({ enum: values });
const literal = value => ({ const: value });
const either = (...oneOf) => ({ oneOf });
const nullable = rule => either(rule, { type: 'null' });
const bool = { type: 'boolean' };
const id = integer(1, 255);
const refId = integer(1, 65535);
const stageIndex = integer(0, 6);
const country = enumOf(countries);
const countrySet = (maximum, minimum = 0) => list(country, minimum, maximum, true);
const regime = enumOf(regimes);
const regimeSet = minimum => list(regime, minimum, 6, true);
const sensitivity = enumOf(tiers);
export const utcPattern = '^20[0-9]{2}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]\\.[0-9]{3}Z(?![\\s\\S])';
const time = { type: 'string', pattern: utcPattern };
const windowFields = { valid_from: time, expires_at: time };
const tee = either(record({ state: literal('absent') }), record({ state: literal('failed') }),
  record({ state: literal('attested'), ...windowFields }));
const custodyFields = {
  key_custody: enumOf(custodyKinds), custody_ref: refId, key_country: country, key_region_id: refId,
};
const option = record({
  option_id: id, endpoint_id: refId, operator_id: refId, group_id: refId, region_id: refId,
  country, operator_country: country, parent_countries: countrySet(3, 1), ...custodyFields,
  encrypted_at_rest: bool, tee,
});
const evidenceScope = { regime: enumOf(privacy) };
const affirmative = { approved: bool, ...windowFields };
const basis = either(
  record({ ...evidenceScope, mechanism: literal('none') }),
  record({ ...evidenceScope, mechanism: literal('adequacy_decision'), ...affirmative }),
  record({ ...evidenceScope, mechanism: literal('bcr'), ...affirmative }),
  record({ ...evidenceScope, mechanism: literal('scc_with_tia'), ...affirmative,
    instrument: enumOf(instruments), tia_passed: bool }),
);
const bases = list(basis, 0, 3);
const link = record({ link_id: id, from_option_id: id, to_option_id: id, encrypted: bool, bases });
const stage = record({ role: enumOf(roles), proposed_option_id: id, options: list(option, 1, 3) });
const subjectList = list(enumOf(subjects), 1, 8, true);
const optionIds = list(id, 2, 7, true);
const linkIds = list(id, 1, 6, true);

function exampleOption(option_id, country, operator_id) {
  return {
    option_id, endpoint_id: 100 + option_id, operator_id, group_id: operator_id, region_id: 200 + option_id,
    country, operator_country: country, parent_countries: [country], key_custody: 'customer_hsm_local',
    custody_ref: 300 + option_id, key_country: country, key_region_id: 200 + option_id, encrypted_at_rest: true,
    tee: option_id === 1 ? { state: 'absent' } : {
      state: 'attested', valid_from: '2026-01-01T00:00:00.000Z', expires_at: '2027-01-01T00:00:00.000Z',
    },
  };
}

export const sample = {
  policy_version: POLICY, evaluated_at: '2026-12-25T10:00:00.000Z', subject_jurisdictions: ['DE'],
  regimes: ['eu_gdpr'], sensitivity: 'personal_pii', payload_indicators: ['email_field'],
  allowed_countries: ['DE', 'US'], entry_group_id: 1, entry_bases: [],
  stages: [
    { role: 'source', proposed_option_id: 1, options: [exampleOption(1, 'DE', 1)] },
    { role: 'processing', proposed_option_id: 3, options: [exampleOption(2, 'US', 2), exampleOption(3, 'DE', 1)] },
  ],
  links: [
    { link_id: 11, from_option_id: 1, to_option_id: 2, encrypted: true, bases: [{
      regime: 'eu_gdpr', mechanism: 'scc_with_tia', approved: true,
      valid_from: '2026-01-01T00:00:00.000Z', expires_at: '2026-12-25T10:00:00.000Z',
      instrument: 'eu_scc', tia_passed: true,
    }] },
    { link_id: 12, from_option_id: 1, to_option_id: 3, encrypted: true, bases: [] },
  ],
  proposed_link_ids: [12],
};
export const caughtSample = {
  ...sample, stages: [sample.stages[0], { ...sample.stages[1], proposed_option_id: 2 }], proposed_link_ids: [11],
};

const inputFields = {
  policy_version: literal(POLICY), evaluated_at: time, subject_jurisdictions: subjectList,
  regimes: regimeSet(1), sensitivity, payload_indicators: list(enumOf(indicators), 0, 8, true),
  allowed_countries: countrySet(16, 1), entry_group_id: refId, entry_bases: bases,
  stages: list(stage, 2, 7), links: list(link, 1, 54), proposed_link_ids: linkIds,
};
const replaySchema = record(inputFields, Object.keys(inputFields).filter(key => key !== 'payload_indicators'));
export const documentSchema = { ...replaySchema, examples: [sample, caughtSample] };

const digest = { type: 'string', pattern: '^[a-f0-9]{64}(?![\\s\\S])' };
const flags = record({
  contains_personal_data: bool, contains_financial_data: bool, contains_health_data: bool, sovereign_restricted: bool,
});
const classification = record({
  declared_sensitivity: sensitivity, effective_sensitivity: sensitivity, classification_flags: flags,
  subject_jurisdictions: subjectList, declared_regimes: regimeSet(1), derived_regimes: regimeSet(0),
  effective_regimes: regimeSet(1),
});
const location = { stage_index: stageIndex, option_id: id, link_id: nullable(id) };
const localScope = enumOf(['us_fed', 'de_bsi_c5', 'fr_secnum', 'sovereign_restricted']);
const transferLocation = { from_country: nullable(country), to_country: country };
const evidenceKind = enumOf(mechanisms);
const affirmativeKind = enumOf(mechanisms.filter(value => value !== 'none'));
const transferScope = { ...transferLocation, ...evidenceScope, mechanism: affirmativeKind };
const sccScope = { ...transferScope, mechanism: literal('scc_with_tia') };
const violations = [
  {}, { regime: localScope, required_country: country },
  { regime: localScope, implicated_countries: countrySet(4, 1) }, {},
  { regime: either(localScope, { type: 'null' }), required_country: country },
  { implicated_countries: countrySet(4, 1) }, { regime: either(localScope, { type: 'null' }) },
  { regime: either(literal('sovereign_restricted'), { type: 'null' }) },
  {}, {}, { valid_from: time }, { expires_at: time },
  transferLocation, { ...transferScope, mechanism: literal('none') },
  { ...transferScope, valid_from: time }, { ...transferScope, expires_at: time }, transferScope,
  { ...sccScope, instrument: enumOf(instruments) }, sccScope,
  { ...transferScope, mechanism: literal('bcr'), exporter_group_id: refId, importer_group_id: refId },
];
export const violationSchema = either(...violations.map((fields, index) => record({
  ...location, link_id: index < 12 ? { type: 'null' } : index === 12 ? id : location.link_id,
  rule_id: literal(ruleIds[index]), code: literal(codes[index]), ...fields,
})));
const findings = list(violationSchema, 0, limits.findings);
const findingIds = list(enumOf(ruleIds), 0, ruleIds.length, true);
const custody = record(custodyFields);
const hop = record({
  stage_index: stageIndex, role: enumOf(roles), option_id: id, endpoint_id: refId, region_id: refId,
  country, operator_id: refId, group_id: refId, operator_country: country, parent_countries: countrySet(3, 1),
  exposed_countries: countrySet(4), custody, encrypted_at_rest: bool,
  tee: enumOf(['absent', 'failed', 'active', 'not_yet_valid', 'expired']), compliant: bool, rule_ids: findingIds,
});
const basisStatus = record({
  ...evidenceScope, mechanism: evidenceKind, required: bool,
  validity: enumOf(['not_required', 'missing', 'not_yet_valid', 'expired', 'active']),
  rule_ids: findingIds,
});
const transfer = record({
  ...location, ...transferLocation, crosses_country: bool, encrypted: nullable(bool),
  basis_assessments: list(basisStatus, 0, 3), compliant: bool, rule_ids: findingIds,
});
const route = record({ option_ids: optionIds, link_ids: linkIds });
const objective = record({
  ...Object.fromEntries(objectiveFields.map((key, index) => [key, integer(0, index < 3 ? 7 : 6)])),
  selected_option_id_sequence: optionIds, selected_link_id_sequence: linkIds,
});
const routeCount = integer(0, limits.routes);
const totals = {
  stage_count: integer(2, 7), option_count: integer(2, 21), link_count: integer(1, 54),
  structural_route_count: integer(1, limits.routes), compliant_route_count: routeCount,
};
const frontier = record({
  stage_index: stageIndex,
  options: list(record({ option_id: id, structural_path_count: routeCount, compliant_path_count: routeCount }), 1, 3),
  reachable_option_ids: list(id, 0, 3, true),
});
const proof = record({
  ...totals, stage_frontiers: list(frontier, 2, 7), rejected_options: list(violationSchema, 0, 21),
  rejected_links: list(violationSchema, 0, 54), first_empty_stage: nullable(stageIndex),
});
const stageChange = record({
  stage_index: stageIndex, role: enumOf(roles),
  before_option_id: id, after_option_id: id, before_endpoint_id: refId, after_endpoint_id: refId,
  before_country: country, after_country: country, before_custody: custody, after_custody: custody,
});
const linkChange = record({
  transition_index: integer(0, 5), before_link_id: id, after_link_id: id,
  before_encrypted: bool, after_encrypted: bool, before_basis_summary: bases, after_basis_summary: bases,
});
const policyFields = { policy_version: literal(POLICY), doc_sha256: digest, evaluated_at: time };
const honestyFields = {
  honesty_boundary: literal(HONESTY), ...Object.fromEntries(fixedStatements.map(key => [key, literal(false)])),
};
const proposed = { proposed_option_ids: optionIds, proposed_link_ids: linkIds };
const decision = enumOf(['allow', 'block']);
const routingStatus = enumOf(outcomes);
const violationCount = integer(0, limits.findings);

export const decisionSchema = record({
  format: literal(decisionFormat), ...policyFields, classification, subject_jurisdictions: subjectList,
  effective_regimes: regimeSet(1), ...proposed, hop_assessments: list(hop, 2, 7),
  transfer_assessments: list(transfer, 2, 7), violations: findings, violation_count: violationCount,
  decision, ...honestyFields,
});
export const routingSchema = record({
  format: literal(routingFormat), ...policyFields, routing_status: routingStatus, ...proposed,
  selected_route: nullable(route), objective: nullable(objective), stage_changes: list(stageChange, 0, 7),
  link_changes: list(linkChange, 0, 6), search_proof: proof,
  selected_route_violation_count: nullable(literal(0)), ...honestyFields,
});

export const receiptProperties = {
  policy_version: literal(POLICY), evaluated_at: time, replay_input: replaySchema,
  effective_sensitivity: sensitivity, classification_flags: flags,
  effective_regimes: regimeSet(1), decision, routing_status: routingStatus, ...totals, violation_count: violationCount,
  selected_option_ids: nullable(optionIds), selected_link_ids: nullable(linkIds), objective: nullable(objective),
  [decisionDigest]: digest, [routingDigest]: digest, ...honestyFields,
};
export const receiptRequired = Object.keys(receiptProperties);
export const receiptBodySchema = record({ kind: literal(API), schema: literal(SCHEMA), doc_sha256: digest, ...receiptProperties });
export const responseProperties = { [decisionField]: decisionSchema, [routingField]: routingSchema };
export const responseRequired = Object.keys(responseProperties);
export const artifacts = [
  { field: decisionField, digestField: decisionDigest }, { field: routingField, digestField: routingDigest },
];

export const managedPattern = '^dev_[A-Za-z0-9_.-]{1,120}(?![\\s\\S])';
export const standalonePattern = '^(?!dev_|pub_|pub:)[A-Za-z0-9_.-]{1,128}(?![\\s\\S])';
const tenant = pattern => ({ type: 'string', pattern });
const branch = (when, properties, required) => ({
  if: { properties: when, required: Object.keys(when) }, then: { properties, ...(required && { required }) },
});
const routePresent = { selected_option_ids: optionIds, selected_link_ids: linkIds, objective };
const routeAbsent = Object.fromEntries(Object.keys(routePresent).map(key => [key, { type: 'null' }]));
export const receiptAllOf = [
  branch({ routing_status: literal(outcomes[0]) }, {
    decision: literal('allow'), violation_count: literal(0), compliant_route_count: integer(1, limits.routes),
    ...routePresent,
  }),
  branch({ routing_status: literal(outcomes[1]) }, {
    decision: literal('block'), violation_count: integer(1, limits.findings),
    compliant_route_count: integer(1, limits.routes), ...routePresent,
  }),
  branch({ routing_status: literal(outcomes[2]) }, {
    decision: literal('block'), violation_count: integer(1, limits.findings),
    compliant_route_count: literal(0), ...routeAbsent,
  }),
  branch({ attestation_tier: literal('public_sandbox') }, { production_audit_eligible: literal(false), tenant_id: false }),
  branch({ attestation_tier: enumOf(['sandbox_key', 'test_billing_sandbox']) }, {
    production_audit_eligible: literal(false), tenant_id: tenant(managedPattern),
  }, ['tenant_id']),
  branch({ attestation_tier: literal('licensed_tier1') }, {
    production_audit_eligible: literal(true), tenant_id: either(tenant(managedPattern), tenant(standalonePattern)),
  }, ['tenant_id']),
];

const patterns = new Map([utcPattern, digest.pattern, managedPattern, standalonePattern].map(pattern =>
  [pattern, new RegExp(pattern)]));
export const plain = value => value !== null && typeof value === 'object' &&
  [Object.prototype, null].includes(Object.getPrototypeOf(value));

export function exactUtc(value) {
  if (typeof value !== 'string' || !patterns.get(utcPattern).test(value)) return false;
  const parsed = new Date(value);
  return Number.isSafeInteger(parsed.getTime()) && parsed.toISOString() === value;
}

// Interpreter for the fixed inline schemas above. Unknown schema types fail closed.
export function matchesSchema(value, schema) {
  if ('const' in schema) return Object.is(value, schema.const);
  if (schema.enum) return schema.enum.includes(value);
  if (schema.oneOf) {
    let matches = 0;
    for (const branch of schema.oneOf) {
      if (matchesSchema(value, branch) && ++matches > 1) return false;
    }
    return matches === 1;
  }
  switch (schema.type) {
    case 'null':
      return value === null;
    case 'string':
      return schema.pattern === utcPattern ? exactUtc(value) :
        typeof value === 'string' && patterns.get(schema.pattern)?.test(value) === true;
    case 'boolean':
      return typeof value === 'boolean';
    case 'integer':
      return Number.isSafeInteger(value) && !Object.is(value, -0) &&
        value >= schema.minimum && value <= schema.maximum;
    case 'object':
      return plain(value) && schema.required.every(key => Object.hasOwn(value, key)) &&
        Object.entries(value).every(([key, member]) => Object.hasOwn(schema.properties, key) &&
          matchesSchema(member, schema.properties[key]));
    case 'array': {
      if (!Array.isArray(value) || value.length < schema.minItems || value.length > schema.maxItems ||
          (schema.uniqueItems && new Set(value).size !== value.length)) return false;
      for (let position = 0; position < value.length; position++) {
        if (!Object.hasOwn(value, position) || !matchesSchema(value[position], schema.items)) return false;
      }
      return true;
    }
    default:
      return false;
  }
}
