export const API = 'compliance_evidence_pack';
export const PATH = '/v1/security/compliance-evidence-pack';
export const SCHEMA = 'presencis-compliance-evidence-pack-v1';
export const INVALID = 'invalid_compliance_evidence_pack_request';
export const SUMMARY = 'Build a signed compliance evidence pack and rank fixes across SOC 2, ISO 27001, DORA and NIS2.';
export const HONESTY = 'Technical evidence for declared scopes only. The receipt includes your submitted declarations. No live checks or independent authentication of evidence or prior receipts. Coverage is limited to the listed technical profile. No certification, audit opinion or legal conclusion.';
export const INPUT_DESCRIPTION = 'Declared evidence snapshots, technical frameworks, scope identifiers and assessment policy.';
export const PROFILE = 'presencis-technical-evidence-profile-v1';
export const MAPPING_DIGEST = '0eb07b9279ad82f8a284789fcdda9dce4aab3c95c468b24a2d521dc00134577d';
export const PACK = 'compliance_evidence_pack';
export const ACTIONS = 'compliance_gap_actions';
export const PACK_DIGEST = 'compliance_evidence_pack_sha256';
export const ACTIONS_DIGEST = 'compliance_gap_actions_sha256';
export const limits = Object.freeze({ request: 16384, evidence: 65536, actions: 32768, unsigned: 114688, signed: 122880 });

export const frameworkOrder = Object.freeze(['soc2_tsc', 'iso27001_2022', 'eu_dora', 'eu_nis2']);
export const familyOrder = Object.freeze(['git_ci', 'iam', 'encryption', 'software', 'resilience']);
export const fixedStatements = Object.freeze([
  'external_evidence_fetched', 'prior_receipts_verified', 'compliance_certified', 'keys_custodied', 'code_executed', 'remediation_applied',
]);
export const reasonOrder = Object.freeze([
  'conflicting_declarations', 'predicate_failed', 'stale_snapshot', 'stale_event', 'missing_source',
  'missing_event', 'incomplete_scan', 'open_critical', 'critical_overdue', 'late_mitigation',
]);
const grades = ['public_sandbox', 'sandbox_key', 'test_billing_sandbox', 'licensed_tier1'];
const gapStatuses = ['conflict', 'failed', 'stale', 'missing'];
const checkNames = [
  'change_review', 'signed_commits', 'mfa', 'least_privilege', 'at_rest', 'in_transit',
  'pqc_plan', 'inventory', 'critical_sla', 'backup', 'recovery', 'incident',
];

function closed(properties, optional = []) {
  return { type: 'object', properties, additionalProperties: false,
    required: Object.keys(properties).filter(key => !optional.includes(key)) };
}
function array(items, minItems, maxItems, distinct = false) {
  return { items, type: 'array', minItems, maxItems, ...(distinct ? { uniqueItems: true } : {}) };
}
const number = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const is = value => ({ const: value });
const enumeration = values => ({ enum: values });
const nullable = member => ({ anyOf: [member, { type: 'null' }] });
const boolean = { type: 'boolean' };
const string = (source, minLength, maxLength) => ({
  type: 'string', pattern: `^${source}(?![\\s\\S])`, minLength, maxLength,
});
const hex = size => string(`[0-9a-f]{${size}}`, size, size);
const id = hex(16);
const digest = hex(64);
const timestampSuffix = '-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z';
const date = string('20[0-9]{2}' + timestampSuffix, 24, 24);
const dueDate = string('(?:20[0-9]{2}|2100)' + timestampSuffix, 24, 24);
const framework = enumeration(frameworkOrder);
const selections = { frameworks: array(framework, 1, 4, true), scope_ids: array(id, 1, 2, true) };
const durations = closed({
  git_ci: number(1, 365), iam: number(1, 365), encryption: number(1, 365), software: number(1, 365), resilience: number(1, 365),
});
const policy = closed({ max_age_days: durations, critical_sla_days: number(1, 90) });
const finding = closed({ finding_id: id, detected_at: date, mitigated_at: nullable(date) });
const event = nullable(closed({ performed_at: date, passed: boolean }));
const factContracts = [
  closed({ branch_protected: boolean, review_required: boolean, signed_commits_required: boolean }),
  closed({ mfa_enforced: boolean, least_privilege: boolean, access_reviewed: boolean }),
  closed({ kms_managed: boolean, encrypted_at_rest: boolean, tls_min: enumeration(['below_tls12', 'tls12', 'tls13']),
    pqc_inventory_complete: boolean, pqc_plan_recorded: boolean }),
  closed({ sbom_current: boolean, scan_complete: boolean, critical_findings: array(finding, 0, 8) }),
  closed({ backup: event, recovery_drill: event, incident_drill: event }),
];
const snapshot = extra => ({ oneOf: familyOrder.map((kind, index) => closed({
  evidence_id: id, scope_id: id, source_id: id, kind: is(kind), collected_at: date, evidence_sha256: digest,
  facts: factContracts[index], ...extra,
})) });
const prior = closed({ evidence_id: id, receipt_sha256: digest });
export const requestSchema = closed({
  request_id: id, evaluated_at: date, ...selections, policy, snapshots: array(snapshot(), 0, 20),
  prior_receipts: array(prior, 0, 8, true),
}, ['prior_receipts']);

const observedSample = '2026-12-19T00:00:00.000Z';
const drill = () => ({ performed_at: observedSample, passed: true });
export const sample = {
  request_id: 'aaaaaaaaaaaaaaaa', evaluated_at: '2026-12-20T00:00:00.000Z',
  frameworks: [...frameworkOrder], scope_ids: ['bbbbbbbbbbbbbbbb'],
  policy: { max_age_days: { git_ci: 30, iam: 30, encryption: 30, software: 30, resilience: 30 }, critical_sla_days: 7 },
  snapshots: [
    { branch_protected: true, review_required: true, signed_commits_required: true },
    { mfa_enforced: true, least_privilege: true, access_reviewed: true },
    { kms_managed: true, encrypted_at_rest: true, tls_min: 'tls13', pqc_inventory_complete: true, pqc_plan_recorded: true },
    { sbom_current: true, scan_complete: true, critical_findings: [] },
    { backup: drill(), recovery_drill: drill(), incident_drill: drill() },
  ].map((facts, i) => ({
    evidence_id: String(i + 1).repeat(16), scope_id: 'bbbbbbbbbbbbbbbb', source_id: String((i + 6) % 10).repeat(16),
    kind: familyOrder[i], collected_at: observedSample, evidence_sha256: String(i + 1).repeat(64), facts,
  })),
};
export const caughtSample = {
  ...sample, request_id: 'cccccccccccccccc',
  snapshots: sample.snapshots.map(row => {
    switch (row.kind) {
      case 'git_ci': return { ...row, evidence_sha256: '6'.repeat(64), facts: { ...row.facts, signed_commits_required: false } };
      case 'encryption': return { ...row, evidence_sha256: '7'.repeat(64), facts: { ...row.facts, pqc_plan_recorded: false } };
      case 'software': return { ...row, evidence_sha256: '8'.repeat(64), facts: { ...row.facts, critical_findings: [
        { finding_id: 'dddddddddddddddd', detected_at: '2026-12-10T00:00:00.000Z', mitigated_at: null },
      ] } };
      default: return row;
    }
  }),
};
export const documentSchema = { ...requestSchema, examples: [sample, caughtSample] };

const measurements = {
  total_controls: number(1, 64), passed_controls: number(0, 64), gap_controls: number(0, 64), coverage_bps: number(0, 10000),
};
const framework_coverage = array(closed({ framework, ...measurements }), 1, 4);
const assessment = { ...measurements, verdict: enumeration(['profile_covered', 'no_coverage', 'gaps_found']), framework_coverage };
const identity = { request_id: id, evaluated_at: date, profile: is(PROFILE), compliance_mapping_sha256: is(MAPPING_DIGEST) };
const honesty = { ...Object.fromEntries(fixedStatements.map(key => [key, is(false)])), honesty_boundary: is(HONESTY) };
const count = number(0, 24);
const countFields = {
  snapshot_count: number(0, 20), prior_receipt_count: number(0, 8),
  gap_count: count, action_count: count, conflict_count: count, stale_count: count, missing_count: count, failed_count: count,
  overdue_critical_count: number(0, 32), late_mitigation_count: number(0, 32),
};
export const receiptSchema = closed({
  kind: is(API), schema: is(SCHEMA), doc_sha256: digest, ...identity, replay_input: requestSchema,
  ...selections, ...assessment, ...countFields, [PACK_DIGEST]: digest, [ACTIONS_DIGEST]: digest, ...honesty,
  attestation_tier: enumeration(grades), production_audit_eligible: boolean, observed_at: date,
  tenant_id: string('[A-Za-z0-9_.-]{1,128}', 1, 128), key_id: digest, receipt_sha256: digest,
  signatures: closed({ ed25519: hex(128), ml_dsa_65: hex(6618) }),
}, ['tenant_id']);
export const integerFields = closed({ ...countFields, ...measurements, framework_coverage, replay_input: requestSchema });

const check_id = enumeration(checkNames);
const checkTrace = { scope_id: id, check_id };
const evidence_ids = array(id, 0, 20, true);
const trace = { reasons: array(enumeration(reasonOrder), 0, 10, true), evidence_ids };
const reference = { framework, control_id: string('[A-Z0-9.]{3,8}', 3, 8) };
const effect = {
  affected_frameworks: selections.frameworks, affected_controls: array(closed(reference), 1, 32, true),
  sole_gap_controls: array(closed(reference), 0, 32, true),
};
export const evidencePackSchema = closed({
  format: is('presencis-compliance-evidence-bundle-v1'), ...identity, doc_sha256: digest, ...selections, policy,
  evidence_inventory: array(snapshot({
    age_ms: number(0, 3155759999999), max_age_ms: number(86400000, 31536000000), fresh: boolean,
  }), 0, 20),
  prior_receipts: array(prior, 0, 8),
  critical_findings: array(closed({ scope_id: id, evidence_id: id, ...finding.properties, due_at: dueDate,
    classification: enumeration(['mitigated_on_time', 'mitigated_late', 'open_within_sla', 'open_overdue']) }), 0, 32),
  checks: array(closed({ ...checkTrace, status: enumeration([...gapStatuses, 'pass']), ...trace }), 1, 24),
  controls: array(closed({ scope_id: id, ...reference, required_checks: array(check_id, 1, 5, true),
    blocking_checks: array(check_id, 0, 5, true), evidence_ids, passed: boolean }), 1, 64),
  gaps: array(closed({ ...checkTrace, status: enumeration(gapStatuses), ...trace, ...effect }), 0, 24),
  framework_coverage, ...measurements, verdict: assessment.verdict, ...honesty,
});
const owner_role = enumeration([
  'delivery_engineering', 'identity_admin', 'security_engineering', 'vulnerability_management', 'continuity_lead', 'incident_lead',
]);
const action_code = enumeration([
  'protect_changes', 'require_signed_commits', 'enforce_mfa', 'review_access', 'protect_stored_data', 'raise_tls_minimum',
  'record_pqc_plan', 'refresh_sbom', 'resolve_critical_findings', 'verify_backup', 'test_recovery', 'test_incident_response',
]);
export const gapActionsSchema = closed({
  format: is('presencis-compliance-gap-actions-v1'), ...identity, doc_sha256: digest, [PACK_DIGEST]: digest, action_count: count,
  actions: array(closed({
    rank: number(1, 24), ...checkTrace, owner_role, action_code, instruction: { type: 'string', minLength: 1, maxLength: 256 },
    ...trace, ...effect, affected_framework_count: number(1, 4), sole_gap_framework_count: number(0, 4),
    affected_control_count: number(1, 32), priority_score: number(0, 44324), urgent: boolean,
  }), 0, 24),
  ...honesty,
});
