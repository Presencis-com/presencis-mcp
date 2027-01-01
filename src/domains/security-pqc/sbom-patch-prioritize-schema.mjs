export const API = 'sbom_patch_prioritize';
export const PATH = '/v1/security/sbom-patch-prioritize';
export const SCHEMA = 'presencis-sbom-patch-prioritize-v1';
export const POLICY = 'presencis-sbom-patch-policy-v1';
export const TRIAGE = 'presencis-vex-triage-bundle-v1';
export const PLAN = 'presencis-sbom-patch-plan-v1';
export const INVALID = 'invalid_sbom_patch_prioritize_request';
export const SUMMARY = 'Rank declared vulnerabilities and find the smallest compatible upgrade plan with maximum coverage.';
export const INPUT_DESCRIPTION = 'A normalized software inventory with dependency and call evidence, advisories, and candidate versions.';
export const HONESTY = 'This assessment uses submitted declarations and includes the inventory in the receipt. Gaps leave findings unproven. Negative reachability depends on declared completeness. The optimum covers supplied candidates and constraints. Deadlines are planning calculations under the declared policy. The service retrieves no evidence, performs no exploitation, changes no software, files no reports and certifies no compliance.';

export const limits = Object.freeze({ input: 49152, triage: 65536, patch: 32768, unsigned: 155648, signed: 163840, assignments: 512 });
export const classifications = Object.freeze([
  'reachable_exploitable', 'runtime_present_unproven', 'not_affected_unreachable',
  'not_affected_dev_only', 'not_affected_mitigated',
]);
export const verdicts = Object.freeze(['no_reachable_findings', 'complete_patch_plan', 'partial_patch_plan', 'blocked_patch_plan']);
export const conflictCodes = Object.freeze([
  'pinned_package', 'breaking_major', 'breaking_zero_major', 'license_disallowed', 'dependency_range_conflict',
  'peer_range_conflict', 'introduced_advisory', 'unknown_fix_evidence', 'no_declared_fix',
  'no_compatible_assignment', 'dominated_alternative',
]);
export const objective = Object.freeze([
  'maximize_resolved_cves', 'maximize_resolved_other_advisories', 'minimize_changed_packages',
  'prefer_priority_coverage', 'maximize_resolved_occurrences', 'prefer_package_and_version_order', 'prefer_candidate_id',
]);
export const fixedStatements = Object.freeze([
  'external_data_fetched', 'exploitability_verified', 'patches_applied', 'reports_filed_by_service', 'regulatory_compliance_certified',
]);
export const fixedValues = Object.freeze(Object.fromEntries(fixedStatements.map(key => [key, false])));
export const bytes = value => new TextEncoder().encode(value).length;
export const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
export const plain = value => value !== null && typeof value === 'object' &&
  [Object.prototype, null].includes(Object.getPrototypeOf(value));
export const record = properties => ({ type: 'object', properties, required: Object.keys(properties), additionalProperties: false });
const array = (items, maxItems, minItems = 0) => ({ type: 'array', items, minItems, maxItems });
const integer = (maximum, minimum = 0) => ({ type: 'integer', minimum, maximum });
const enumeration = (...values) => ({ enum: values });
const fixed = value => ({ const: value });
const nullable = value => ({ anyOf: [value, { type: 'null' }] });
const flag = { type: 'boolean' };
const fields = (schema, names) => Object.fromEntries(names.split(' ').map(name => [name, schema]));
const pattern = (source, maxLength) => ({ type: 'string', pattern: '^' + source + '(?![\\s\\S])', minLength: 1, maxLength });
const id = pattern('[A-Za-z0-9][A-Za-z0-9._:-]{0,31}', 32);
const name = pattern('[A-Za-z0-9@][A-Za-z0-9._/@+-]{0,63}', 64);
const license = pattern('[A-Za-z0-9][A-Za-z0-9.+-]{0,31}', 32);
export const digest = pattern('[a-f0-9]{64}', 64);
const advisoryId = pattern('(?:CVE-[0-9]{4}-(?:[0-9]{4}|[1-9][0-9]{4,22})|ADV-[A-Za-z0-9][A-Za-z0-9._:-]{0,27})', 32);
const segment = '(?:0|[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])';
const version = pattern([segment, segment, segment].join('\\.'), 17);
const timestamp = pattern('20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', 20);
const outputTime = pattern('(?:20[0-9]{2}|2100)-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', 20);
const range = record({ minimum: version, before: version });
const targetTriple = { os: id, architecture: id, build_id: id };
const target = record({ product_id: id, product_version: version, ...targetTriple });
const scope = enumeration('runtime', 'dev', 'test', 'build');
const status = enumeration('affected', 'not_affected', 'fixed', 'under_investigation');
const justification = enumeration('component_not_present', 'vulnerable_code_not_present', 'vulnerable_code_not_in_execute_path',
  'inline_mitigations_already_exist', 'target_not_affected');
const exploitation = enumeration('confirmed', 'not_confirmed', 'unknown');
const pkg = record({ ref: id, name, version, scope, license, pinned: flag });
const peerFields = { edge_id: id, from: id, to: id, range };
const node = record({ symbol_id: id, package_ref: id });
const subject = { advisory_id: advisoryId, package_ref: id };
const occurrenceHead = { occurrence_id: id, ...subject };
const affected = record({
  ...occurrenceHead, affected_ranges: array(range, 2, 1),
  fixed_versions: array(version, 3), affected_symbols: nullable(array(id, 4, 1)),
  symbol_coverage_complete: flag, affected_targets: nullable(array(record(targetTriple), 4, 1)),
});
const advisory = record({
  advisory_id: advisoryId, cvss_tenths: integer(100), epss_bps: integer(10000), kev: flag, exploitation,
  first_seen_at: timestamp,
  ...fields(nullable(timestamp), 'aware_at corrective_measure_available_at early_warning_at notification_at final_report_at'),
});
const statement = record({
  statement_id: id, source: enumeration('openvex', 'csaf'), ...subject,
  installed_version: version, product_id: id, build_id: id, status, justification: nullable(justification),
  issued_at: timestamp, evidence_sha256: digest,
});
const mitigation = record({
  mitigation_id: id, occurrence_id: id, product_id: id, build_id: id,
  kind: enumeration('feature_disabled', 'input_guard', 'component_isolated'), covers_all_paths: flag,
  effective_at: timestamp, expires_at: timestamp, evidence_sha256: digest,
});
const replacement = record({ edge_id: id, range });
const candidate = record({
  candidate_id: id, package_ref: id, version, license,
  range_replacements: array(replacement, 48), introduces_advisories: array(advisoryId, 16),
});
const priority = enumeration('p0', 'p1', 'p2', 'p3');
const hours = integer(8760, 1);

export const samplePackage = ref => ({ ref, name: ref, version: '1.0.0', scope: 'runtime', license: 'MIT', pinned: false });
const sampleEdge = (edge_id, from, to, before) => ({ edge_id, from, to, scope: 'runtime', range: { minimum: '1.0.0', before } });
export const sampleCandidate = (package_ref, range_replacements = [], version = '1.1.0') => ({
  candidate_id: package_ref + (version === '1.1.0' ? '-next' : '-' + version),
  package_ref, version, license: 'MIT', range_replacements, introduces_advisories: [],
});
export const sample = {
  request_id: 'prioritize-1', inventory_format: 'cyclonedx_1_6',
  target: { product_id: 'gateway', product_version: '1.0.0', os: 'linux', architecture: 'amd64', build_id: 'release-1' },
  evaluated_at: '2026-12-26T00:00:00Z', dependency_graph_complete: true, roots: ['gateway'],
  packages: ['gateway', 'lib-b', 'lib-c'].map(samplePackage),
  dependencies: [sampleEdge('dep-1', 'gateway', 'lib-b', '2.0.0'), sampleEdge('dep-2', 'lib-b', 'lib-c', '1.1.0')], peers: [],
  call_graph: {
    complete: true, entries: ['entry'],
    nodes: [{ symbol_id: 'entry', package_ref: 'gateway' }, { symbol_id: 'forward', package_ref: 'lib-b' },
      { symbol_id: 'read', package_ref: 'lib-c' }],
    edges: [{ from: 'entry', to: 'forward' }, { from: 'forward', to: 'read' }],
  },
  advisories: [{
    advisory_id: 'CVE-2026-1000', cvss_tenths: 91, epss_bps: 150, kev: false, exploitation: 'not_confirmed',
    first_seen_at: '2026-12-25T00:00:00Z', aware_at: null, corrective_measure_available_at: null,
    early_warning_at: null, notification_at: null, final_report_at: null,
  }],
  occurrences: [{
    occurrence_id: 'finding-1', advisory_id: 'CVE-2026-1000', package_ref: 'lib-c',
    affected_ranges: [{ minimum: '1.0.0', before: '1.1.0' }], fixed_versions: ['1.1.0'],
    affected_symbols: ['read'], symbol_coverage_complete: true, affected_targets: null,
  }],
  vex_statements: [], mitigations: [],
  candidates: [sampleCandidate('lib-b', [{ edge_id: 'dep-2', range: { minimum: '1.1.0', before: '2.0.0' } }]), sampleCandidate('lib-c')],
  allowed_licenses: ['MIT'], cra_scope: 'in_scope', sla_hours: { p0: 12, p1: 72, p2: 336, p3: 720 },
};
export const caughtSample = {
  ...sample, request_id: 'prioritize-2',
  packages: sample.packages.map(pkg => pkg.ref === 'lib-b' ? { ...pkg, pinned: true } : { ...pkg }),
  vex_statements: [{
    statement_id: 'statement-1', source: 'openvex', advisory_id: 'CVE-2026-1000', package_ref: 'lib-c',
    installed_version: '1.0.0', product_id: 'gateway', build_id: 'release-1', status: 'not_affected',
    justification: 'vulnerable_code_not_in_execute_path', issued_at: '2026-12-25T00:00:00Z', evidence_sha256: 'a'.repeat(64),
  }],
};
const documentShape = record({
  request_id: id, inventory_format: enumeration('cyclonedx_1_6', 'spdx_2_3'), target, evaluated_at: timestamp,
  dependency_graph_complete: flag, roots: array(id, 4, 1), packages: array(pkg, 32, 1),
  dependencies: array(record({ ...peerFields, scope }), 64), peers: array(record(peerFields), 16),
  call_graph: nullable(record({
    complete: flag, nodes: array(node, 64, 1), entries: array(id, 8, 1), edges: array(record({ from: id, to: id }), 128),
  })),
  advisories: array(advisory, 16), occurrences: array(affected, 24), vex_statements: array(statement, 32),
  mitigations: array(mitigation, 24), candidates: array(candidate, 12), allowed_licenses: array(license, 16, 1),
  cra_scope: enumeration('in_scope', 'out_of_scope', 'unknown'),
  sla_hours: record({ p0: hours, p1: hours, p2: hours, p3: hours }),
});
export const documentSchema = { ...documentShape, examples: [sample, caughtSample] };

const fixedProperties = Object.fromEntries(fixedStatements.map(key => [key, fixed(false)]));
const verdict = enumeration(...verdicts);
const certificate = record({
  candidate_package_count: integer(8), candidate_count: integer(12),
  ...fields(integer(512, 1), 'assignment_space assignments_examined feasible_assignments'), infeasible_assignments: integer(512),
  ...fields(integer(16), 'reachable_cve_count reachable_other_advisory_count resolved_cve_count resolved_other_advisory_count'),
  resolved_occurrence_count: integer(24), changed_package_count: integer(8),
  winning_candidate_ids: array(id, 8), priority_coverage: array(integer(1), 16),
});
const counts = (maximum, names, minimum = 0) =>
  Object.fromEntries(names.split(' ').map(name => [name + '_count', integer(maximum, minimum)]));
export const countProperties = {
  ...counts(32, 'package runtime_package', 1),
  ...counts(32, 'vex_statement vex_contradiction'),
  ...counts(24, 'occurrence reachable_occurrence unproven_occurrence unreachable_occurrence dev_only_occurrence mitigated_occurrence evidence_conflict compensating_control'),
  ...counts(16, 'advisory reporting_required reporting_review overdue_sla reachable_advisory resolved_reachable_advisory unresolved_reachable_advisory'),
  ...counts(48, 'overdue_reporting_window'), ...counts(8, 'upgrade patch_wave'),
};
const policy_profile = fixed(POLICY);
export const receiptProperties = {
  request_id: id, evaluated_at: timestamp, policy_profile, replay_input: documentShape, verdict,
  ...countProperties, optimality_certificate: certificate, vex_triage_bundle_sha256: digest, sbom_patch_plan_sha256: digest,
  ...fixedProperties,
};
const firstConstraint = record({
  code: enumeration(...conflictCodes.slice(0, 8)), package_ref: id, candidate_id: nullable(id), edge_id: nullable(id),
  occurrence_id: nullable(id), advisory_id: nullable(advisoryId), version, range: nullable(range), license: nullable(license),
});
const dispositions = record({
  candidate_id: id, package_ref: id, version, selected: flag, feasible_assignment_count: integer(512),
  disposition: enumeration('selected', 'infeasible', 'dominated_alternative'), conflict_codes: array(enumeration(...conflictCodes), 11),
  witness_assignment: array(id, 8), first_violated_constraint: nullable(firstConstraint),
});
const artifactHead = { policy_profile, request_id: id, doc_sha256: digest, evaluated_at: timestamp, target };
const witnessPointers = { ...fields(nullable(id), 'dependency_witness_ref symbol_witness_id mitigation_id'),
  target_excluded: flag, evidence_conflict: flag };
const reason = pattern('[a-z][a-z0-9_]{0,63}', 64);
const classification = enumeration(...classifications);
const windowState = enumeration('pending', 'due_now', 'overdue', 'submitted_on_time', 'submitted_late',
  'awaiting_corrective_measure', 'not_applicable', 'review_required');
const reporting = enumeration('reporting_required_by_profile', 'reporting_review_required',
  'no_declared_active_exploitation', 'scope_review_required', 'outside_declared_scope');
const sla = { priority, sla_anchor_at: nullable(timestamp), sla_due_at: nullable(outputTime),
  sla_state: enumeration('pending', 'due_now', 'overdue', 'not_applicable') };
export const triageBundleSchema = record({
  format: fixed(TRIAGE), ...artifactHead,
  dependency_witnesses: array(record({
    package_ref: id, runtime_reached: flag, distance: nullable(integer(31)),
    predecessor_ref: nullable(id), predecessor_edge_id: nullable(id),
  }), 32, 1),
  symbol_witnesses: array(record({
    symbol_id: id, package_ref: id, reached: flag, distance: nullable(integer(63)), predecessor_symbol_id: nullable(id),
  }), 64),
  occurrence_decisions: array(record({
    ...occurrenceHead, ...witnessPointers, classification, reason_code: reason,
    dependency_coverage_complete: flag, symbol_coverage_complete: flag, vex_statement_ids: array(id, 32),
  }), 24),
  vex_dispositions: array(record({
    statement_id: id, ...occurrenceHead,
    disposition: enumeration('supported_by_declared_evidence', 'contradicted', 'insufficient_evidence', 'conflicting_statements'),
    contradiction_reasons: array(reason, 8),
  }), 32),
  derived_vex_statements: array(record({
    ...occurrenceHead, ...witnessPointers, status, reason_code: reason,
  }), 24),
  advisory_decisions: array(record({
    advisory_id: advisoryId, priority, reporting, cvss_tenths: integer(100), epss_bps: integer(10000),
    kev: flag, exploitation, classification, evidence_conflict: flag,
  }), 16),
  reporting_windows: array(record({
    advisory_id: advisoryId, window: enumeration('24h_early_warning', '72h_notification', '14d_final_report'),
    anchor_at: nullable(timestamp), due_at: nullable(outputTime), submitted_at: nullable(timestamp), state: windowState,
  }), 48),
  sla_decisions: array(record({ advisory_id: advisoryId, ...sla }), 16),
  summary: record(countProperties), ...fixedProperties,
});
export const patchPlanSchema = record({
  format: fixed(PLAN), ...artifactHead, vex_triage_bundle_sha256: digest, verdict,
  optimization_objective: { type: 'array', items: enumeration(...objective), minItems: 7, maxItems: 7 },
  optimality_certificate: certificate, candidate_dispositions: array(dispositions, 12),
  upgrades: array(record({
    candidate_id: id, package_ref: id, package_name: name, relationship: enumeration('root', 'direct', 'transitive'),
    from_version: version, to_version: version, from_license: license, to_license: license,
    range_replacements: array(replacement, 48), resolved_occurrence_ids: array(id, 24),
    resolved_advisory_ids: array(advisoryId, 16), wave: integer(8, 1),
  }), 8),
  patch_waves: array(record({ wave: integer(8, 1), package_refs: array(id, 8, 1), candidate_ids: array(id, 8, 1) }), 8),
  resolved_advisory_ids: array(advisoryId, 16), unresolved_advisory_ids: array(advisoryId, 16),
  compensating_controls: array(record({
    ...occurrenceHead, priority, reason_code: reason, due_at: nullable(outputTime), candidate_ids: array(id, 12),
    action: enumeration('complete_reachability_evidence', 'review_vex_suppression', 'schedule_compatibility_migration',
      'review_version_pin', 'review_license_policy', 'coordinate_dependency_upgrade', 'restrict_affected_feature_pending_fix',
      'monitor_and_reassess'),
  }), 24),
  ...fixedProperties,
});
