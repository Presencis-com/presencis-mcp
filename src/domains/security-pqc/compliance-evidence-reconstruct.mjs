import {
  ACTIONS, ACTIONS_DIGEST, API, fixedStatements, HONESTY, limits, PACK, PACK_DIGEST, PROFILE, SCHEMA,
} from './compliance-evidence-schema.mjs';
import { replayComplianceEvidence } from './compliance-evidence-replay.mjs';
import { bytes, compare, requireReplay } from './compliance-evidence-validate.mjs';

const tasks = {
  at_rest: ['security_engineering', 'protect_stored_data', 'Enable managed key protection and encryption at rest'],
  backup: ['continuity_lead', 'verify_backup', 'Run a backup and retain successful execution evidence'],
  change_review: ['delivery_engineering', 'protect_changes', 'Enable branch protection and mandatory review'],
  critical_sla: ['vulnerability_management', 'resolve_critical_findings', 'Complete the scan, address open findings and document missed deadlines'],
  in_transit: ['security_engineering', 'raise_tls_minimum', 'Require TLS 1.2 or later'],
  incident: ['incident_lead', 'test_incident_response', 'Execute and record a successful incident-response drill'],
  inventory: ['vulnerability_management', 'refresh_sbom', 'Produce an up-to-date software bill of materials'],
  least_privilege: ['identity_admin', 'review_access', 'Remove excess grants and record an access review'],
  mfa: ['identity_admin', 'enforce_mfa', 'Require multi-factor authentication'],
  pqc_plan: ['security_engineering', 'record_pqc_plan', 'Complete the cryptographic inventory and migration plan'],
  recovery: ['continuity_lead', 'test_recovery', 'Execute and record a successful recovery drill'],
  signed_commits: ['delivery_engineering', 'require_signed_commits', 'Enforce signed commits on protected branches'],
};

function coverage(total, passed) {
  requireReplay(total > 0);
  const numerator = BigInt(passed) * 10000n;
  return { total_controls: total, passed_controls: passed, gap_controls: total - passed,
    coverage_bps: Number(numerator / BigInt(total)) };
}

function assessment(replay) {
  const impacts = new Map();
  const counts = new Map(replay.frameworks.map(framework => [framework, [0, 0]]));
  for (const row of replay.controls) {
    const counter = counts.get(row.framework);
    counter[0]++;
    counter[1] += Number(row.passed);
    for (const check of row.blocking_checks) {
      const id = row.scope_id + ':' + check;
      const impact = impacts.get(id) ?? { touched: [], final: [] };
      const control = { framework: row.framework, control_id: row.control_id };
      impact.touched.push(control);
      if (row.blocking_checks.length === 1) impact.final.push(control);
      impacts.set(id, impact);
    }
  }
  const gaps = [];
  const statuses = { conflict: 0, failed: 0, stale: 0, missing: 0 };
  for (const check of replay.checks) {
    if (check.status === 'pass') continue;
    const { touched, final } = impacts.get(check.scope_id + ':' + check.check_id);
    gaps.push({ ...check, affected_frameworks: [...new Set(touched.map(row => row.framework))],
      affected_controls: touched, sole_gap_controls: final });
    statuses[check.status]++;
  }
  const framework_coverage = [...counts].map(([framework, [total, passed]]) => ({ framework, ...coverage(total, passed) }));
  const overall = coverage(replay.controls.length, framework_coverage.reduce((sum, row) => sum + row.passed_controls, 0));
  const verdict = overall.passed_controls === 0 ? 'no_coverage' : overall.gap_controls ? 'gaps_found' : 'profile_covered';
  return { gaps, statuses, totals: { framework_coverage, ...overall, verdict } };
}

function actionFor({ status, ...gap }) {
  const [owner_role, action_code, base] = tasks[gap.check_id];
  const reasons = new Set(gap.reasons);
  const urgent = reasons.has('critical_overdue');
  const notes = [];
  if (status === 'conflict') notes.push('Reconcile the conflicting source declarations.');
  if (reasons.has('missing_source') || reasons.has('missing_event')) notes.push('Supply the missing evidence.');
  const stale = reasons.has('stale_snapshot') || reasons.has('stale_event');
  if (stale) notes.push('Collect fresh evidence within the policy window.');
  const affected_framework_count = gap.affected_frameworks.length;
  const sole_gap_framework_count = new Set(gap.sole_gap_controls.map(row => row.framework)).size;
  const affected_control_count = gap.affected_controls.length;
  const severity = urgent ? 4n : ({ conflict: 3n, failed: 2n, stale: 1n, missing: 0n })[status];
  const priority_score = Number(BigInt(sole_gap_framework_count) * 10000n + BigInt(affected_framework_count) * 1000n +
    BigInt(affected_control_count) * 10n + severity);
  return {
    ...gap, owner_role, action_code, instruction: notes.length ? [base + '.', ...notes].join(' ') : base,
    affected_framework_count, sole_gap_framework_count, affected_control_count, priority_score, urgent,
  };
}
function countFindings(rows, classification) {
  return new Set(rows.filter(row => row.classification === classification).map(row => row.scope_id + row.finding_id)).size;
}

function artifactCommitment(artifact, ceiling, helpers) {
  const encoded = helpers.canonicalize(artifact);
  requireReplay(bytes(encoded) <= ceiling);
  return helpers.sha256Hex(encoded);
}

export function reconstructComplianceEvidence(doc, observedAt, helpers) {
  const replay = replayComplianceEvidence(doc, observedAt, helpers);
  const { gaps, statuses, totals } = assessment(replay);
  const ranked = gaps.map(actionFor).sort((a, b) => b.priority_score - a.priority_score ||
    compare(a.scope_id + a.check_id, b.scope_id + b.check_id));
  const actions = ranked.map((row, index) => ({ ...row, rank: index + 1 }));
  const identity = {
    profile: PROFILE, compliance_mapping_sha256: replay.mappingHash, request_id: doc.request_id,
    evaluated_at: doc.evaluated_at, doc_sha256: replay.docHash,
  };
  const statement = { ...Object.fromEntries(fixedStatements.map(key => [key, false])), honesty_boundary: HONESTY };
  const scope = { scope_ids: replay.scopes, frameworks: replay.frameworks };
  const evidence = {
    format: 'presencis-compliance-evidence-bundle-v1', ...identity, ...statement, ...scope, ...totals, policy: doc.policy,
    evidence_inventory: replay.inventory, prior_receipts: replay.prior, critical_findings: replay.critical,
    checks: replay.checks, controls: replay.controls, gaps,
  };
  const evidenceHash = artifactCommitment(evidence, limits.evidence, helpers);
  const actionPlan = {
    format: 'presencis-compliance-gap-actions-v1', ...identity, ...statement, [PACK_DIGEST]: evidenceHash,
    action_count: actions.length, actions,
  };
  const actionHash = artifactCommitment(actionPlan, limits.actions, helpers);
  return {
    artifacts: { [PACK]: evidence, [ACTIONS]: actionPlan },
    body: {
      kind: API, schema: SCHEMA, ...identity, ...statement, ...scope, ...totals, replay_input: structuredClone(doc),
      snapshot_count: replay.inventory.length, prior_receipt_count: replay.prior.length,
      gap_count: gaps.length, action_count: actions.length,
      conflict_count: statuses.conflict, stale_count: statuses.stale, missing_count: statuses.missing, failed_count: statuses.failed,
      overdue_critical_count: countFindings(replay.critical, 'open_overdue'),
      late_mitigation_count: countFindings(replay.critical, 'mitigated_late'),
      [PACK_DIGEST]: evidenceHash, [ACTIONS_DIGEST]: actionHash,
    },
  };
}
