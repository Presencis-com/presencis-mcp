import {
  API, bytes, classifications, fixedValues, limits, objective, PLAN, POLICY, SCHEMA, TRIAGE,
} from './sbom-patch-prioritize-schema.mjs';
import { readInventory, requireEvidence } from './sbom-patch-prioritize-replay.mjs';
import { reconstructEvidence } from './sbom-patch-prioritize-evidence.mjs';
import { reconstructPlan } from './sbom-patch-prioritize-optimality.mjs';

export function reconstruction(document, helpers) {
  const { canonicalize, sha256Hex } = helpers;
  const model = readInventory(document, helpers);
  const { request_id, evaluated_at, target } = document;
  const { ranking, ...evidence } = reconstructEvidence(model);
  const repair = reconstructPlan(model, { ranking, ...evidence });
  const { verdict, optimality_certificate, resolved_advisory_ids, unresolved_advisory_ids } = repair;
  const { occurrence_decisions, vex_dispositions } = evidence;
  const reporting_windows = ranking.flatMap(row => row.deadlines);
  const advisory_decisions = ranking.map(row => row.advisory);
  const sla_decisions = ranking.map(row => row.sla);
  const [reachable, unproven, unreachable, devOnly, mitigated] = classifications.map(classification =>
    occurrence_decisions.filter(row => row.classification === classification).length);
  const summary = {
    package_count: model.packages.size, runtime_package_count: model.runtime.size,
    advisory_count: model.advisories.size, occurrence_count: model.occurrences.size,
    reachable_occurrence_count: reachable, unproven_occurrence_count: unproven, unreachable_occurrence_count: unreachable,
    dev_only_occurrence_count: devOnly, mitigated_occurrence_count: mitigated,
    vex_statement_count: vex_dispositions.length, vex_contradiction_count: vex_dispositions.filter(row => row.contradiction_reasons.length > 0).length,
    evidence_conflict_count: occurrence_decisions.filter(row => row.evidence_conflict).length,
    reporting_required_count: advisory_decisions.filter(row => row.reporting === 'reporting_required_by_profile').length,
    reporting_review_count: ranking.filter(row => row.review).length,
    overdue_reporting_window_count: reporting_windows.filter(row => row.state === 'overdue').length,
    overdue_sla_count: sla_decisions.filter(row => row.sla_state === 'overdue').length,
    reachable_advisory_count: resolved_advisory_ids.length + unresolved_advisory_ids.length,
    resolved_reachable_advisory_count: resolved_advisory_ids.length, unresolved_reachable_advisory_count: unresolved_advisory_ids.length,
    upgrade_count: repair.upgrades.length, patch_wave_count: repair.patch_waves.length,
    compensating_control_count: repair.compensating_controls.length,
  };
  const doc_sha256 = sha256Hex(model.canonical);
  const common = { request_id, doc_sha256, evaluated_at, policy_profile: POLICY, ...fixedValues };
  const triage = { format: TRIAGE, ...common, target, ...evidence, reporting_windows, advisory_decisions, sla_decisions, summary };
  const checkedHash = (artifact, limit) => {
    const json = canonicalize(artifact);
    requireEvidence(bytes(json) <= limit);
    return sha256Hex(json);
  };
  const vex_triage_bundle_sha256 = checkedHash(triage, limits.triage);
  const plan = { format: PLAN, ...common, target, vex_triage_bundle_sha256, optimization_objective: objective, ...repair };
  const body = { kind: API, schema: SCHEMA, ...common, replay_input: JSON.parse(model.canonical), verdict, ...summary,
    optimality_certificate, vex_triage_bundle_sha256, sbom_patch_plan_sha256: checkedHash(plan, limits.patch) };
  return { body, artifacts: { vex_triage_bundle: triage, sbom_patch_plan: plan } };
}
