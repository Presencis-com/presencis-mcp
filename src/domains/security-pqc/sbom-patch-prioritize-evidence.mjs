import { classifications, compare } from './sbom-patch-prioritize-schema.mjs';
import { by, epoch, subject } from './sbom-patch-prioritize-replay.mjs';

const [reachable, unproven, unreachable, devOnly, mitigated] = classifications;
const strength = label => label === reachable ? 0 : label === unproven ? 1 : 2;

function classify(row, model, statementIds) {
  const { doc, runtime, calls, advisories, mitigations, evaluated, packages } = model;
  const { occurrence_id, advisory_id, package_ref } = row;
  const path = runtime.has(package_ref);
  let symbol = null;
  for (const id of row.affected_symbols ?? []) {
    if (!calls.has(id)) continue;
    if (symbol === null || (calls.get(id).distance - calls.get(symbol).distance || compare(id, symbol)) < 0) symbol = id;
  }
  const runtimeSymbol = path && symbol !== null;
  const confirmed = advisories.get(advisory_id).exploitation === 'confirmed';
  const included = row.affected_targets?.some(candidate => ['os', 'architecture', 'build_id']
    .every(key => doc.target[key] === candidate[key]));
  const target_excluded = included === false;
  const dependency_coverage_complete = doc.dependency_graph_complete;
  const symbol_coverage_complete = row.symbol_coverage_complete && doc.call_graph?.complete === true;
  const proof = mitigations.get(occurrence_id);
  const effective = Boolean(proof?.covers_all_paths && evaluated >= epoch(proof.effective_at) && evaluated < epoch(proof.expires_at));
  const solelyNonRuntime = dependency_coverage_complete && packages.get(package_ref).scope !== 'runtime' && !path && symbol === null;
  const negativeSymbols = dependency_coverage_complete && symbol_coverage_complete && symbol === null;
  const positive = runtimeSymbol && !target_excluded;
  const targetConflict = runtimeSymbol && target_excluded;
  const validMitigation = effective && !runtimeSymbol;
  const evidence_conflict = targetConflict || (confirmed && !positive && (solelyNonRuntime || target_excluded || validMitigation || negativeSymbols));
  const [, classification, reason_code] = [
    [positive, reachable, 'affected_symbol_reached'],
    [targetConflict, unproven, 'target_evidence_conflict'],
    [evidence_conflict, unproven, 'confirmed_exploitation_conflict'],
    [solelyNonRuntime, devOnly, 'non_runtime_only'],
    [target_excluded, unreachable, 'target_excluded'],
    [validMitigation, mitigated, 'independent_mitigation'],
    [negativeSymbols, unreachable, 'complete_negative_symbol_proof'],
    [true, unproven, 'runtime_evidence_incomplete'],
  ].find(([applies]) => applies);
  return {
    decision: {
      occurrence_id, advisory_id, package_ref, classification, reason_code, evidence_conflict, target_excluded,
      dependency_witness_ref: path ? package_ref : null, symbol_witness_id: symbol,
      mitigation_id: validMitigation ? proof.mitigation_id : null,
      dependency_coverage_complete, symbol_coverage_complete, vex_statement_ids: statementIds,
    },
    positive, confirmed, effective, included, targetConflict, validMitigation, negativeSymbols, solelyNonRuntime,
  };
}

function contradiction(statement, proof, conflicting) {
  const { status, justification } = statement;
  const { decision: row, positive, confirmed, effective, included, targetConflict, validMitigation, negativeSymbols, solelyNonRuntime } = proof;
  const codes = [];
  let supported = status === 'affected' ? positive || (confirmed && !targetConflict) :
    status === 'under_investigation' && row.classification === unproven;
  if (status === 'fixed') codes.push('installed_version_affected');
  if (status === 'not_affected') {
    if (positive) codes.push('positive_runtime_witness');
    if (confirmed) codes.push('confirmed_active_exploitation');
    const [matches, reason] = {
      component_not_present: [false, row.dependency_witness_ref && 'component_present_at_runtime'],
      vulnerable_code_not_present: [false, 'installed_version_affected'],
      vulnerable_code_not_in_execute_path: [solelyNonRuntime || negativeSymbols, row.symbol_witness_id && 'positive_affected_symbol_path'],
      inline_mitigations_already_exist: [validMitigation, !effective && 'independent_mitigation_missing_or_invalid'],
      target_not_affected: [row.target_excluded && !targetConflict, included && 'target_explicitly_included'],
    }[justification];
    supported = matches;
    if (reason) codes.push(reason);
  }
  if (conflicting) codes.push('incompatible_subject_statuses');
  return {
    statement_id: statement.statement_id, occurrence_id: row.occurrence_id, advisory_id: row.advisory_id, package_ref: row.package_ref,
    disposition: conflicting ? 'conflicting_statements' : codes.length > 0 ? 'contradicted' :
      supported ? 'supported_by_declared_evidence' : 'insufficient_evidence',
    contradiction_reasons: codes,
  };
}

const windowSpecs = [
  ['24h_early_warning', 'aware_at', 'early_warning_at', 24],
  ['72h_notification', 'aware_at', 'notification_at', 72],
  ['14d_final_report', 'corrective_measure_available_at', 'final_report_at', 336],
];
const utc = time => new Date(time).toISOString().slice(0, 19) + 'Z';
const timeStatus = (due, at) => due - at > 0 ? 'pending' : due - at < 0 ? 'overdue' : 'due_now';
const addHours = (anchor, hours) => epoch(anchor) + hours * 3600000;
const rankTuple = ({ advisory, overdue, nextReport, sla, confirmed }) => [
  advisory.priority, Number(!overdue), nextReport ?? '\uffff', sla.sla_due_at ?? '\uffff',
  Number(!confirmed), Number(!advisory.kev), strength(advisory.classification),
  -advisory.cvss_tenths, -advisory.epss_bps, advisory.advisory_id,
];
function lexicographic(a, b) {
  const left = rankTuple(a), right = rankTuple(b);
  for (const [i, value] of left.entries()) if (value !== right[i]) return compare(value, right[i]);
  return 0;
}

function group(rows, key) {
  const groups = new Map();
  for (const row of rows) {
    const id = key(row);
    if (!groups.has(id)) groups.set(id, []);
    groups.get(id).push(row);
  }
  return groups;
}

function deadlines(model, occurrence_decisions, vex_dispositions) {
  const decisions = group(occurrence_decisions, row => row.advisory_id);
  const contradictions = group(vex_dispositions.filter(row => row.contradiction_reasons.length), row => row.advisory_id);
  const { cra_scope: scope, sla_hours } = model.doc;
  return Array.from(model.advisories.values(), source => {
    const { advisory_id, kev, exploitation, cvss_tenths, epss_bps } = source;
    const confirmed = exploitation === 'confirmed';
    const required = scope === 'in_scope' && confirmed;
    const review = scope === 'unknown' || scope === 'in_scope' && exploitation === 'unknown';
    const reporting = {
      out_of_scope: 'outside_declared_scope', unknown: 'scope_review_required',
      in_scope: required ? 'reporting_required_by_profile' : review ? 'reporting_review_required' : 'no_declared_active_exploitation',
    }[scope];
    const deadlines = windowSpecs.map(([window, anchor, submitted, hours]) => {
      const anchor_at = required ? source[anchor] : null;
      const submitted_at = source[submitted];
      const due = anchor_at === null ? null : addHours(anchor_at, hours);
      const due_at = due === null ? null : utc(due);
      const state = due === null ? (required ? 'awaiting_corrective_measure' : review ? 'review_required' : 'not_applicable') :
        submitted_at === null ? timeStatus(due, model.evaluated) : epoch(submitted_at) > due ? 'submitted_late' : 'submitted_on_time';
      return { advisory_id, window, anchor_at, due_at, submitted_at, state };
    });
    const rows = decisions.get(advisory_id);
    const classification = rows.reduce((best, row) => strength(row.classification) < strength(best) ? row.classification : best,
      rows[0].classification);
    const evidence_conflict = rows.some(row => row.evidence_conflict);
    const contested = contradictions.get(advisory_id) ?? [];
    const reached = new Set(rows.filter(row => row.classification === reachable).map(row => row.occurrence_id));
    const falseSuppression = contested.some(row => reached.has(row.occurrence_id) &&
      row.contradiction_reasons.some(reason => reason === 'installed_version_affected' || reason === 'positive_runtime_witness'));
    const actionable = strength(classification) < 2;
    const overdue = deadlines.some(item => item.state === 'overdue');
    const priorities = [
      confirmed || kev && actionable || overdue || deadlines.some(item => item.state === 'due_now'),
      classification === reachable && cvss_tenths >= 90 || falseSuppression || actionable && epss_bps >= 9000,
      classification === reachable || evidence_conflict || contested.length > 0 || classification === unproven && cvss_tenths >= 70,
      true,
    ];
    const priority = 'p' + priorities.indexOf(true);
    const sla_anchor_at = actionable || confirmed ? source.first_seen_at : null;
    const due = sla_anchor_at === null ? null : addHours(sla_anchor_at, sla_hours[priority]);
    const sla = { advisory_id, priority, sla_anchor_at, sla_due_at: due === null ? null : utc(due),
      sla_state: due === null ? 'not_applicable' : timeStatus(due, model.evaluated) };
    const outstanding = deadlines.filter(item => item.submitted_at === null && item.due_at !== null);
    const nextReport = by(outstanding, 'due_at')[0]?.due_at ?? null;
    return {
      advisory: { advisory_id, reporting, priority, kev, exploitation, cvss_tenths, epss_bps, classification, evidence_conflict },
      deadlines, sla, overdue, nextReport, confirmed, review,
    };
  }).sort(lexicographic);
}

export function reconstructEvidence(model) {
  const { doc, packages, runtime, nodes, calls, occurrences } = model;
  const dependency_witnesses = by([...packages.values()], 'ref').map(({ ref }) => {
    const path = runtime.get(ref);
    return { package_ref: ref, runtime_reached: Boolean(path), distance: path?.distance ?? null,
      predecessor_ref: path?.parent ?? null, predecessor_edge_id: path?.edge ?? null };
  });
  const symbol_witnesses = by([...nodes.values()], 'symbol_id').map(node => {
    const path = calls.get(node.symbol_id);
    return { ...node, reached: Boolean(path), distance: path?.distance ?? null, predecessor_symbol_id: path?.parent ?? null };
  });
  const subjects = group(by(doc.vex_statements, 'statement_id'), row => subject(row.advisory_id, row.package_ref));
  const dispositions = [];
  const occurrence_decisions = [];
  const derived_vex_statements = [];
  for (const occurrence of occurrences.values()) {
    const related = subjects.get(subject(occurrence.advisory_id, occurrence.package_ref)) ?? [];
    const proof = classify(occurrence, model, related.map(row => row.statement_id));
    const { classification, dependency_coverage_complete, symbol_coverage_complete, vex_statement_ids, ...evidence } = proof.decision;
    occurrence_decisions.push(proof.decision);
    derived_vex_statements.push({ ...evidence, status: classification === reachable ? 'affected' :
      classification === unproven ? 'under_investigation' : 'not_affected' });
    const conflicting = new Set(related.map(row => row.status)).size > 1;
    for (const statement of related) dispositions.push(contradiction(statement, proof, conflicting));
  }
  const vex_dispositions = by(dispositions, 'statement_id');
  return { dependency_witnesses, symbol_witnesses, occurrence_decisions, derived_vex_statements, vex_dispositions,
    ranking: deadlines(model, occurrence_decisions, vex_dispositions) };
}
