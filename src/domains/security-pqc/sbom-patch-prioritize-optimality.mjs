import { classifications, compare, conflictCodes, verdicts } from './sbom-patch-prioritize-schema.mjs';
import { by, contains, requireEvidence, semver } from './sbom-patch-prioritize-replay.mjs';

const reachable = classifications[0];
const candidateOrder = (a, b) => compare(a.package_ref, b.package_ref) || semver(a.version, b.version);
function changeOrder(a, b) {
  for (let i = 0; i < a.length; i++) {
    const difference = candidateOrder(a[i], b[i]);
    if (difference) return difference;
  }
  return compare(a.map(row => row.candidate_id).join('/'), b.map(row => row.candidate_id).join('/'));
}

function candidateFacts(model) {
  return new Map(model.candidates.map(candidate => {
    const base = model.packages.get(candidate.package_ref);
    const [major, minor] = base.version.split('.');
    const [nextMajor, nextMinor] = candidate.version.split('.');
    const issues = [];
    const add = (code, extra) => issues.push(violation(code, base, candidate, extra));
    if (base.pinned) add('pinned_package');
    if (major !== nextMajor) add('breaking_major');
    else if (major === '0' && (minor === '0' || nextMinor !== minor)) add('breaking_zero_major');
    if (!model.allowed.has(candidate.license)) add('license_disallowed', { license: candidate.license });
    for (const advisory_id of candidate.introduces_advisories) add('introduced_advisory', { advisory_id });
    const fixed = new Set();
    for (const occurrence of model.occurrences.values()) {
      if (occurrence.package_ref !== base.ref) continue;
      if (occurrence.fixed_versions.includes(candidate.version)) fixed.add(occurrence.occurrence_id);
      else if (!occurrence.affected_ranges.some(range => contains(range, candidate.version))) {
        add('unknown_fix_evidence', { occurrence_id: occurrence.occurrence_id, advisory_id: occurrence.advisory_id });
      }
    }
    const ranges = new Map(candidate.range_replacements.map(row => [row.edge_id, row.range]));
    return [candidate.candidate_id, { issues, fixed, ranges }];
  }));
}

function violation(code, installed, candidate, extra) {
  return { code, package_ref: installed.ref, candidate_id: candidate?.candidate_id ?? null,
    version: candidate?.version ?? installed.version, edge_id: null, occurrence_id: null,
    advisory_id: null, range: null, license: null, ...extra };
}

function edgeChecks(model, facts) {
  const checks = [...model.constraints.values()].map(({ from, to, edge_id, range: baseline, scope }) => {
    const target = model.packages.get(to);
    const code = scope ? 'dependency_range_conflict' : 'peer_range_conflict';
    const rules = new Map();
    for (const source of [null, ...model.domains.get(from) ?? []]) {
      const range = facts.get(source?.candidate_id)?.ranges.get(edge_id) ?? baseline;
      const failures = new Map();
      for (const choice of [null, ...model.domains.get(to) ?? []]) {
        if (!contains(range, choice?.version ?? target.version)) failures.set(choice, violation(code, target, choice, { edge_id, range }));
      }
      rules.set(source, failures);
    }
    return { from, to, rules };
  });
  return assignment => {
    const issues = Array.from(assignment.values()).flatMap(choice => facts.get(choice.candidate_id).issues);
    for (const { from, to, rules } of checks) {
      const issue = rules.get(assignment.get(from) ?? null).get(assignment.get(to) ?? null);
      if (issue) issues.push(issue);
    }
    return issues;
  };
}

function assignments(domains, visit) {
  const choices = [...domains.entries()];
  const assignment = new Map();
  function visitNext(depth) {
    if (depth === choices.length) {
      visit(assignment);
      return;
    }
    const [ref, options] = choices[depth];
    visitNext(depth + 1);
    for (const candidate of options) {
      assignment.set(ref, candidate);
      visitNext(depth + 1);
    }
    assignment.delete(ref);
  }
  visitNext(0);
}

function issueOrder(a, b) {
  const byCode = conflictCodes.indexOf(a.code) - conflictCodes.indexOf(b.code);
  if (byCode) return byCode;
  for (const key of ['edge_id', 'package_ref', 'advisory_id', 'occurrence_id']) {
    const order = compare(a[key] ?? '', b[key] ?? '');
    if (order) return order;
  }
  return 0;
}

function optimality(model, evidence, facts, check) {
  const occurrencesByAdvisory = new Map(evidence.ranking.map(({ advisory }) => [advisory.advisory_id, []]));
  const reachableIds = new Set();
  for (const row of evidence.occurrence_decisions) {
    if (row.classification !== reachable) continue;
    occurrencesByAdvisory.get(row.advisory_id).push(row.occurrence_id);
    reachableIds.add(row.occurrence_id);
  }
  const groups = [...occurrencesByAdvisory];
  const reachableAdvisories = groups.filter(([, ids]) => ids.length).map(([id]) => id);
  const cves = reachableAdvisories.filter(id => id.startsWith('CVE-')).length;
  const history = new Map(model.candidates.map(row => [row.candidate_id, { successes: 0, failure: null }]));
  let winner;
  let examined = 0, feasible = 0;
  assignments(model.domains, assignment => {
    examined++;
    const issues = check(assignment);
    const changes = [...assignment.values()];
    if (issues.length > 0) {
      const first = issues.reduce((best, issue) => issueOrder(issue, best) < 0 ? issue : best);
      const codes = new Set(issues.map(issue => issue.code));
      for (const choice of changes) {
        const row = history.get(choice.candidate_id);
        const old = row.failure;
        if (!old || (issues.length - old.weight || changes.length - old.changes.length || changeOrder(changes, old.changes)) < 0) {
          row.failure = { weight: issues.length, changes, codes, first };
        }
      }
      return;
    }
    feasible++;
    for (const choice of changes) history.get(choice.candidate_id).successes++;
    const resolved = [];
    const fixed = new Set(changes.flatMap(choice => [...facts.get(choice.candidate_id).fixed]));
    const bits = groups.map(([id, occurrences]) => {
      const complete = occurrences.length > 0 && occurrences.every(occurrenceId => fixed.has(occurrenceId));
      if (complete) resolved.push(id);
      return Number(complete);
    });
    for (const id of fixed) if (!reachableIds.has(id)) fixed.delete(id);
    const resolvedCves = resolved.filter(id => id.startsWith('CVE-')).length;
    const vector = [-resolvedCves, resolvedCves - resolved.length, changes.length, ...bits.map(bit => -bit), -fixed.size];
    const difference = winner && vector.findIndex((value, i) => value !== winner.vector[i]);
    if (!winner || (difference < 0 ? changeOrder(changes, winner.changes) < 0 : vector[difference] < winner.vector[difference])) {
      winner = { vector, bits, resolved, changes, fixed, resolvedCves };
    }
  });
  requireEvidence(winner && examined === model.space && feasible > 0);
  const winning_candidate_ids = winner.changes.map(row => row.candidate_id);
  const optimality_certificate = {
    candidate_package_count: model.domains.size, candidate_count: model.candidates.length, assignment_space: model.space,
    assignments_examined: examined, feasible_assignments: feasible, infeasible_assignments: examined - feasible,
    reachable_cve_count: cves, reachable_other_advisory_count: reachableAdvisories.length - cves,
    resolved_cve_count: winner.resolvedCves, resolved_other_advisory_count: winner.resolved.length - winner.resolvedCves,
    resolved_occurrence_count: winner.fixed.size, changed_package_count: winner.changes.length,
    winning_candidate_ids, priority_coverage: winner.bits,
  };
  const candidate_dispositions = model.candidates.map(candidate => {
    const { candidate_id, package_ref, version } = candidate;
    const { successes, failure } = history.get(candidate_id);
    const selected = winning_candidate_ids.includes(candidate_id);
    return { candidate_id, package_ref, version, selected, feasible_assignment_count: successes,
      disposition: selected ? 'selected' : successes ? 'dominated_alternative' : 'infeasible',
      conflict_codes: successes ? (selected ? [] : ['dominated_alternative']) :
        conflictCodes.filter(code => failure.codes.has(code) || code === 'no_compatible_assignment'),
      witness_assignment: successes ? [] : failure.changes.map(row => row.candidate_id),
      first_violated_constraint: successes ? null : failure.first };
  });
  const resolvedIds = new Set(winner.resolved);
  return {
    winner, optimality_certificate, candidate_dispositions,
    unresolved: reachableAdvisories.filter(id => !resolvedIds.has(id)),
  };
}

function reconstructWaves(model, ranked, winner, facts, check) {
  const groups = winner.changes.map(row => [row]);
  for (const edge of model.constraints.values()) {
    const left = groups.find(group => group.some(row => row.package_ref === edge.from));
    const right = groups.find(group => group.some(row => row.package_ref === edge.to));
    if (left && right && left !== right) {
      left.push(...right);
      groups.splice(groups.indexOf(right), 1);
    }
  }
  const staged = groups.map(group => {
    const actions = by(group, 'package_ref');
    const refs = actions.map(row => row.package_ref);
    const fixed = new Set(actions.flatMap(row => [...facts.get(row.candidate_id).fixed]));
    const affected = new Set([...fixed].map(id => model.occurrences.get(id).advisory_id));
    const related = ranked.filter(row => affected.has(row.advisory.advisory_id));
    const first = values => values.filter(value => value !== null).sort(compare)[0] ?? '\uffff';
    return { refs, actions, order: [first(related.map(row => row.advisory.priority)), first(related.map(row => row.nextReport)),
      first(related.map(row => row.sla.sla_due_at)), refs[0]] };
  }).sort((a, b) => {
    const index = a.order.findIndex((value, i) => value !== b.order[i]);
    return index < 0 ? 0 : compare(a.order[index], b.order[index]);
  });
  const effective = new Map();
  const upgrades = [];
  const patch_waves = [];
  for (const { refs, actions } of staged) {
    const wave = patch_waves.length + 1;
    for (const candidate of actions) {
      const { candidate_id, package_ref, range_replacements, license: to_license, version: to_version } = candidate;
      effective.set(package_ref, candidate);
      const installed = model.packages.get(package_ref);
      const resolved_occurrence_ids = [...facts.get(candidate_id).fixed].sort(compare);
      const addressed = new Set(resolved_occurrence_ids.filter(id => winner.fixed.has(id)).map(id => model.occurrences.get(id).advisory_id));
      const root = model.roots.has(package_ref);
      const direct = model.doc.dependencies.some(edge => edge.to === package_ref && model.roots.has(edge.from));
      upgrades.push({ candidate_id, package_ref, package_name: installed.name, relationship: root ? 'root' : direct ? 'direct' : 'transitive',
        from_version: installed.version, to_version, from_license: installed.license, to_license, wave,
        range_replacements: by(range_replacements, 'edge_id'), resolved_occurrence_ids,
        resolved_advisory_ids: winner.resolved.filter(id => addressed.has(id)) });
    }
    requireEvidence(check(effective).length === 0);
    patch_waves.push({ wave, package_refs: refs, candidate_ids: actions.map(row => row.candidate_id) });
  }
  requireEvidence(winner.changes.every(row => effective.get(row.package_ref) === row) && effective.size === winner.changes.length);
  return { patch_waves, upgrades };
}

function compensating(model, evidence, facts, result) {
  const fixed = new Set(result.winner.changes.flatMap(({ candidate_id }) => [...facts.get(candidate_id).fixed]));
  const ranks = new Map(evidence.ranking.map(row => [row.advisory.advisory_id, row]));
  const contested = new Set(evidence.vex_dispositions.filter(row => row.contradiction_reasons.length).map(row => row.occurrence_id));
  return evidence.occurrence_decisions.flatMap(row => {
    const { occurrence_id, advisory_id, package_ref } = row;
    const unproven = row.classification === classifications[1];
    if (!(unproven || row.classification === reachable) || fixed.has(occurrence_id)) return [];
    const rank = ranks.get(advisory_id);
    const options = result.candidate_dispositions.filter(item => facts.get(item.candidate_id).fixed.has(occurrence_id));
    const issues = option => facts.get(option.candidate_id).issues;
    const allCodes = new Set(options.flatMap(option => [...option.conflict_codes, ...issues(option).map(issue => issue.code)]));
    const majorCodes = ['breaking_major', 'breaking_zero_major'];
    const onlyBreaking = options.length > 0 && options.every(option => issues(option).some(issue => majorCodes.includes(issue.code)));
    const implicated = options.length ? options :
      model.candidates.filter(candidate => issues(candidate).some(issue => issue.occurrence_id === occurrence_id));
    const fallback = rank.confirmed ? 'restrict_affected_feature_pending_fix' : 'monitor_and_reassess';
    const blockers = [
      ['pinned_package', 'review_version_pin'], ['license_disallowed', 'review_license_policy'],
      ['dependency_range_conflict', 'coordinate_dependency_upgrade'], ['peer_range_conflict', 'coordinate_dependency_upgrade'],
    ];
    let [reason_code, action] = blockers.find(([code]) => allCodes.has(code)) ?? [
      ['dominated_alternative', 'unknown_fix_evidence'].find(code => allCodes.has(code)) ??
        (options.length ? 'no_compatible_assignment' : implicated.length ? 'unknown_fix_evidence' : 'no_declared_fix'), fallback,
    ];
    if (unproven && row.reason_code === 'runtime_evidence_incomplete') {
      [reason_code, action] = [row.reason_code, 'complete_reachability_evidence'];
    } else if (contested.has(occurrence_id)) [reason_code, action] = ['vex_contradiction', 'review_vex_suppression'];
    else if (onlyBreaking) {
      [reason_code, action] = [allCodes.has(majorCodes[0]) ? majorCodes[0] : majorCodes[1], 'schedule_compatibility_migration'];
    }
    return [{ occurrence_id, advisory_id, package_ref, priority: rank.advisory.priority,
      action, reason_code, candidate_ids: implicated.map(candidate => candidate.candidate_id), due_at: rank.sla.sla_due_at }];
  });
}

export function reconstructPlan(model, evidence) {
  const facts = candidateFacts(model);
  const check = edgeChecks(model, facts);
  const result = optimality(model, evidence, facts, check);
  const { winner, optimality_certificate, candidate_dispositions, unresolved } = result;
  const verdict = verdicts[unresolved.length ? (winner.resolved.length ? 2 : 3) : Number(winner.resolved.length > 0)];
  return { verdict, optimality_certificate, candidate_dispositions,
    ...reconstructWaves(model, evidence.ranking, winner, facts, check),
    resolved_advisory_ids: winner.resolved, unresolved_advisory_ids: unresolved,
    compensating_controls: compensating(model, evidence, facts, result) };
}
