import { familyOrder, frameworkOrder, MAPPING_DIGEST, reasonOrder } from './compliance-evidence-schema.mjs';
import { compare, dayMs, digest, requireReplay, time, validateComplianceRequest } from './compliance-evidence-validate.mjs';

// The profile is interpreted as ordered rows of control names and atomic check names.
const profileRows = [
  ['A1.2:backup', 'A1.3:recovery', 'C1.1:at_rest', 'CC6.1:mfa', 'CC6.3:least_privilege', 'CC6.7:in_transit',
    'CC7.1:critical_sla,inventory', 'CC7.4:incident', 'CC8.1:change_review,signed_commits'],
  ['A.5.24:incident', 'A.5.30:recovery', 'A.8.13:backup', 'A.8.2:least_privilege',
    'A.8.24:at_rest,in_transit,pqc_plan', 'A.8.25:signed_commits', 'A.8.32:change_review', 'A.8.5:mfa', 'A.8.8:critical_sla,inventory'],
  ['1.4:inventory', '1.5:at_rest,change_review,in_transit,least_privilege,mfa', '1.6:critical_sla,inventory',
    '1.7:recovery', '1.8:backup', '2.1:incident'],
  ['HYG.2:at_rest,pqc_plan', 'HYG.4:least_privilege', 'HYG.6:mfa', 'HYG.7:in_transit',
    'OPS.1:incident', 'OPS.2:backup,recovery', 'OPS.6:change_review,signed_commits', 'OPS.7:critical_sla,inventory'],
];
const mapping = profileRows.flatMap((rows, index) => rows.map(row => {
  const [control, names] = row.split(':');
  return [frameworkOrder[index], control, names.split(',')];
}));
const programs = {
  change_review: ['git_ci', 'all', 'branch_protected', 'review_required'],
  signed_commits: ['git_ci', 'all', 'signed_commits_required'],
  mfa: ['iam', 'all', 'mfa_enforced'],
  least_privilege: ['iam', 'all', 'least_privilege', 'access_reviewed'],
  at_rest: ['encryption', 'all', 'kms_managed', 'encrypted_at_rest'],
  in_transit: ['encryption', 'tls', 'tls_min'],
  pqc_plan: ['encryption', 'all', 'pqc_inventory_complete', 'pqc_plan_recorded'],
  inventory: ['software', 'all', 'sbom_current'],
  critical_sla: ['software', 'scan', 'scan_complete', 'critical_findings'],
  backup: ['resilience', 'event', 'backup'],
  recovery: ['resilience', 'event', 'recovery_drill'],
  incident: ['resilience', 'event', 'incident_drill'],
};

function normalize(doc, evaluated) {
  const critical = [];
  const inventory = doc.snapshots.map(snapshot => {
    const { kind, scope_id, evidence_id } = snapshot;
    const window = dayMs * BigInt(doc.policy.max_age_days[kind]);
    const age = evaluated - time(snapshot.collected_at);
    const facts = { ...snapshot.facts };
    if (kind === 'software') {
      facts.critical_findings = [...facts.critical_findings].sort((a, b) => compare(a.finding_id, b.finding_id));
      for (const finding of facts.critical_findings) {
        const due = time(finding.detected_at) + dayMs * BigInt(doc.policy.critical_sla_days);
        const open = finding.mitigated_at === null;
        const exceeded = (open ? evaluated : time(finding.mitigated_at)) > due;
        const classification = open ? (exceeded ? 'open_overdue' : 'open_within_sla') :
          (exceeded ? 'mitigated_late' : 'mitigated_on_time');
        critical.push({ scope_id, evidence_id, ...finding, due_at: new Date(Number(due)).toISOString(), classification });
      }
    }
    return { ...snapshot, facts, age_ms: Number(age), max_age_ms: Number(window), fresh: age <= window };
  });
  inventory.sort((a, b) => compare(a.scope_id, b.scope_id) || familyOrder.indexOf(a.kind) - familyOrder.indexOf(b.kind) ||
    compare(a.source_id, b.source_id) || compare(a.evidence_id, b.evidence_id));
  critical.sort((a, b) => compare(a.scope_id + a.finding_id + a.evidence_id, b.scope_id + b.finding_id + b.evidence_id));
  return { inventory, critical };
}

function check(scope_id, check_id, evidence, findings, evaluated, canonicalize) {
  const [, opcode, ...fields] = programs[check_id];
  const projections = new Set();
  const diagnostics = new Set();
  if (evidence.length === 0) diagnostics.add('missing_source');
  for (const item of evidence) {
    const args = fields.map(key => item.facts[key]);
    projections.add(canonicalize(args));
    if (!item.fresh) diagnostics.add('stale_snapshot');
    let pass;
    switch (opcode) {
      case 'all':
        pass = args.every(value => value === true);
        break;
      case 'tls':
        pass = ['tls12', 'tls13'].includes(args[0]);
        break;
      case 'event':
        if (args[0] === null) {
          diagnostics.add('missing_event');
          continue;
        }
        pass = args[0].passed;
        if (evaluated - time(args[0].performed_at) > BigInt(item.max_age_ms)) diagnostics.add('stale_event');
        break;
      case 'scan': {
        const classes = findings.get(item.evidence_id) ?? [];
        if (!args[0]) diagnostics.add('incomplete_scan');
        if (classes.includes('mitigated_late')) diagnostics.add('late_mitigation');
        if (classes.includes('open_overdue')) diagnostics.add('critical_overdue');
        if (classes.includes('open_overdue') || classes.includes('open_within_sla')) diagnostics.add('open_critical');
        pass = args[0] && classes.every(label => label === 'mitigated_on_time');
        break;
      }
      default: throw new Error('Unknown compliance predicate');
    }
    if (!pass) diagnostics.add('predicate_failed');
  }
  if (projections.size > 1) diagnostics.add('conflicting_declarations');
  const ordered = reasonOrder.filter(reason => diagnostics.has(reason));
  const status = ([
    ['conflict', 'conflicting_declarations'], ['failed', 'predicate_failed'], ['stale', 'stale_snapshot', 'stale_event'],
    ['missing', 'missing_source', 'missing_event'],
  ].find(([, ...labels]) => labels.some(label => diagnostics.has(label))) ?? ['pass'])[0];
  return { scope_id, check_id, status, reasons: ordered, evidence_ids: evidence.map(item => item.evidence_id).sort(compare) };
}

export function replayComplianceEvidence(document, observedAt, helpers) {
  const { evaluated, docHash } = validateComplianceRequest(document, observedAt, helpers);
  const mappingHash = digest(mapping, helpers);
  requireReplay(mappingHash === MAPPING_DIGEST);

  const { inventory, critical } = normalize(document, evaluated);
  const scopes = [...document.scope_ids].sort(compare);
  const frameworks = frameworkOrder.filter(item => document.frameworks.includes(item));
  const prior = [...(document.prior_receipts ?? [])].sort((a, b) =>
    compare(a.evidence_id + a.receipt_sha256, b.evidence_id + b.receipt_sha256));

  const selectedRows = mapping.filter(([framework]) => frameworks.includes(framework));
  const needed = [...new Set(selectedRows.flatMap(row => row[2]))].sort(compare);
  const sourceIndex = new Map();
  for (const item of inventory) {
    const key = item.scope_id + ':' + item.kind;
    const bucket = sourceIndex.get(key) ?? [];
    bucket.push(item);
    sourceIndex.set(key, bucket);
  }
  const findingIndex = new Map();
  for (const finding of critical) {
    const classifications = findingIndex.get(finding.evidence_id) ?? [];
    classifications.push(finding.classification);
    findingIndex.set(finding.evidence_id, classifications);
  }
  const checks = [];
  const controls = [];
  for (const scope_id of scopes) {
    const results = Object.fromEntries(needed.map(name => {
      const key = scope_id + ':' + programs[name][0];
      return [name, check(scope_id, name, sourceIndex.get(key) ?? [], findingIndex, evaluated, helpers.canonicalize)];
    }));
    checks.push(...Object.values(results));
    for (const [framework, control_id, required_checks] of selectedRows) {
      const blocking_checks = required_checks.filter(name => results[name].status !== 'pass');
      const supporting = new Set();
      for (const name of required_checks) for (const id of results[name].evidence_ids) supporting.add(id);
      controls.push({
        scope_id, framework, control_id, required_checks: [...required_checks], blocking_checks,
        evidence_ids: [...supporting].sort(compare), passed: blocking_checks.length === 0,
      });
    }
  }
  return { docHash, mappingHash, inventory, critical, scopes, frameworks, prior, checks, controls };
}
