import { bytes, compare, documentSchema, limits, plain } from './sbom-patch-prioritize-schema.mjs';

export function requireEvidence(value) {
  if (!value) throw new TypeError('Invalid software inventory or assessment');
}

const patterns = new Map();
export function conforms(value, schema, allowExtra = false) {
  if (schema.anyOf) return schema.anyOf.some(branch => conforms(value, branch));
  if (Object.hasOwn(schema, 'const')) return value === schema.const;
  if (schema.enum) return schema.enum.includes(value);
  if (schema.type === 'array') {
    if (!Array.isArray(value) || value.length < schema.minItems || value.length > schema.maxItems ||
      Object.keys(value).length !== value.length) return false;
    return Array.from(value).every(item => conforms(item, schema.items));
  }
  if (schema.type === 'object') {
    return plain(value) && (allowExtra || Object.keys(value).length === schema.required.length) &&
      schema.required.every(key => Object.hasOwn(value, key) && conforms(value[key], schema.properties[key]));
  }
  if (schema.type === 'integer') return Number.isSafeInteger(value) && value >= schema.minimum && value <= schema.maximum;
  if (schema.type === 'null') return value === null;
  if (schema.type === 'boolean') return typeof value === 'boolean';
  if (typeof value !== 'string' || value.length < schema.minLength || value.length > schema.maxLength) return false;
  if (!patterns.has(schema.pattern)) patterns.set(schema.pattern, new RegExp(schema.pattern, 'u'));
  return patterns.get(schema.pattern).test(value);
}

export function semver(a, b) {
  const left = a.split('.'), right = b.split('.');
  return Number(left[0]) - Number(right[0]) || Number(left[1]) - Number(right[1]) || Number(left[2]) - Number(right[2]);
}
export const contains = (range, version) => semver(version, range.minimum) >= 0 && semver(version, range.before) < 0;
export const by = (rows, key) => rows.toSorted((a, b) => compare(a[key], b[key]));
export const subject = (advisory, pkg) => advisory + '/' + pkg;
const keyMap = (rows, key) => {
  const result = new Map(rows.map(row => [key(row), row]));
  requireEvidence(result.size === rows.length);
  return result;
};
const index = (rows, key) => keyMap(rows, row => row[key]);
const noDuplicates = values => requireEvidence(new Set(values).size === values.length);
const ascending = range => requireEvidence(semver(range.minimum, range.before) < 0);

export function epoch(date) {
  const value = Date.parse(date);
  requireEvidence(new Date(value).toJSON()?.replace('.000Z', 'Z') === date);
  return value;
}

// Extend shortest paths in predecessor order to select canonical witnesses.
function layers(start, links) {
  const outgoing = new Map();
  for (const arc of links.toSorted((a, b) => compare(a.to, b.to))) {
    if (!outgoing.has(arc.from)) outgoing.set(arc.from, []);
    outgoing.get(arc.from).push(arc);
  }
  const paths = new Map([...start].sort(compare).map(id => [id, { distance: 0 }]));
  for (const [parent, { distance }] of paths) {
    for (const { to, edge_id } of outgoing.get(parent) ?? []) {
      if (paths.has(to)) continue;
      paths.set(to, { distance: distance + 1, parent, edge: edge_id });
    }
  }
  return paths;
}

function graphs(doc, packages) {
  noDuplicates(doc.roots);
  const roots = new Set(doc.roots);
  requireEvidence([...roots].every(ref => packages.get(ref)?.scope === 'runtime'));
  const runtimeEdges = doc.dependencies.filter(edge => edge.scope === 'runtime');
  requireEvidence(layers(roots, doc.dependencies).size === packages.size);
  const runtime = layers(roots, runtimeEdges);
  requireEvidence([...runtime.keys()].every(ref => packages.get(ref).scope === 'runtime'));

  const graph = doc.call_graph;
  const nodes = index(graph?.nodes ?? [], 'symbol_id');
  const entries = graph?.entries ?? [];
  const arcs = graph?.edges ?? [];
  noDuplicates(entries);
  const pairs = new Set(runtimeEdges.map(edge => subject(edge.from, edge.to)));
  keyMap(arcs, edge => subject(edge.from, edge.to));
  for (const node of nodes.values()) requireEvidence(packages.has(node.package_ref));
  for (const entry of entries) requireEvidence(roots.has(nodes.get(entry)?.package_ref));
  for (const arc of arcs) {
    const from = nodes.get(arc.from)?.package_ref, to = nodes.get(arc.to)?.package_ref;
    requireEvidence(from && to && (from === to || pairs.has(subject(from, to))));
  }
  const calls = layers(entries, arcs);
  requireEvidence([...calls.keys()].every(id => packages.get(nodes.get(id).package_ref).scope === 'runtime'));
  return { roots, runtime, calls, nodes };
}

function checkDeclarations(model, helpers) {
  const { doc, packages, advisories, bySubject, evaluated, nodes, domains, constraints } = model;
  const target = row => row.product_id === doc.target.product_id && row.build_id === doc.target.build_id;
  const observed = date => requireEvidence(date === null || epoch(date) <= evaluated);
  const used = new Set();
  for (const row of doc.occurrences) {
    const { advisory_id, package_ref, affected_ranges, fixed_versions, affected_targets, affected_symbols } = row;
    const installed = packages.get(package_ref);
    requireEvidence(installed && advisories.has(advisory_id));
    used.add(advisory_id);
    affected_ranges.forEach(ascending);
    if (affected_ranges.length === 2) requireEvidence(semver(affected_ranges[0].before, affected_ranges[1].minimum) < 0);
    requireEvidence(affected_ranges.some(range => contains(range, installed.version)));
    noDuplicates(fixed_versions);
    for (const version of fixed_versions) requireEvidence(domains.get(package_ref)?.some(row => row.version === version) &&
      !affected_ranges.some(range => contains(range, version)));
    noDuplicates((affected_targets ?? []).map(helpers.canonicalize));
    noDuplicates(affected_symbols ?? []);
    requireEvidence(!row.symbol_coverage_complete || (affected_symbols !== null && doc.call_graph !== null));
    for (const id of affected_symbols ?? []) requireEvidence(nodes.get(id)?.package_ref === package_ref);
  }
  for (const row of advisories.values()) {
    requireEvidence(used.has(row.advisory_id) && (row.exploitation !== 'confirmed' || row.aware_at !== null));
    for (const [key, value] of Object.entries(row)) if (key.endsWith('_at')) observed(value);
    const { aware_at, corrective_measure_available_at, early_warning_at, notification_at, final_report_at } = row;
    for (const [date, anchor] of [[early_warning_at, aware_at], [notification_at, aware_at], [final_report_at, corrective_measure_available_at]]) {
      requireEvidence(date === null || (anchor && date >= anchor));
    }
  }
  index(doc.vex_statements, 'statement_id');
  for (const row of doc.vex_statements) {
    requireEvidence(bySubject.has(subject(row.advisory_id, row.package_ref)) && target(row) &&
      packages.get(row.package_ref)?.version === row.installed_version &&
      (row.justification !== null) === (row.status === 'not_affected'));
    observed(row.issued_at);
  }
  index(doc.mitigations, 'mitigation_id');
  for (const row of doc.mitigations) {
    requireEvidence(model.occurrences.has(row.occurrence_id) && target(row) &&
      epoch(row.effective_at) < epoch(row.expires_at) && /[1-9a-f]/u.test(row.evidence_sha256));
    observed(row.effective_at);
  }
  let replacements = 0, introductions = 0, space = 1;
  for (const rows of domains.values()) {
    requireEvidence(rows.length <= 3);
    noDuplicates(rows.map(row => row.version));
    space *= 1 + rows.length;
  }
  for (const row of doc.candidates) {
    requireEvidence(packages.has(row.package_ref) && semver(row.version, packages.get(row.package_ref).version) > 0);
    index(row.range_replacements, 'edge_id');
    noDuplicates(row.introduces_advisories);
    for (const replacement of row.range_replacements) {
      ascending(replacement.range);
      requireEvidence(constraints.get(replacement.edge_id)?.from === row.package_ref);
    }
    requireEvidence(row.introduces_advisories.every(id => advisories.has(id)));
    replacements += row.range_replacements.length;
    introductions += row.introduces_advisories.length;
  }
  requireEvidence(domains.size <= 8 && replacements <= 48 && introductions <= 48 && space <= limits.assignments);
  return space;
}

export function readInventory(doc, helpers, allowExtra = false) {
  requireEvidence(conforms(doc, documentSchema, allowExtra));
  const canonical = helpers.canonicalize(doc);
  requireEvidence(bytes(canonical) <= limits.input);
  const packages = index(doc.packages, 'ref');
  const constraints = index([...doc.dependencies, ...doc.peers], 'edge_id');
  const occurrences = index(by(doc.occurrences, 'occurrence_id'), 'occurrence_id');
  const bySubject = keyMap([...occurrences.values()], row => subject(row.advisory_id, row.package_ref));
  const advisories = index(doc.advisories, 'advisory_id');
  const mitigations = index(doc.mitigations, 'occurrence_id');
  const allowed = new Set(doc.allowed_licenses);
  noDuplicates(doc.allowed_licenses);
  const { p0, p1, p2, p3 } = doc.sla_hours;
  requireEvidence(p0 <= p1 && p1 <= p2 && p2 <= p3);
  for (const pkg of packages.values()) requireEvidence(allowed.has(pkg.license));
  for (const edges of [doc.dependencies, doc.peers]) keyMap(edges, row => subject(row.from, row.to));
  for (const edge of constraints.values()) {
    ascending(edge.range);
    const destination = packages.get(edge.to);
    requireEvidence(edge.from !== edge.to && packages.has(edge.from) && destination && contains(edge.range, destination.version));
  }
  const candidates = doc.candidates.toSorted((a, b) => compare(a.package_ref, b.package_ref) ||
    semver(a.version, b.version) || compare(a.candidate_id, b.candidate_id));
  index(candidates, 'candidate_id');
  const domains = new Map();
  for (const row of candidates) {
    if (!domains.has(row.package_ref)) domains.set(row.package_ref, []);
    domains.get(row.package_ref).push(row);
  }
  const model = { doc, canonical, evaluated: epoch(doc.evaluated_at), packages, constraints, occurrences, bySubject, advisories, mitigations, allowed,
    candidates, domains, ...graphs(doc, packages) };
  return { ...model, space: checkDeclarations(model, helpers) };
}
