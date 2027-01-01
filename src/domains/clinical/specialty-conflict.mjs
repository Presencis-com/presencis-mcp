const KIND = 'clinical_specialty_conflict';
const SCHEMA = 'presencis-clinical-specialty-conflict-v1';
const INVALID_REQUEST = 'invalid_clinical_specialty_conflict_request';
const MAX_ABS_VALUE = 1_000_000_000;
const MAX_ABS_DIFFERENCE = 2 * MAX_ABS_VALUE;
const IDENTIFIER_PATTERN = '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$';
const SHA256_PATTERN = '^[a-f0-9]{64}$';
const NO_CONTROL_PATTERN = '^[^\\u0000-\\u001f\\u007f]+$';

function freezeTree(value) {
  if (value && ['object', 'function'].includes(typeof value) && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) freezeTree(child);
    Object.freeze(value);
  }
  return value;
}

export const HONESTY_BOUNDARY = 'NHS clinical-safety-aligned design (DCB0129/0160); decision-support evidence — does not replace licensed clinical judgement or constitute a CSO-approved clinical safety case. Tier B transparent clinician-reviewable mathematical consistency analysis over caller-supplied specialty constraints only. Presencis supplies no clinical guidelines, drug database, physiological thresholds or treatment rules. Global feasibility does not establish clinical safety, completeness, appropriateness or guideline compliance. Projected intervals describe individual reachable values. Arbitrary combinations of those values may be infeasible. The canonical witness is mathematical evidence only. Higher-order obstruction records joint infeasibility despite feasible individual plans and pairs. Minimum-cardinality relaxation options are mathematical candidates for qualified clinician and multidisciplinary team review. They are never prescribing orders, treatment recommendations or autonomous medical-device decisions. No result is authoritative or applied to a patient record. Clinician review is required. No PII or PHI permitted. Only the SHA-256 digest of the subject reference is returned. Predictable references may be guessed from their digests.';

export const G1_SAMPLE = freezeTree({
  "case_id":"G1",
  "parameters":[
    {"parameter_id":"A","unit":"u","domain_min":0,"domain_max":50},
    {"parameter_id":"B","unit":"u","domain_min":0,"domain_max":50}
  ],
  "interventions":[
    {"intervention_id":"I"},
    {"intervention_id":"R","dose_unit":"du","dose_domain_min":0,"dose_domain_max":9}
  ],
  "specialty_plans":[
    {
      "specialty_id":"Cardiology",
      "plan_id":"p1",
      "constraints":[
        {"constraint_id":"a","kind":"parameter_range","parameter_id":"A","min_value":10,"max_value":40},
        {"constraint_id":"b","kind":"conditional_requirement","if_intervention_id":"I","if_state":"absent","then_kind":"parameter_range","parameter_id":"A","max_value":20}
      ]
    },
    {
      "specialty_id":"Nephrology",
      "plan_id":"p2",
      "constraints":[
        {"constraint_id":"c","kind":"parameter_difference","lhs_parameter_id":"A","rhs_parameter_id":"B","min_diff":5,"max_diff":5},
        {"constraint_id":"d","kind":"conditional_requirement","if_intervention_id":"I","if_state":"active","then_kind":"parameter_range","parameter_id":"A","min_value":30}
      ]
    },
    {
      "specialty_id":"Oncology",
      "plan_id":"p3",
      "constraints":[
        {"constraint_id":"e","kind":"intervention_directive","intervention_id":"R","directive":"require","min_dose":2,"max_dose":8},
        {"constraint_id":"f","kind":"conditional_requirement","if_intervention_id":"I","if_state":"active","then_kind":"dose_range","intervention_id":"R","min_dose":4,"max_dose":6}
      ]
    }
  ]
});

export const G2_CAUGHT_SAMPLE = freezeTree({
  "case_id":"G2",
  "parameters":[
    {"parameter_id":"A","unit":"u","domain_min":0,"domain_max":30},
    {"parameter_id":"B","unit":"u","domain_min":0,"domain_max":30},
    {"parameter_id":"C","unit":"u","domain_min":0,"domain_max":30}
  ],
  "interventions":[],
  "specialty_plans":[
    {
      "specialty_id":"Cardiology",
      "plan_id":"p1",
      "guideline_citation":"C1",
      "constraints":[
        {"constraint_id":"a","kind":"parameter_difference","lhs_parameter_id":"A","rhs_parameter_id":"B","min_diff":10}
      ]
    },
    {
      "specialty_id":"Nephrology",
      "plan_id":"p2",
      "constraints":[
        {"constraint_id":"b","kind":"parameter_difference","lhs_parameter_id":"B","rhs_parameter_id":"C","min_diff":10,"guideline_citation":"N1"}
      ]
    },
    {
      "specialty_id":"Oncology",
      "plan_id":"p3",
      "guideline_citation":"O1",
      "constraints":[
        {"constraint_id":"c","kind":"parameter_difference","lhs_parameter_id":"C","rhs_parameter_id":"A","min_diff":10}
      ]
    }
  ]
});

const has = Object.hasOwn;
const compare = (a, b) => a === b ? 0 : a === null || (b !== null && a < b) ? -1 : 1;
const by = field => (a, b) => compare(a[field], b[field]);
const sortedUnique = values => [...new Set(values)].sort(compare);
const states = ['absent', 'active'];
const [REQUIRED, FORBIDDEN, OPTIONAL] = ['required_in_all_solutions', 'forbidden_in_all_solutions', 'optional_choice'];
const unitPattern = '^[A-Za-z0-9_-]{1,32}$';
const visiblePattern = '[^\\s\\p{White_Space}\\p{Z}\\p{C}\\p{Default_Ignorable_Code_Point}\\u2800]';
const string = pattern => ({ type: 'string', pattern });
const integer = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const array = (items, maxItems, minItems = 0) => ({ type: 'array', items, minItems, maxItems });
const record = (properties, required = Object.keys(properties)) => ({
  type: 'object', properties, required, additionalProperties: false,
});
const id = { ...string(IDENTIFIER_PATTERN), maxLength: 128 };
const unit = string(unitPattern);
const value = integer(-MAX_ABS_VALUE, MAX_ABS_VALUE);
const dose = integer(0, MAX_ABS_VALUE);
const difference = integer(-MAX_ABS_DIFFERENCE, MAX_ABS_DIFFERENCE);
const parameterTarget = { parameter_id: id };
const interventionTarget = { intervention_id: id };
const valueBounds = { min_value: value, max_value: value };
const doseBounds = { min_dose: dose, max_dose: dose };

function rowSchema(kind, required, optional = {}, needsBound = false) {
  return {
    ...record({
      constraint_id: id, kind: { const: kind },
      priority: { enum: ['mandatory', 'preferred'], default: 'mandatory' }, guideline_citation: id,
      ...required, ...optional,
    }, ['constraint_id', 'kind', ...Object.keys(required)]),
    ...(needsBound && { anyOf: Object.keys(optional).map(key => ({ required: [key] })) }),
  };
}

function conditional(then_kind, target, bounds) {
  return rowSchema('conditional_requirement', {
    if_intervention_id: id, if_state: { enum: states }, then_kind: { const: then_kind }, ...target,
  }, bounds, bounds !== undefined);
}

const constraintSchema = { oneOf: [
  rowSchema('parameter_range', parameterTarget, valueBounds, true),
  rowSchema('parameter_difference', { lhs_parameter_id: id, rhs_parameter_id: id },
    { min_diff: difference, max_diff: difference }, true),
  rowSchema('intervention_directive', { ...interventionTarget, directive: { const: 'require' } }, doseBounds),
  rowSchema('intervention_directive', { ...interventionTarget, directive: { const: 'forbid' } }),
  conditional('require_intervention', interventionTarget),
  conditional('forbid_intervention', interventionTarget),
  conditional('parameter_range', parameterTarget, valueBounds),
  conditional('dose_range', interventionTarget, doseBounds),
] };
const inputSchema = record({
  case_id: id,
  parameters: array(record({ ...parameterTarget, unit, domain_min: value, domain_max: value }), 8),
  interventions: array({ oneOf: [
    record(interventionTarget),
    record({ ...interventionTarget, dose_unit: unit, dose_domain_min: dose, dose_domain_max: dose }),
  ] }, 6),
  specialty_plans: array(record({
    specialty_id: id, plan_id: id, constraints: array(constraintSchema, 8, 1), guideline_citation: id,
  }, ['specialty_id', 'plan_id', 'constraints']), 8, 2),
  observed_parameters: {
    ...array(record({ ...parameterTarget, value: integer(Number.MIN_SAFE_INTEGER, Number.MAX_SAFE_INTEGER) }), 8), default: [],
  },
  ontology_snapshot_sha256: string(SHA256_PATTERN),
  subject_ref: { ...string(NO_CONTROL_PATTERN), minLength: 1, maxLength: 128, allOf: [{ pattern: visiblePattern }] },
  max_relaxation_size: { ...integer(1, 4), default: 3 },
}, ['case_id', 'parameters', 'interventions', 'specialty_plans']);

const matches = (value, pattern) => typeof value === 'string' && pattern.exec(value)?.[0] === value;
const idRE = new RegExp(IDENTIFIER_PATTERN, 'u');
const unitRE = new RegExp(unitPattern, 'u');
const lineRE = new RegExp(NO_CONTROL_PATTERN, 'u');
const visibleRE = new RegExp(visiblePattern, 'u');
const isId = value => matches(value, idRE);
const isUnit = value => matches(value, unitRE);
const isInt = (value, lo, hi) => Number.isSafeInteger(value) && value >= lo && value <= hi;
const list = (value, min, max) => Array.isArray(value) && value.length >= min && value.length <= max;
const same = (value, expected) => list(value, expected.length, expected.length) && expected.every((item, i) => value[i] === item);
const ascending = values => values.every((value, i) => i === 0 || values[i - 1] < value);
const bool = value => typeof value === 'boolean';
const within = (value, lo, hi) => value >= lo && value <= hi;
const contains = (intervals, value) => intervals.some(([lo, hi]) => within(value, lo, hi));

function shape(value, required, { isPlainObject }, optional = []) {
  return isPlainObject(value) && required.every(key => has(value, key)) &&
    Object.keys(value).every(key => required.includes(key) || optional.includes(key));
}

function lex(left, right, cmp = compare) {
  const length = Math.min(left.length, right.length);
  for (let i = 0; i < length; i++) {
    const order = cmp(left[i], right[i]);
    if (order !== 0) return order;
  }
  return left.length - right.length;
}

const INVALID_BINDING = 'Signed specialty conflict receipt cannot bind to an invalid request.';
const BINDING_MISMATCH = 'Signed specialty conflict receipt disagrees with the submitted request.';

function demand(valid) {
  if (!valid) throw new TypeError(INVALID_BINDING);
}

function inputShape(row, schema, helpers) {
  return shape(row, schema.required, helpers, Object.keys(schema.properties));
}

function readInterval(row, min, max, schema) {
  demand(has(row, min) || has(row, max));
  const { minimum, maximum } = schema;
  demand((!has(row, min) || isInt(row[min], minimum, maximum)) &&
    (!has(row, max) || isInt(row[max], minimum, maximum)) &&
    (!has(row, min) || !has(row, max) || row[min] <= row[max]));
}

function readInput(doc, helpers) {
  const { parameters, interventions, specialty_plans, observed_parameters } = inputSchema.properties;
  function readList(name, schema, field, validate, fallback) {
    const rows = has(doc, name) ? doc[name] : fallback;
    demand(list(rows, schema.minItems, schema.maxItems));
    const sorted = rows.map(validate).sort(by(field));
    demand(ascending(sorted.map(row => row[field])));
    return sorted;
  }
  demand(inputShape(doc, inputSchema, helpers) && isId(doc.case_id));
  demand(!has(doc, 'ontology_snapshot_sha256') || helpers.isLowerHex(doc.ontology_snapshot_sha256, 64));
  demand(!has(doc, 'subject_ref') ||
    (matches(doc.subject_ref, lineRE) && [...doc.subject_ref].length <= 128 && visibleRE.test(doc.subject_ref)));
  const { max_relaxation_size: limit = 3 } = doc;
  demand(isInt(limit, 1, 4));

  const params = readList('parameters', parameters, 'parameter_id', row => {
    demand(inputShape(row, parameters.items, helpers) && isId(row.parameter_id) && isUnit(row.unit));
    readInterval(row, 'domain_min', 'domain_max', value);
    return row;
  });
  const treatments = readList('interventions', interventions, 'intervention_id', row => {
    const [undosed, dosed] = interventions.items.oneOf;
    demand(shape(row, undosed.required, helpers) || shape(row, dosed.required, helpers));
    demand(isId(row.intervention_id));
    if (has(row, 'dose_unit')) {
      demand(isUnit(row.dose_unit));
      readInterval(row, 'dose_domain_min', 'dose_domain_max', dose);
    }
    return row;
  });
  const paramIndex = new Map(params.map((row, i) => [row.parameter_id, i + 1]));
  const treatmentIndex = new Map(treatments.map((row, i) => [row.intervention_id, i]));
  const observed = readList('observed_parameters', observed_parameters, 'parameter_id', row => {
    demand(inputShape(row, observed_parameters.items, helpers) && paramIndex.has(row.parameter_id) &&
      Number.isSafeInteger(row.value));
    return row;
  }, []);

  const rows = [];
  const plans = readList('specialty_plans', specialty_plans, 'specialty_id', plan => {
    demand(inputShape(plan, specialty_plans.items, helpers) && isId(plan.specialty_id) && isId(plan.plan_id) &&
      (!has(plan, 'guideline_citation') || isId(plan.guideline_citation)) && list(plan.constraints, 1, 8));
    const constraints = plan.constraints.map(row => {
      demand(helpers.isPlainObject(row));
      const tagged = constraintSchema.oneOf.find(({ properties }) => properties.kind.const === row.kind &&
        (!properties.directive || properties.directive.const === row.directive) &&
        (!properties.then_kind || properties.then_kind.const === row.then_kind));
      demand(tagged !== undefined && inputShape(row, tagged, helpers) && isId(row.constraint_id) &&
        (!has(row, 'priority') || ['mandatory', 'preferred'].includes(row.priority)) &&
        (!has(row, 'guideline_citation') || isId(row.guideline_citation)));
      const source = { priority: 'mandatory', ...row };
      const owner = { specialty_id: plan.specialty_id, constraint_id: row.constraint_id,
        guideline_citation: row.guideline_citation ?? plan.guideline_citation ?? null };
      rows.push({ ...owner, source, ...compileRow(row, params, treatments, paramIndex, treatmentIndex) });
      return source;
    }).sort(by('constraint_id'));
    return { ...plan, constraints };
  });
  rows.sort(by('constraint_id'));
  demand(rows.length <= 12 && ascending(rows.map(row => row.constraint_id)));
  const differences = [], local = [];
  let mandatory = 0;
  rows.forEach((row, i) => {
    row.bit = 1 << i;
    if (row.source.priority === 'mandatory') mandatory |= row.bit;
    (row.edges ? differences : local).push(row);
  });
  demand(differences.length <= 8);
  return { params, treatments, plans, observed, paramIndex, rows, differences, local, mandatory, limit };
}

function compileRow(row, params, treatments, paramIndex, treatmentIndex) {
  if (row.kind === 'parameter_difference') {
    const lhs = paramIndex.get(row.lhs_parameter_id), rhs = paramIndex.get(row.rhs_parameter_id);
    demand(lhs !== undefined && rhs !== undefined && lhs !== rhs && params[lhs - 1].unit === params[rhs - 1].unit);
    readInterval(row, 'min_diff', 'max_diff', difference);
    const edges = [];
    if (has(row, 'min_diff')) edges.push([lhs, rhs, -row.min_diff, 'min_diff']);
    if (has(row, 'max_diff')) edges.push([rhs, lhs, row.max_diff, 'max_diff']);
    return { edges };
  }

  const trigger = row.kind === 'conditional_requirement' ? treatmentIndex.get(row.if_intervention_id) : null;
  demand(trigger !== undefined && (trigger === null || states.includes(row.if_state)));
  const guard = { trigger, triggerState: row.if_state === 'active' };
  const tag = row.then_kind ?? row.kind;
  if (tag === 'parameter_range') {
    const index = paramIndex.get(row.parameter_id);
    demand(index !== undefined);
    readInterval(row, 'min_value', 'max_value', value);
    const { domain_min, domain_max } = params[index - 1];
    return { ...guard, parameter: index, interval: [row.min_value ?? domain_min, row.max_value ?? domain_max] };
  }

  const target = treatmentIndex.get(row.intervention_id);
  demand(target !== undefined);
  const active = tag !== 'forbid_intervention' && row.directive !== 'forbid';
  const { dose_unit, dose_domain_min, dose_domain_max } = treatments[target];
  const hasDose = has(row, 'min_dose') || has(row, 'max_dose');
  if (tag === 'dose_range' || hasDose) {
    demand(active && dose_unit !== undefined);
    readInterval(row, 'min_dose', 'max_dose', dose);
  }
  return { ...guard, target, active,
    ...(hasDose && { interval: [row.min_dose ?? dose_domain_min, row.max_dose ?? dose_domain_max] }) };
}

const maskOf = rows => rows.reduce((mask, row) => mask | row.bit, 0);
const idsOf = rows => rows.map(row => row.constraint_id);
const ownersOf = rows => sortedUnique(rows.map(row => row.specialty_id));

// The input rows are sorted by ID. Each subset preserves that order.
function subsets(rows) {
  const result = [[]];
  for (const row of rows) result.push(...result.map(members => [...members, row]));
  return result;
}

function* combinations(rows, size, start = 0, prefix = []) {
  if (size === 0) {
    yield prefix;
    return;
  }
  for (let i = start; i <= rows.length - size; i++) {
    yield* combinations(rows, size - 1, i + 1, [...prefix, rows[i]]);
  }
}

function minimumSets(rows, cap, accepts) {
  for (let size = 1; size <= cap; size++) {
    const matches = [];
    for (const members of combinations(rows, size)) if (accepts(members)) matches.push(members);
    if (matches.length) return { size, matches };
  }
  return { size: null, matches: [] };
}

function boundsFor(model) {
  return [[0, 0], ...model.params.map(row => [row.domain_min, row.domain_max])];
}

function closedDifferences(domains, rows) {
  const size = domains.length;
  let prev = new Float64Array(size * size), next = new Float64Array(size * size);
  // Domain edges already imply finite paths through the origin between every two vertices.
  for (let i = 0; i < size; i++) {
    for (let j = 0; j < size; j++) prev[i * size + j] = i === j ? 0 : domains[j][1] - domains[i][0];
  }
  for (const { edges } of rows) {
    for (const [from, to, weight] of edges) {
      const index = from * size + to;
      prev[index] = Math.min(prev[index], weight);
    }
  }
  // Each stage reads only the previous stage, including on inconsistent graphs.
  // Nine stages at most double the largest magnitude per stage, keeping sums exact.
  for (let k = 0; k < size; k++) {
    for (let i = 0; i < size; i++) {
      for (let j = 0; j < size; j++) {
        next[i * size + j] = Math.min(prev[i * size + j], prev[i * size + k] + prev[k * size + j]);
      }
    }
    [prev, next] = [next, prev];
  }
  for (let i = 0; i < size; i++) if (prev[i * size + i] < 0) return null;
  return prev;
}

function activeAt(branch, index, width) {
  return (branch & (1 << (width - index - 1))) !== 0;
}

function applies(row, branch, width) {
  return row.trigger === null || activeAt(branch, row.trigger, width) === row.triggerState;
}

function branchMasks(row, width) {
  const on = new Uint32Array(2), permits = new Uint32Array(2);
  for (let branch = 0; branch < 1 << width; branch++) {
    const word = branch >>> 5, bit = 1 << (branch & 31);
    const fires = applies(row, branch, width);
    if (fires) on[word] |= bit;
    if (!fires || row.active === undefined || activeAt(branch, row.target, width) === row.active) permits[word] |= bit;
  }
  return { row, on, permits };
}

function singleFits(row, dist, size, treatments) {
  if (!row.interval) return true;
  const [lo, hi] = row.interval;
  const { parameter: p } = row;
  if (p !== undefined) return lo <= hi && lo <= dist[p] && hi >= -dist[p * size];
  const { dose_domain_min, dose_domain_max } = treatments[row.target];
  return lo <= hi && lo <= dose_domain_max && hi >= dose_domain_min;
}

function pairFits(a, b, dist, size) {
  if (!a.interval || !b.interval) return true;
  const [loA, hiA] = a.interval, [loB, hiB] = b.interval;
  const { parameter: p } = a, { parameter: q } = b;
  if (p !== undefined && q !== undefined) {
    return hiA + dist[p * size + q] >= loB && hiB + dist[q * size + p] >= loA;
  }
  return p !== undefined || q !== undefined || a.target !== b.target || (hiA >= loB && hiB >= loA);
}

function feasibility(model) {
  const { differences, local, rows, treatments } = model;
  const width = treatments.length, domains = boundsFor(model), size = domains.length;
  const count = 1 << rows.length;
  const differenceBits = maskOf(differences);
  const matrices = new Array(count), masks = new Uint32Array(2 * count);
  const localSets = subsets(local.map((row, i) => ({ i, bit: row.bit })))
    .map(members => [maskOf(members), members.map(({ i }) => i)]);
  const branchRules = local.map(row => branchMasks(row, width));
  const validLo = 2 ** Math.min(32, 1 << width) - 1, validHi = width === 6 ? 0xffffffff : 0;
  for (const edgeRows of subsets(differences)) {
    const differenceMask = maskOf(edgeRows);
    const dist = closedDifferences(domains, edgeRows);
    matrices[differenceMask] = dist;
    if (dist === null) continue;

    const singles = branchRules.map(({ row, permits, on }) =>
      singleFits(row, dist, size, treatments) ? permits : permits.map((word, i) => word & ~on[i]));
    const pairs = branchRules.map((a, i) => branchRules.slice(0, i).map(b =>
      pairFits(a.row, b.row, dist, size) ? [validLo, validHi] :
        [~(a.on[0] & b.on[0]), ~(a.on[1] & b.on[1])]));

    // Intersect all selected singles and pairs directly (at most 184,320 word intersections).
    for (const [localMask, members] of localSets) {
      let lo = validLo, hi = validHi;
      for (const [index, i] of members.entries()) {
        lo &= singles[i][0];
        hi &= singles[i][1];
        for (let j = 0; j < index; j++) {
          const pair = pairs[i][members[j]];
          lo &= pair[0];
          hi &= pair[1];
        }
      }
      const offset = (differenceMask | localMask) * 2;
      masks[offset] = lo;
      masks[offset + 1] = hi;
    }
  }
  return {
    sat: mask => masks[2 * mask] !== 0 || masks[2 * mask + 1] !== 0,
    branch: (mask, branch) => (masks[2 * mask + (branch >>> 5)] & (1 << (branch & 31))) !== 0,
    distances: mask => matrices[mask & differenceBits],
  };
}

function union(intervals) {
  const merged = [];
  for (const [lo, hi] of intervals.sort((a, b) => a[0] - b[0] || a[1] - b[1])) {
    const last = merged.at(-1);
    if (last && lo <= last[1] + 1) last[1] = Math.max(last[1], hi);
    else merged.push([lo, hi]);
  }
  return merged;
}

function witnessHolds(witness, parameters, treatments, rows) {
  const values = [0, ...witness.parameters.map(row => row.value)];
  const interventions = witness.interventions;
  return parameters.every((row, i) => within(values[i + 1], row.domain_min, row.domain_max)) &&
    treatments.every((row, i) => {
      const { state, dose } = interventions[i];
      return state === 'active' && row.dose_unit !== undefined
        ? isInt(dose, row.dose_domain_min, row.dose_domain_max) : dose === null;
    }) &&
    rows.every(row => {
      if (row.edges) return row.edges.every(([from, to, weight]) => values[to] - values[from] <= weight);
      if (row.trigger !== null && (interventions[row.trigger].state === 'active') !== row.triggerState) return true;
      if (row.parameter !== undefined) return within(values[row.parameter], ...row.interval);
      const { state, dose } = interventions[row.target];
      return (state === 'active') === row.active && (!row.interval || within(dose, ...row.interval));
    });
}

function extendObservations(observed, bounds, dist) {
  const pinned = bounds.slice();
  for (const [i, value] of observed) {
    if (!within(value, ...bounds[i])) return false;
    pinned[i] = [value, value];
  }
  const size = pinned.length;
  return pinned.every(([lo], i) => pinned.every(([, hi], j) => lo <= hi + dist[j * size + i]));
}

function project(model, table, mask, observed = []) {
  const { params, treatments, rows } = model;
  const dist = table.distances(mask), width = treatments.length, size = params.length + 1;
  const retained = rows.filter(row => (row.bit & mask) !== 0);
  const restrictions = retained.filter(row => row.interval !== undefined);
  const values = params.map(() => []), doses = treatments.map(() => []);
  const activeCounts = treatments.map(() => 0);
  let witness, count = 0, joint = observed.length ? false : null;

  for (let branch = 0; branch < 1 << width; branch++) {
    if (!table.branch(mask, branch)) continue;
    count++;
    const bounds = boundsFor(model);
    const doseBounds = treatments.map(row => [row.dose_domain_min, row.dose_domain_max]);
    for (const row of restrictions) {
      if (!applies(row, branch, width)) continue;
      const target = row.parameter === undefined ? doseBounds[row.target] : bounds[row.parameter];
      target[0] = Math.max(target[0], row.interval[0]);
      target[1] = Math.min(target[1], row.interval[1]);
    }

    const projected = params.map((_, i) => {
      const p = i + 1;
      const lo = Math.max(...bounds.map(([min], j) => min - dist[p * size + j]));
      const hi = Math.min(...bounds.map(([, max], j) => max + dist[j * size + p]));
      return [lo || 0, hi || 0];
    });
    projected.forEach((interval, i) => values[i].push(interval));
    const active = treatments.map((row, i) => {
      const enabled = activeAt(branch, i, width);
      if (enabled) {
        activeCounts[i]++;
        if (row.dose_unit !== undefined) doses[i].push(doseBounds[i]);
      }
      return enabled;
    });
    if (witness === undefined) {
      witness = {
        parameters: params.map(({ parameter_id }, i) => ({ parameter_id, value: projected[i][0] })),
        interventions: treatments.map(({ intervention_id, dose_unit }, i) => ({
          intervention_id, state: active[i] ? 'active' : 'absent',
          dose: active[i] && dose_unit !== undefined ? doseBounds[i][0] : null,
        })),
      };
      demand(witnessHolds(witness, params, treatments, retained));
    }
    if (joint === false) joint = extendObservations(observed, bounds, dist);
  }
  demand(witness !== undefined);
  return { joint, corridor: {
    feasible_branch_count: count,
    parameters: params.map(({ parameter_id, unit }, i) => ({ parameter_id, unit, intervals: union(values[i]) })),
    interventions: treatments.map(({ intervention_id, dose_unit }, i) => ({
      intervention_id, dose_unit: dose_unit ?? null, dose_intervals: union(doses[i]),
      status: activeCounts[i] === count ? REQUIRED : activeCounts[i] === 0 ? FORBIDDEN : OPTIONAL,
    })),
    canonical_witness: witness,
  } };
}

const EDGE_FIELDS = ['from_parameter_id', 'to_parameter_id', 'specialty_id', 'constraint_id', 'bound', 'weight'];
const edgeOrder = (a, b) => lex(EDGE_FIELDS.map(field => a[field]), EDGE_FIELDS.map(field => b[field]));

function cycleWitness(model) {
  const { params, rows, mandatory } = model;
  const size = params.length + 1, names = [null, ...params.map(row => row.parameter_id)];
  const graph = names.map(() => []), opening = names.map(() => []), closing = names.map(() => []);
  const edge = (from, to, weight, bound, row) => ({
    from_parameter_id: names[from], to_parameter_id: names[to],
    specialty_id: row?.specialty_id ?? null, constraint_id: row?.constraint_id ?? null, bound, weight: weight || 0,
  });
  params.forEach(({ domain_min, domain_max }, i) => {
    opening[i + 1].push(edge(0, i + 1, domain_max, 'domain_max'));
    closing[i + 1].push(edge(i + 1, 0, -domain_min, 'domain_min'));
  });
  for (const row of rows) {
    if (!(mandatory & row.bit)) continue;
    if (row.edges) {
      for (const [from, to, weight, bound] of row.edges) graph[from].push([to, edge(from, to, weight, bound, row)]);
    } else if (row.source.kind === 'parameter_range') {
      const { parameter: p, source } = row;
      if (has(source, 'max_value')) opening[p].push(edge(0, p, source.max_value, 'max_value', row));
      if (has(source, 'min_value')) closing[p].push(edge(p, 0, -source.min_value, 'min_value', row));
    }
  }

  let free = null, anchored = null;
  function best(candidate, weight, current) {
    if (weight >= 0 || new Set(candidate.map(row => row.specialty_id).filter(id => id !== null)).size < 3) return current;
    const order = current === null ? -1 : candidate.length - current.length || lex(candidate, current, edgeOrder);
    return order < 0 ? candidate : current;
  }

  // Walk simple directed paths in the difference graph. A path can close through
  // the origin or directly at its smallest vertex, the canonical starting point.
  for (let start = 1; start < size; start++) {
    const path = [];
    function walk(here, seen, weight, smallest) {
      if (path.length && free === null) {
        for (const first of opening[start]) for (const last of closing[here]) {
          anchored = best([first, ...path, last], first.weight + weight + last.weight, anchored);
        }
      }
      for (const [next, step] of graph[here]) {
        const total = weight + step.weight;
        if (next === start && smallest === start && path.length >= 2) {
          free = best([...path, step], total, free);
        } else if ((seen & (1 << next)) === 0) {
          path.push(step);
          walk(next, seen | (1 << next), total, Math.min(smallest, next));
          path.pop();
        }
      }
    }
    walk(start, 1 << start, 0, start);
  }
  return free ?? anchored ?? [];
}

const CAUTIONS = ['zero_margin_corridor', 'observed_outside_corridor', 'preferred_constraint_relaxed'];
const singleton = intervals => intervals.length === 1 && intervals[0][0] === intervals[0][1];
const margins = corridor => ({
  zero_margin_parameter_ids: corridor.parameters.filter(row => singleton(row.intervals)).map(row => row.parameter_id),
  zero_margin_intervention_ids: corridor.interventions.filter(row => singleton(row.dose_intervals)).map(row => row.intervention_id),
});
const cautions = (zero, joint, dropped) => CAUTIONS.filter((_, i) => [zero, joint === false, dropped][i]);
const compareCore = (a, b) => ownersOf(a).length - ownersOf(b).length || a.length - b.length || lex(idsOf(a), idsOf(b));
const compareSets = (a, b) => b.length - a.length || lex(idsOf(a), idsOf(b));

function classify(planChecks, pairChecks) {
  if (planChecks.some(row => !row.satisfiable)) return 'self_contradictory_plan';
  if (pairChecks.some(row => !row.satisfiable)) return 'pairwise_contradiction';
  return 'higher_order_obstruction_h1';
}

function relaxationFields(size, count = 0, repairs = []) {
  return {
    relaxation_status: size === null ? 'none_within_limit' : size === 0 ? 'not_needed' : 'found',
    minimum_relaxation_size: size, minimal_relaxation_count: count,
    minimal_relaxations: repairs, minimal_relaxations_truncated: count > 8,
  };
}

function replyChecks(model, table) {
  const planRows = model.plans.map(plan => model.rows.filter(row => row.specialty_id === plan.specialty_id));
  const mandatoryMasks = planRows.map(rows => maskOf(rows) & model.mandatory);
  const plan_checks = model.plans.map(({ specialty_id, plan_id }, i) => {
    const owned = planRows[i], required = mandatoryMasks[i];
    return { specialty_id, plan_id, mandatory_constraint_ids: idsOf(owned.filter(row => row.bit & required)),
      preferred_constraint_ids: idsOf(owned.filter(row => !(row.bit & required))), satisfiable: table.sat(required) };
  });
  const pair_checks = [];
  for (const [i, a] of plan_checks.entries()) for (let j = i + 1; j < plan_checks.length; j++) {
    pair_checks.push({
      specialty_ids: [a.specialty_id, plan_checks[j].specialty_id],
      satisfiable: table.sat(mandatoryMasks[i] | mandatoryMasks[j]),
    });
  }
  return { plan_checks, pair_checks };
}

function replay(doc, canonicalBody, helpers) {
  const model = readInput(doc, helpers);
  const { params, treatments, plans, paramIndex, rows, mandatory, observed, differences, limit } = model;
  const table = feasibility(model);
  const { plan_checks, pair_checks } = replyChecks(model, table);
  const required = rows.filter(row => row.bit & mandatory), preferred = rows.filter(row => !(row.bit & mandatory));
  const { canonicalize, sha256Hex } = helpers;
  const common = {
    kind: KIND, schema: SCHEMA, doc_sha256: sha256Hex(canonicalBody),
    plan_set_sha256: sha256Hex(SCHEMA + '\n' + canonicalize({ parameters: params, interventions: treatments, specialty_plans: plans })),
    case_id: doc.case_id, ontology_snapshot_sha256: doc.ontology_snapshot_sha256 ?? null,
    subject_ref_sha256: has(doc, 'subject_ref') ? sha256Hex(doc.subject_ref) : null,
    parameter_count: params.length, intervention_count: treatments.length, specialty_count: plans.length,
    constraint_count: rows.length, mandatory_constraint_count: required.length, preferred_constraint_count: preferred.length,
    difference_constraint_count: differences.length, observed_parameter_count: observed.length, max_relaxation_size: limit,
    mandatory_satisfiable: table.sat(mandatory), plan_checks, pair_checks,
    authoritative: false, applied_to_record: false, clinician_review_required: true, honesty_boundary: HONESTY_BOUNDARY,
  };
  if (common.mandatory_satisfiable) {
    const selected = maskOf(subsets(preferred).sort(compareSets).find(set => table.sat(mandatory | maskOf(set))));
    const observations = observed.map(({ parameter_id, value }) => [paramIndex.get(parameter_id), value]);
    const { corridor, joint } = project(model, table, mandatory | selected, observations);
    const outside = observed.filter(({ parameter_id, value }) =>
      !contains(corridor.parameters[paramIndex.get(parameter_id) - 1].intervals, value)).map(row => row.parameter_id);
    const dropped = idsOf(preferred.filter(row => !(row.bit & selected)));
    const zero = margins(corridor);
    const caution_flags = cautions(Object.values(zero).some(ids => ids.length > 0), joint, dropped.length > 0);
    return { ...common, conflict_class: null, cohomology_h1_nonzero: false,
      mandatory_corridor: selected === 0 ? corridor : project(model, table, mandatory).corridor,
      corridor, preferred_relaxed_constraint_ids: dropped, outside_parameter_ids: outside,
      observations_jointly_feasible: joint, ...zero, caution_flags,
      verdict: caution_flags.length ? 'consistent_with_cautions' : 'consistent',
      conflict_core_count: 0, conflict_cores: [], conflict_cores_truncated: false, cocycle_witness: [], ...relaxationFields(0),
    };
  }

  const cores = subsets(required).filter(set => {
    const mask = maskOf(set);
    return !table.sat(mask) && set.every(row => table.sat(mask ^ row.bit));
  }).sort(compareCore);
  const { size, matches } = minimumSets(required, limit, set => table.sat(mandatory ^ maskOf(set)));
  const repairs = matches.slice(0, 8).map(set => ({
    relaxed_constraint_ids: idsOf(set), specialty_ids: ownersOf(set),
    restored_corridor: project(model, table, mandatory ^ maskOf(set)).corridor,
  }));
  const conflict_class = classify(plan_checks, pair_checks);
  const higher = conflict_class === 'higher_order_obstruction_h1';
  return { ...common, conflict_class, cohomology_h1_nonzero: higher,
    verdict: higher ? 'conflict_higher_order_h1' : 'conflict_pairwise',
    mandatory_corridor: null, corridor: null, preferred_relaxed_constraint_ids: null, outside_parameter_ids: [],
    observations_jointly_feasible: null, zero_margin_parameter_ids: [], zero_margin_intervention_ids: [], caution_flags: [],
    conflict_core_count: cores.length, conflict_cores_truncated: cores.length > 8,
    conflict_cores: cores.slice(0, 8).map(set => ({ constraints: set.map(({ specialty_id, constraint_id, guideline_citation }) =>
      ({ specialty_id, constraint_id, guideline_citation })) })),
    cocycle_witness: cycleWitness(model), ...relaxationFields(size, matches.length, repairs),
  };
}

const COUNT_RANGES = {
  parameter_count: [0, 8], intervention_count: [0, 6], specialty_count: [2, 8], constraint_count: [2, 12],
  mandatory_constraint_count: [0, 12], preferred_constraint_count: [0, 12], difference_constraint_count: [0, 8],
  observed_parameter_count: [0, 8], max_relaxation_size: [1, 4],
  conflict_core_count: [0, 924], minimal_relaxation_count: [0, 495],
};
const DETERMINISTIC_FIELDS = [
  'kind', 'schema', 'doc_sha256', 'plan_set_sha256', 'case_id', 'ontology_snapshot_sha256', 'subject_ref_sha256',
  ...Object.keys(COUNT_RANGES), 'mandatory_satisfiable', 'plan_checks', 'pair_checks', 'conflict_class', 'cohomology_h1_nonzero',
  'mandatory_corridor', 'corridor', 'preferred_relaxed_constraint_ids', 'outside_parameter_ids', 'observations_jointly_feasible',
  'zero_margin_parameter_ids', 'zero_margin_intervention_ids', 'conflict_cores', 'conflict_cores_truncated', 'cocycle_witness',
  'relaxation_status', 'minimum_relaxation_size', 'minimal_relaxations', 'minimal_relaxations_truncated',
  'caution_flags', 'verdict', 'authoritative', 'applied_to_record', 'clinician_review_required', 'honesty_boundary',
];
const RECEIPT_FIELDS = [...DETERMINISTIC_FIELDS, 'observed_at', 'attestation_tier', 'production_audit_eligible',
  'key_id', 'receipt_sha256', 'signatures'];
const MANAGED_TENANT = /^dev_[A-Za-z0-9_.-]{1,120}$/u;
const STANDALONE_TENANT = /^(?!dev_|pub[_:])[A-Za-z0-9_.-]{1,128}$/u;
const UTC_TIME = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]+)?Z$/u;

const receiptShape = (receipt, helpers) => shape(receipt, RECEIPT_FIELDS, helpers, ['tenant_id']);

function bind(document, canonicalBody, helpers) {
  const { canonicalize, parseJsonStrict, maxBodyBytes } = helpers;
  let expected;
  try {
    demand(typeof canonicalBody === 'string' && Buffer.byteLength(canonicalBody, 'utf8') <= maxBodyBytes &&
      canonicalize(document) === canonicalBody);
    expected = canonicalize(replay(parseJsonStrict(canonicalBody, { exactNumbers: true }), canonicalBody, helpers));
  } catch {
    return () => INVALID_BINDING;
  }
  return receipt => {
    try {
      if (receiptShape(receipt, helpers)) {
        const actual = Object.fromEntries(DETERMINISTIC_FIELDS.map(key => [key, receipt[key]]));
        if (canonicalize(actual) === expected) return null;
      }
    } catch {
      // Keep caller content and malformed receipt members out of binding errors.
    }
    return BINDING_MISMATCH;
  };
}

function validUtc(value) {
  const match = typeof value === 'string' ? UTC_TIME.exec(value) : null;
  if (!match || match[0] !== value) return false;
  const [year, month, day] = match.slice(1).map(Number);
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  return year > 0 && date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
}

function receiptHeader(receipt, helpers) {
  if (!receiptShape(receipt, helpers)) return false;
  const { isLowerHex } = helpers;
  const { attestation_tier: tier, signatures } = receipt;
  const keyed = ['sandbox_key', 'test_billing_sandbox', 'licensed_tier1'].includes(tier);
  const digest = value => isLowerHex(value, 64);
  return receipt.kind === KIND && receipt.schema === SCHEMA && isId(receipt.case_id) &&
    receipt.honesty_boundary === HONESTY_BOUNDARY && receipt.authoritative === false &&
    receipt.applied_to_record === false && receipt.clinician_review_required === true &&
    ((tier === 'public_sandbox' && !has(receipt, 'tenant_id')) ||
      (keyed && matches(receipt.tenant_id, MANAGED_TENANT)) ||
      (tier === 'licensed_tier1' && matches(receipt.tenant_id, STANDALONE_TENANT))) &&
    receipt.production_audit_eligible === (tier === 'licensed_tier1') && validUtc(receipt.observed_at) &&
    [receipt.doc_sha256, receipt.plan_set_sha256, receipt.key_id, receipt.receipt_sha256].every(digest) &&
    [receipt.ontology_snapshot_sha256, receipt.subject_ref_sha256].every(value => value === null || digest(value)) &&
    shape(signatures, ['ed25519', 'ml_dsa_65'], helpers) &&
    isLowerHex(signatures.ed25519, 128) && isLowerHex(signatures.ml_dsa_65, 6618);
}

const inRange = (value, schema) => isInt(value, schema.minimum, schema.maximum);
const intervalNumbers = (intervals, schema) => list(intervals, 0, 13) &&
  intervals.every(pair => list(pair, 2, 2) && pair.every(n => inRange(n, schema)));

function corridorNumbers(corridor) {
  const { parameters, interventions, canonical_witness: witness } = corridor;
  return isInt(corridor.feasible_branch_count, 1, 64) &&
    list(parameters, 0, 8) && parameters.every(row => intervalNumbers(row?.intervals, value)) &&
    list(interventions, 0, 6) && interventions.every(row => intervalNumbers(row?.dose_intervals, dose)) &&
    list(witness?.parameters, 0, 8) && witness.parameters.every(row => inRange(row?.value, value)) &&
    list(witness?.interventions, 0, 6) && witness.interventions.every(row => row?.dose === null || inRange(row?.dose, dose));
}

function receiptIntegers(receipt) {
  return Object.entries(COUNT_RANGES).every(([field, range]) => isInt(receipt[field], ...range)) &&
    (receipt.minimum_relaxation_size === null || isInt(receipt.minimum_relaxation_size, 0, 4)) &&
    [receipt.corridor, receipt.mandatory_corridor].every(item => item === null || (item && corridorNumbers(item))) &&
    list(receipt.cocycle_witness, 0, 9) && receipt.cocycle_witness.every(edge => inRange(edge?.weight, difference)) &&
    list(receipt.minimal_relaxations, 0, 8) &&
    receipt.minimal_relaxations.every(row => row?.restored_corridor && corridorNumbers(row.restored_corridor));
}

const orderedIds = (rows, max = 12) => list(rows, 0, max) && rows.every(isId) && ascending(rows);

function validateChecks(receipt, helpers) {
  const plans = receipt.plan_checks, pairs = receipt.pair_checks, size = receipt.specialty_count;
  if (!isInt(size, 2, 8) || !list(plans, size, size) ||
      !list(pairs, size * (size - 1) / 2, size * (size - 1) / 2)) return null;
  const required = new Map(), preferred = new Set();
  for (const plan of plans) {
    if (!shape(plan, ['specialty_id', 'plan_id', 'mandatory_constraint_ids', 'preferred_constraint_ids', 'satisfiable'], helpers)) return null;
    const { specialty_id, plan_id, mandatory_constraint_ids: must, preferred_constraint_ids: want, satisfiable } = plan;
    if (!isId(specialty_id) || !isId(plan_id) || !orderedIds(must, 8) || !orderedIds(want, 8) ||
        !within(must.length + want.length, 1, 8) || !bool(satisfiable) || (must.length === 0 && !satisfiable)) return null;
    for (const id of must) {
      if (required.has(id) || preferred.has(id)) return null;
      required.set(id, specialty_id);
    }
    for (const id of want) {
      if (required.has(id) || preferred.has(id)) return null;
      preferred.add(id);
    }
  }

  if (!ascending(plans.map(row => row.specialty_id)) ||
      required.size !== receipt.mandatory_constraint_count || preferred.size !== receipt.preferred_constraint_count) return null;
  let index = 0;
  for (const [i, a] of plans.entries()) for (let j = i + 1; j < plans.length; j++) {
    const pair = pairs[index++], b = plans[j];
    if (!shape(pair, ['specialty_ids', 'satisfiable'], helpers) ||
        !same(pair.specialty_ids, [a.specialty_id, b.specialty_id]) || !bool(pair.satisfiable) ||
        (pair.satisfiable && (!a.satisfiable || !b.satisfiable)) ||
        (a.mandatory_constraint_ids.length === 0 && pair.satisfiable !== b.satisfiable) ||
        (b.mandatory_constraint_ids.length === 0 && pair.satisfiable !== a.satisfiable)) return null;
  }
  return { required, preferred };
}

function validIntervals(intervals, min, max, schema) {
  return list(intervals, min, max) && intervalNumbers(intervals, schema) &&
    intervals.every(([lo, hi], i) => lo <= hi && (i === 0 || lo > intervals[i - 1][1] + 1));
}

function validCorridor(corridor, receipt, helpers) {
  if (!shape(corridor, ['feasible_branch_count', 'parameters', 'interventions', 'canonical_witness'], helpers)) return false;
  const { feasible_branch_count: count, parameters, interventions, canonical_witness: witness } = corridor;
  const { parameter_count: p, intervention_count: n } = receipt;
  if (!isInt(n, 0, 6) || !isInt(p, 0, 8) || !isInt(count, 1, 2 ** n) ||
      !list(parameters, p, p) || !list(interventions, n, n) || !shape(witness, ['parameters', 'interventions'], helpers) ||
      !list(witness.parameters, p, p) || !list(witness.interventions, n, n)) return false;

  for (const [i, projection] of parameters.entries()) {
    const point = witness.parameters[i];
    if (!shape(projection, ['parameter_id', 'unit', 'intervals'], helpers) || !shape(point, ['parameter_id', 'value'], helpers)) return false;
    const { parameter_id, unit, intervals } = projection;
    if (!isId(parameter_id) || !isUnit(unit) || point.parameter_id !== parameter_id ||
        !validIntervals(intervals, 1, count, value) || !inRange(point.value, value) || !contains(intervals, point.value) ||
        (intervals.length === count && !intervals.some(([lo]) => lo === point.value))) return false;
  }
  const optionalTotal = interventions.filter(row => row?.status === OPTIONAL).length;
  const bits = [];
  for (const [i, projection] of interventions.entries()) {
    const point = witness.interventions[i];
    if (!shape(projection, ['intervention_id', 'status', 'dose_unit', 'dose_intervals'], helpers) ||
        !shape(point, ['intervention_id', 'state', 'dose'], helpers)) return false;
    const { intervention_id, status, dose_unit, dose_intervals } = projection;
    const { state, dose: amount } = point;
    if (!isId(intervention_id) || point.intervention_id !== intervention_id || !states.includes(state) ||
        ![REQUIRED, FORBIDDEN, OPTIONAL].includes(status) || (dose_unit !== null && !isUnit(dose_unit)) ||
        (status === REQUIRED && state !== 'active') || (status === FORBIDDEN && state !== 'absent')) return false;

    const available = dose_unit !== null && status !== FORBIDDEN;
    const activeBranches = status === OPTIONAL ? Math.min(count - 1, 2 ** (optionalTotal - 1)) : count;
    if (!validIntervals(dose_intervals, Number(available), available ? activeBranches : 0, dose)) return false;
    if (state === 'active' && dose_unit !== null) {
      if (!inRange(amount, dose) || !contains(dose_intervals, amount) ||
          (dose_intervals.length === activeBranches && !dose_intervals.some(([lo]) => lo === amount))) return false;
    } else if (amount !== null) return false;

    if (status === OPTIONAL) {
      if (count < 2 || (bits.length === 0 && state !== 'absent')) return false;
      bits.push(Number(state === 'active'));
    }
  }
  const rank = bits.reduce((acc, bit) => (acc << 1) | bit, 0);
  const total = 2 ** optionalTotal;
  return rank + count <= total &&
    ascending(parameters.map(row => row.parameter_id)) &&
    ascending(interventions.map(row => row.intervention_id));
}

function matchingDeclarations(a, b) {
  return a.parameters.every((row, i) => row.parameter_id === b.parameters[i].parameter_id && row.unit === b.parameters[i].unit) &&
    a.interventions.every((row, i) => row.intervention_id === b.interventions[i].intervention_id &&
      row.dose_unit === b.interventions[i].dose_unit);
}

const intervalSubset = (small, large) => small.every(([lo, hi]) => large.some(([min, max]) => min <= lo && hi <= max));

function corridorSubset(selected, mandatory) {
  if (!matchingDeclarations(selected, mandatory) || selected.feasible_branch_count > mandatory.feasible_branch_count) return false;
  if (!selected.parameters.every((row, i) => intervalSubset(row.intervals, mandatory.parameters[i].intervals)) ||
      !selected.interventions.every((row, i) => {
        const original = mandatory.interventions[i];
        const sameBranches = selected.feasible_branch_count === mandatory.feasible_branch_count;
        return (row.status === original.status || (!sameBranches && original.status === OPTIONAL)) &&
          intervalSubset(row.dose_intervals, original.dose_intervals);
      })) return false;
  const a = selected.canonical_witness, b = mandatory.canonical_witness;
  const branch = witness => witness.interventions.map(row => states.indexOf(row.state));
  const order = lex(branch(a), branch(b));
  if (order < 0 || (order !== 0 && selected.feasible_branch_count === mandatory.feasible_branch_count)) return false;
  return order > 0 || (a.parameters.every((row, i) => row.value >= b.parameters[i].value) &&
    a.interventions.every((row, i) => row.dose === null || row.dose >= b.interventions[i].dose));
}

function emptyFields(receipt, fields) {
  return fields.every(field => same(receipt[field], []));
}

function validSuccess(receipt, preferred, helpers) {
  const { corridor, mandatory_corridor: mandatory, preferred_relaxed_constraint_ids: dropped,
    observations_jointly_feasible: joint, observed_parameter_count: observed, outside_parameter_ids: outside } = receipt;
  if (receipt.plan_checks.some(row => !row.satisfiable) || receipt.pair_checks.some(row => !row.satisfiable) ||
      receipt.conflict_class !== null || receipt.cohomology_h1_nonzero !== false || receipt.conflict_core_count !== 0 ||
      receipt.conflict_cores_truncated !== false || !emptyFields(receipt, ['conflict_cores', 'cocycle_witness', 'minimal_relaxations']) ||
      receipt.relaxation_status !== 'not_needed' || receipt.minimum_relaxation_size !== 0 ||
      receipt.minimal_relaxation_count !== 0 || receipt.minimal_relaxations_truncated !== false ||
      !validCorridor(corridor, receipt, helpers) || !validCorridor(mandatory, receipt, helpers) ||
      !corridorSubset(corridor, mandatory) || !orderedIds(dropped) || !dropped.every(id => preferred.has(id))) return false;
  if (receipt.mandatory_constraint_count === 0 &&
      (mandatory.feasible_branch_count !== 2 ** receipt.intervention_count ||
        mandatory.parameters.some(row => row.intervals.length !== 1) ||
        mandatory.interventions.some(row => row.dose_unit !== null && row.dose_intervals.length !== 1))) return false;
  if (dropped.length === preferred.size && helpers.canonicalize(corridor) !== helpers.canonicalize(mandatory)) return false;

  const params = new Set(corridor.parameters.map(row => row.parameter_id));
  if (!orderedIds(outside, observed) || !outside.every(id => params.has(id)) ||
      (observed === 0 ? joint !== null : !bool(joint)) || (outside.length > 0 && joint !== false)) return false;
  if (observed === 1 && outside.length === 0 && joint !== true) return false;
  const zero = margins(corridor);
  if (!Object.entries(zero).every(([field, ids]) => same(receipt[field], ids))) return false;
  const flags = cautions(Object.values(zero).some(ids => ids.length > 0), joint, dropped.length > 0);
  return same(receipt.caution_flags, flags) && receipt.verdict === (flags.length ? 'consistent_with_cautions' : 'consistent');
}

function choose(n, k) {
  let count = 1;
  for (let i = 1; i <= k; i++) count = count * (n - i + 1) / i;
  return count;
}

function validCores(receipt, required, helpers) {
  const { conflict_core_count: count, conflict_cores_truncated: truncated, conflict_cores: cores } = receipt;
  if (!isInt(count, 1, choose(required.size, Math.floor(required.size / 2))) ||
      truncated !== (count > 8) || !list(cores, Math.min(count, 8), Math.min(count, 8))) return false;
  const citations = new Map();
  for (const [i, core] of cores.entries()) {
    if (!shape(core, ['constraints'], helpers) || !list(core.constraints, 1, required.size)) return false;
    for (const row of core.constraints) {
      if (!shape(row, ['constraint_id', 'specialty_id', 'guideline_citation'], helpers) ||
          !required.has(row.constraint_id) || required.get(row.constraint_id) !== row.specialty_id ||
          (row.guideline_citation !== null && !isId(row.guideline_citation)) ||
          (citations.has(row.constraint_id) && citations.get(row.constraint_id) !== row.guideline_citation)) return false;
      citations.set(row.constraint_id, row.guideline_citation);
    }
    const ids = idsOf(core.constraints);
    if (!ascending(ids) || (i > 0 && compareCore(cores[i - 1].constraints, core.constraints) >= 0) ||
        cores.slice(0, i).some(other => {
          const prior = idsOf(other.constraints);
          return prior.every(id => ids.includes(id)) || ids.every(id => prior.includes(id));
        })) return false;
  }
  const leadingSpecialtyCount = ownersOf(cores[0].constraints).length;
  if ((receipt.conflict_class === 'self_contradictory_plan' && leadingSpecialtyCount !== 1) ||
      (receipt.conflict_class === 'pairwise_contradiction' && leadingSpecialtyCount !== 2)) return false;

  // All cores with fewer specialties than the last published core were disclosed.
  const maxPublishedSpec = ownersOf(cores.at(-1).constraints).length;
  const agrees = (ids, satisfiable) => {
    const containsCore = cores.some(core => core.constraints.every(row => ids.includes(row.specialty_id)));
    return satisfiable ? !containsCore : containsCore || (truncated && maxPublishedSpec <= ids.length);
  };
  return receipt.plan_checks.every(row => agrees([row.specialty_id], row.satisfiable)) &&
    receipt.pair_checks.every(row => agrees(row.specialty_ids, row.satisfiable));
}

function validCycle(receipt, required, helpers) {
  const cycle = receipt.cocycle_witness;
  if (same(cycle, [])) return true;
  if (!list(cycle, 3, 9) || !cycle.every(row => shape(row, EDGE_FIELDS, helpers))) return false;
  const vertices = cycle.map(row => row.from_parameter_id), ids = new Set(), owners = new Set();
  const origin = vertices.includes(null);
  if (new Set(vertices).size !== cycle.length || cycle.length - Number(origin) > receipt.parameter_count ||
      vertices.some(vertex => vertex !== null && (!isId(vertex) || compare(vertex, vertices[0]) < 0)) ||
      (origin && vertices[0] !== null)) return false;

  let sum = 0, differenceEdges = 0;
  for (const [i, edge] of cycle.entries()) {
    const { from_parameter_id: from, to_parameter_id: to, specialty_id, constraint_id, bound, weight } = edge;
    if (to !== vertices[(i + 1) % cycle.length] || !inRange(weight, difference)) return false;
    switch (bound) {
      case 'min_diff':
      case 'max_diff':
        if (from === null || to === null) return false;
        differenceEdges++;
        break;
      case 'min_value':
      case 'domain_min':
        if (from === null || to !== null || !inRange(weight, value)) return false;
        break;
      case 'max_value':
      case 'domain_max':
        if (from !== null || to === null || !inRange(weight, value)) return false;
        break;
      default:
        return false;
    }
    if (bound === 'domain_min' || bound === 'domain_max') {
      if (specialty_id !== null || constraint_id !== null) return false;
    } else {
      if (!required.has(constraint_id) || required.get(constraint_id) !== specialty_id || ids.has(constraint_id)) return false;
      ids.add(constraint_id);
      owners.add(specialty_id);
    }
    sum += weight;
  }
  return owners.size >= 3 && differenceEdges <= receipt.difference_constraint_count && sum < 0 &&
    (receipt.conflict_cores_truncated || receipt.conflict_cores.some(core => idsOf(core.constraints).every(id => ids.has(id))));
}

function cycleMatchesCorridor(cycle, corridor, relaxed) {
  const parameters = new Map(corridor.parameters.map(row => [row.parameter_id, row]));
  const values = new Map(corridor.canonical_witness.parameters.map(row => [row.parameter_id, row.value]));
  values.set(null, 0);
  return cycle.every(({ from_parameter_id: from, to_parameter_id: to, constraint_id, weight }) => {
    const source = parameters.get(from), target = parameters.get(to);
    if ((from !== null && !source) || (to !== null && !target) ||
        (source && target && source.unit !== target.unit)) return false;
    if (constraint_id !== null && relaxed.includes(constraint_id)) return true;
    if (values.get(to) - values.get(from) > weight) return false;
    if (from === null) return target.intervals.every(([, hi]) => hi <= weight);
    if (to === null) return source.intervals.every(([lo]) => lo >= -weight);
    return target.intervals[0][0] - source.intervals[0][0] <= weight &&
      target.intervals.at(-1)[1] - source.intervals.at(-1)[1] <= weight;
  });
}

function validRemainingCores(receipt, required, mandatory, satisfiable) {
  const { conflict_core_count: count, conflict_cores: cores, minimal_relaxations: repairs } = receipt;
  const idToBit = new Map(mandatory.map((id, i) => [id, 1 << i]));
  const maskOf = ids => ids.reduce((mask, id) => mask | idToBit.get(id), 0);
  const satMasks = satisfiable.map(maskOf);
  const pubMasks = cores.map(core => maskOf(idsOf(core.constraints)));
  const repairMasks = repairs.map(repair => maskOf(repair.relaxed_constraint_ids));
  const members = mandatory.map(constraint_id => ({ constraint_id, specialty_id: required.get(constraint_id) }));
  const lastCore = cores.at(-1).constraints;
  const subset = (a, b) => (a & ~b) === 0;
  let remaining = 0;
  for (let mask = 1; mask < (1 << mandatory.length); mask++) {
    if (satMasks.some(sat => subset(mask, sat)) ||
        pubMasks.some(pub => subset(mask, pub) || subset(pub, mask)) ||
        repairMasks.some(repair => (mask & repair) === 0)) continue;
    const candidate = members.filter((_, i) => (mask & (1 << i)) !== 0);
    if (compareCore(lastCore, candidate) < 0) remaining++;
  }
  return count <= cores.length + remaining;
}

function validRepairs(receipt, required, helpers) {
  const { minimum_relaxation_size: size, max_relaxation_size: limit, minimal_relaxation_count: count,
    minimal_relaxations: repairs, minimal_relaxations_truncated: truncated } = receipt;
  const cores = receipt.conflict_cores.map(core => idsOf(core.constraints));
  const hits = (set, groups) => groups.every(ids => ids.some(id => set.includes(id)));
  const cycle = receipt.cocycle_witness.map(row => row.constraint_id).filter(id => id !== null);
  const mandatory = [...required.keys()].sort(compare);
  const planMap = new Map(receipt.plan_checks.map(row => [row.specialty_id, row.mandatory_constraint_ids]));
  const groups = satisfiable => [
    ...receipt.plan_checks.filter(row => row.satisfiable === satisfiable).map(row => row.mandatory_constraint_ids),
    ...receipt.pair_checks.filter(row => row.satisfiable === satisfiable).map(row => row.specialty_ids.flatMap(id => planMap.get(id))),
  ];
  const failedGroups = groups(false), satisfiable = groups(true);
  const complements = [mandatory, ...satisfiable.map(kept => mandatory.filter(id => !kept.includes(id)))];
  const knownUpperBound = Math.min(...complements.map(ids => ids.length));

  if (receipt.relaxation_status === 'none_within_limit') {
    if (knownUpperBound <= limit || size !== null || count !== 0 || truncated !== false || !same(repairs, [])) return false;
  } else {
    if (receipt.relaxation_status !== 'found' || !isInt(size, 1, limit) || size > knownUpperBound ||
        !isInt(count, 1, choose(required.size, size)) || truncated !== (count > 8) ||
        !list(repairs, Math.min(count, 8), Math.min(count, 8))) return false;
    const repairWitnesses = new Set();
    for (const [i, repair] of repairs.entries()) {
      if (!shape(repair, ['relaxed_constraint_ids', 'specialty_ids', 'restored_corridor'], helpers)) return false;
      const { relaxed_constraint_ids: ids, specialty_ids, restored_corridor: corridor } = repair;
      if (!orderedIds(ids, size) || ids.length !== size || !ids.every(id => required.has(id)) ||
          !same(specialty_ids, sortedUnique(ids.map(id => required.get(id)))) ||
          (i > 0 && lex(repairs[i - 1].relaxed_constraint_ids, ids) >= 0) ||
          !hits(ids, cores) || !hits(ids, failedGroups) || (cycle.length > 0 && !hits(ids, [cycle])) ||
          !validCorridor(corridor, receipt, helpers) ||
          (i > 0 && !matchingDeclarations(corridor, repairs[0].restored_corridor)) ||
          !cycleMatchesCorridor(receipt.cocycle_witness, corridor, ids)) return false;
      const witnessKey = helpers.canonicalize(corridor.canonical_witness);
      if (repairWitnesses.has(witnessKey)) return false;
      repairWitnesses.add(witnessKey);
    }
    if (size === knownUpperBound) {
      const known = new Set(complements.filter(ids => ids.length === size).map(ids => ids.join(',')));
      const published = new Set(repairs.map(row => row.relaxed_constraint_ids.join(',')));
      if (count < known.size || (!truncated && [...known].some(key => !published.has(key)))) return false;
    }
  }

  if (!receipt.conflict_cores_truncated) {
    const { size: minimum, matches } = minimumSets(mandatory, limit, set => hits(set, cores));
    const expected = relaxationFields(minimum, matches.length);
    return receipt.relaxation_status === expected.relaxation_status && size === minimum &&
      count === expected.minimal_relaxation_count && truncated === expected.minimal_relaxations_truncated &&
      matches.slice(0, 8).every((ids, i) => same(repairs[i].relaxed_constraint_ids, ids));
  }
  return validRemainingCores(receipt, required, mandatory, satisfiable);
}

function receiptDecision(receipt, helpers) {
  if (!bool(receipt.mandatory_satisfiable) ||
      !isInt(receipt.max_relaxation_size, 1, 4) ||
      !isInt(receipt.mandatory_constraint_count, 0, 12) ||
      receipt.mandatory_constraint_count + receipt.preferred_constraint_count !== receipt.constraint_count ||
      receipt.difference_constraint_count > receipt.constraint_count ||
      (receipt.difference_constraint_count > 0 && receipt.parameter_count < 2) ||
      receipt.observed_parameter_count > receipt.parameter_count ||
      (receipt.parameter_count === 0 && receipt.intervention_count === 0)) return false;
  const declared = validateChecks(receipt, helpers);
  if (!declared) return false;
  if (receipt.mandatory_satisfiable) return validSuccess(receipt, declared.preferred, helpers);

  const { required } = declared;
  const expectedClass = classify(receipt.plan_checks, receipt.pair_checks);
  const higher = expectedClass === 'higher_order_obstruction_h1';
  return receipt.corridor === null && receipt.mandatory_corridor === null && receipt.preferred_relaxed_constraint_ids === null &&
    receipt.observations_jointly_feasible === null &&
    emptyFields(receipt, ['outside_parameter_ids', 'zero_margin_parameter_ids', 'zero_margin_intervention_ids', 'caution_flags']) &&
    receipt.conflict_class === expectedClass && receipt.cohomology_h1_nonzero === higher &&
    receipt.verdict === (higher ? 'conflict_higher_order_h1' : 'conflict_pairwise') &&
    validCores(receipt, required, helpers) && validCycle(receipt, required, helpers) && validRepairs(receipt, required, helpers);
}

const domain = 'Clinical & Healthcare Safety';
const scopeNote = 'Check consistency of caller-supplied specialty constraints. Exact interval unions describe individually reachable values. Clinician review is required.';
export default freezeTree({
  type: 'stateless', api: KIND, units: 3,
  catalog: {
    name: 'Cross-Specialty Clinical Conflict Solver', domain, note: scopeNote,
    limit: '8 plans, 12 constraints, 8 differences, 8 parameters, 6 interventions, 524,288 UTF-8 bytes',
  },
  release: { keywords: ['clinical', 'specialty-conflict', 'cohomology', 'multi-specialty'], scopeNote, capabilityDomain: domain },
  operations: [{
    path: '/v1/clinical/specialty-conflict', kind: KIND, schema: SCHEMA,
    method: 'solveSpecialtyConflicts', tool: 'solve_specialty_conflicts', command: 'solve-specialty-conflicts',
    label: 'Cross-specialty constraint consistency',
    parse: { exactNumbers: true, exactIntCode: INVALID_REQUEST, responseExactNumbers: true },
    echoes: ['case_id'], optionalEchoes: ['ontology_snapshot_sha256', 'max_relaxation_size'], openObjects: [],
    documentSchema: { ...inputSchema, examples: [G1_SAMPLE, G2_CAUGHT_SAMPLE] },
    toolDescription: scopeNote,
    documentDescription: 'Supply specialty plans, exact integer domains and optional observations. Use non-personal identifiers and references.',
    cli: { help: 'solve-specialty-conflicts <file|-> — Check cross-specialty clinical constraint consistency and exact feasible corridors.' },
    release: { exampleFile: 'specialty-conflict.json', fixedStatements: [HONESTY_BOUNDARY], boundary: HONESTY_BOUNDARY },
    bind,
    verifier: {
      graded: true, alwaysFalse: ['authoritative', 'applied_to_record'],
      invariants: [
        { description: 'use the closed specialty conflict receipt shape, fixed clinical boundary, commitments and grade', holds: receiptHeader },
        { description: 'report consistent specialty checks, corridors, conflict evidence and minimum relaxations', holds: receiptDecision },
      ],
      integers: [{ description: 'use exact integers within the specialty conflict receipt bounds', holds: receiptIntegers }],
      artifacts: [],
    },
  }],
});
