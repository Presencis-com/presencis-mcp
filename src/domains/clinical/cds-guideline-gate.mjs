const KIND = 'cds_guideline_gate';
const SCHEMA = 'presencis-cds-guideline-gate-v1';
const INVALID = 'invalid_cds_guideline_gate_request';
const TABLE_DOMAIN = 'presencis-cds-guideline-table-v1\n';
const AUDIENCE = 'licensed_healthcare_professional';
const MAX_BODY_BYTES = 524_288;
const MAX_PARAMETERS = 32;
const MAX_RULES = 32;
const MAX_OBSERVATIONS = 32;
const MAX_DEPTH = 4;
const MAX_CLAUSES = 8;
const MAX_RULE_ATOMS = 32;
const MAX_TABLE_ATOMS = 256;
const MAX_ALLOWED_CODES = 64;
const MAX_PREDICATE_CODES = 16;
const MAX_INTEGER = 1_000_000_000;
const UNKNOWN = 'unknown';
const TRUTH = [true, false, UNKNOWN];
const SEVERITIES = ['red_flag', 'caution', 'informational'];
const PIN_REFUSAL = 'refuse_ontology_pin_mismatch';
const DOMAIN_REFUSAL = 'refuse_out_of_domain';
const MATCHED = 'criteria_matched_clinician_review';
const INCOMPLETE = 'incomplete_clinical_inputs';
const NO_MATCH = 'no_criteria_matched_clinician_review';
const DOMAIN_FINDINGS = [
  'undeclared_observation_parameter', 'integer_out_of_range', 'coded_system_mismatch', 'code_not_allowed',
];
const SYSTEM_URIS = [
  'http://snomed.info/sct', 'http://loinc.org', 'http://www.nlm.nih.gov/research/umls/rxnorm',
  'http://hl7.org/fhir/sid/icd-10', 'http://hl7.org/fhir/sid/icd-10-cm', 'https://dmd.nhs.uk', 'http://unitsofmeasure.org',
];

export const HONESTY_BOUNDARY = 'NHS clinical-safety-aligned design (DCB0129/0160); decision-support evidence — does not replace licensed clinical judgement or constitute a CSO-approved clinical safety case. Tier B transparent clinician-reviewable Non-Device CDS. Deterministic rule and terminology trace for independent review by qualified clinicians. Not an autonomous diagnostic device, not a substitute for clinical judgement, and not cleared or certified as Software as a Medical Device (SaMD). Evaluates only the caller-submitted guideline table and observations using exact three-valued logic. Presencis supplies no clinical guidelines, thresholds, code lists, diagnostic rules or treatment recommendations. Missing observations remain unknown. A matched criterion does not establish a diagnosis, and no matched criterion does not establish clinical safety. Ontology pins compare submitted digests only. No result is authoritative or applied to a patient record. Clinician review is required. No PII or PHI permitted. Only the SHA-256 digest of the subject reference is returned. Predictable references may be guessed from their digests.';

const G1 = {
  evaluation_id: 'G1',
  guideline_table: {
    guideline_id: 'synthetic-or', guideline_version: '1', intended_audience: AUDIENCE,
    parameters: [
      { allowed_max: 100, allowed_min: 0, parameter_id: 'potassium', unit: 'u10', value_type: 'integer' },
      { allowed_max: 200, allowed_min: 0, parameter_id: 'egfr', required: true, unit: 'u', value_type: 'integer' },
    ],
    published_reference_citation: 'Synthetic fixture G1',
    rules: [{
      action_code: 'REVIEW_1', rule_citation: 'G1.1', rule_id: 'r1', severity: 'red_flag',
      condition: { op: 'or', clauses: [
        { comparator: 'gte', op: 'compare', parameter_id: 'potassium', threshold: 65 },
        { comparator: 'lt', op: 'compare', parameter_id: 'egfr', threshold: 15 },
      ] },
    }],
  },
  inputs: { observations: [{ parameter_id: 'potassium', value: 68 }] },
};

const G2 = {
  evaluation_id: 'G2',
  guideline_table: {
    guideline_id: 'synthetic-and', guideline_version: '1', intended_audience: AUDIENCE,
    parameters: [
      { allowed_max: 200, allowed_min: 0, parameter_id: 'egfr', unit: 'u', value_type: 'integer' },
      { parameter_id: 'on_nsaid', value_type: 'boolean' },
    ],
    published_reference_citation: 'Synthetic fixture G2',
    rules: [{
      action_code: 'REVIEW_2', rule_citation: 'G2.1', rule_id: 'r2', severity: 'caution',
      condition: { op: 'and', clauses: [
        { comparator: 'lt', op: 'compare', parameter_id: 'egfr', threshold: 30 },
        { expected: true, op: 'flag', parameter_id: 'on_nsaid' },
      ] },
    }],
  },
  inputs: { observations: [{ parameter_id: 'egfr', value: 22 }] },
  subject_ref: 'fixture-G2-only',
};

const comparators = new Map([
  ['lt', (a, b) => a < b], ['lte', (a, b) => a <= b], ['eq', (a, b) => a === b],
  ['neq', (a, b) => a !== b], ['gte', (a, b) => a >= b], ['gt', (a, b) => a > b],
]);
const atomTypes = new Map([['compare', 'integer'], ['flag', 'boolean'], ['code_in', 'coded']]);
const ID_PATTERN = '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$';
const UNIT_PATTERN = '^[A-Za-z0-9%][A-Za-z0-9._:/%+-]{0,31}$';
const CODE_PATTERN = '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$';
const LINE_PATTERN = '^[^\\u0000-\\u001f\\u007f]+$';
const VISIBLE_PATTERN = '[^\\s\\p{White_Space}\\p{Z}\\p{C}\\p{Default_Ignorable_Code_Point}\\u2800]';
const idRE = new RegExp(ID_PATTERN, 'u');
const unitRE = new RegExp(UNIT_PATTERN, 'u');
const codeRE = new RegExp(CODE_PATTERN, 'u');
const lineRE = new RegExp(LINE_PATTERN, 'u');
// The visibility class already excludes every character removed by stripInvisible.
const visibleRE = new RegExp(VISIBLE_PATTERN, 'u');

const integer = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const array = (items, maxItems, minItems = 0) => ({ type: 'array', items, minItems, maxItems });
const uniqueArray = (items, maxItems, minItems) => ({ ...array(items, maxItems, minItems), uniqueItems: true });
const record = (properties, required = Object.keys(properties)) => ({
  type: 'object', properties, required, additionalProperties: false,
});
const enumeration = values => ({ enum: values });
const constant = value => ({ const: value });
const lineSchema = maxLength => ({
  type: 'string', minLength: 1, maxLength, pattern: LINE_PATTERN, allOf: [{ pattern: VISIBLE_PATTERN }],
});
const id = { type: 'string', pattern: ID_PATTERN, minLength: 1, maxLength: 128 };
const citation = lineSchema(160);
const digest = { type: 'string', pattern: '^[a-f0-9]{64}$', minLength: 64, maxLength: 64 };
const endpoint = integer(-MAX_INTEGER, MAX_INTEGER);
const safeInteger = integer(Number.MIN_SAFE_INTEGER, Number.MAX_SAFE_INTEGER);
const boolean = { type: 'boolean' };
const unit = { type: 'string', pattern: UNIT_PATTERN, minLength: 1, maxLength: 32 };
const code = { type: 'string', pattern: CODE_PATTERN, minLength: 1, maxLength: 64 };
const system = { anyOf: [id, enumeration(SYSTEM_URIS)] };
const codedValue = record({ system, code });

function parameterVariant(value_type, domain, optional = {}) {
  const shape = { parameter_id: id, value_type: constant(value_type), ...domain };
  return record({ ...shape, ...optional, required: { ...boolean, default: false } }, Object.keys(shape));
}

const parameterVariants = new Map([
  ['integer', parameterVariant('integer', { unit, allowed_min: endpoint, allowed_max: endpoint })],
  ['boolean', parameterVariant('boolean', {})],
  ['coded', parameterVariant('coded', { allowed_system: system }, { allowed_codes: uniqueArray(code, MAX_ALLOWED_CODES, 1) })],
]);
const atomOperands = new Map([
  ['compare', { comparator: enumeration([...comparators.keys()]), threshold: endpoint }],
  ['flag', { expected: boolean }],
  ['code_in', { codes: uniqueArray(code, MAX_PREDICATE_CODES, 1) }],
]);
const atomSchemas = new Map(Array.from(atomOperands, ([op, operands]) =>
  [op, record({ op: constant(op), parameter_id: id, ...operands })]));

function conditionSchema(depth) {
  const oneOf = [...atomSchemas.values()];
  if (depth > 1) {
    const child = conditionSchema(depth - 1);
    oneOf.push(
      record({ op: enumeration(['and', 'or']), clauses: array(child, MAX_CLAUSES, 1) }),
      record({ op: constant('not'), clause: child }),
    );
  }
  return { oneOf };
}

const ruleFields = {
  rule_id: id, severity: enumeration(SEVERITIES), rule_citation: citation, action_code: { ...id, maxLength: 64 },
};
const ruleSchema = record({ ...ruleFields, condition: conditionSchema(MAX_DEPTH) });
const tableSchema = record({
  guideline_id: id, guideline_version: id, published_reference_citation: citation,
  intended_audience: constant(AUDIENCE), ontology_snapshot_sha256: digest,
  parameters: { ...uniqueArray({ oneOf: [...parameterVariants.values()] }, MAX_PARAMETERS, 1),
    description: 'Each parameter_id must be unique, including across differing declarations.' },
  rules: { ...uniqueArray(ruleSchema, MAX_RULES, 1),
    description: 'Each rule_id must be unique, including across differing rules.' },
}, ['guideline_id', 'guideline_version', 'published_reference_citation', 'intended_audience', 'parameters', 'rules']);
const observationSchema = record({ parameter_id: id, value: { oneOf: [safeInteger, enumeration(TRUTH), codedValue] } });
const inputsSchema = record({ observations: { ...uniqueArray(observationSchema, MAX_OBSERVATIONS),
  description: 'Each parameter_id must be unique, including across differing observations.' },
});
const documentSchema = {
  ...record({
    evaluation_id: id, guideline_table: tableSchema, inputs: inputsSchema,
    observed_ontology_snapshot_sha256: digest, subject_ref: lineSchema(128),
  }, ['evaluation_id', 'guideline_table', 'inputs']),
  examples: [G1, G2],
};

const has = Object.hasOwn;
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value) &&
  [Object.prototype, null].includes(Object.getPrototypeOf(value));
const closed = (value, required, optional = []) => object(value) &&
  required.every(key => has(value, key)) && Object.keys(value).every(key => required.includes(key) || optional.includes(key));
const conforms = (value, schema) => closed(value, schema.required, Object.keys(schema.properties));
const list = (value, min, max) => Array.isArray(value) && value.length >= min && value.length <= max;
const inRange = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
const endpointNumber = value => inRange(value, -MAX_INTEGER, MAX_INTEGER);
const matches = (re, value) => typeof value === 'string' && re.test(value);
const isId = value => matches(idRE, value);
const isSystem = value => SYSTEM_URIS.includes(value) || isId(value);
const isLine = (value, limit) => matches(lineRE, value) && [...value].length <= limit && visibleRE.test(value);
const isCodeList = (values, max) => list(values, 1, max) && new Set(values).size === values.length &&
  values.every(value => matches(codeRE, value));
const same = (a, b, { canonicalize }) => canonicalize(a) === canonicalize(b);
const project = (obj, keys) => Object.fromEntries(keys.map(key => [key, obj[key]]));

function demand(valid) {
  if (!valid) throw new TypeError(INVALID);
}

function parametersById(declarations) {
  demand(list(declarations, 1, MAX_PARAMETERS));
  const parameters = new Map();
  for (const p of declarations) {
    const schema = parameterVariants.get(p?.value_type);
    demand(schema && conforms(p, schema) && isId(p.parameter_id) && !parameters.has(p.parameter_id) &&
      (!has(p, 'required') || typeof p.required === 'boolean'));
    if (p.value_type === 'integer') {
      demand(matches(unitRE, p.unit) && endpointNumber(p.allowed_min) &&
        endpointNumber(p.allowed_max) && p.allowed_min <= p.allowed_max);
    }
    if (p.value_type === 'coded') {
      demand(isSystem(p.allowed_system) && (!has(p, 'allowed_codes') || isCodeList(p.allowed_codes, MAX_ALLOWED_CODES)));
    }
    parameters.set(p.parameter_id, p);
  }
  return parameters;
}

function observationType(value) {
  if (Number.isSafeInteger(value)) return 'integer';
  if (TRUTH.includes(value)) return 'boolean';
  if (conforms(value, codedValue) && isSystem(value.system) && matches(codeRE, value.code)) return 'coded';
  return null;
}

function observationsById(rows, parameters) {
  demand(list(rows, 0, MAX_OBSERVATIONS));
  const values = new Map();
  for (const row of rows) {
    demand(conforms(row, observationSchema) && isId(row.parameter_id) && !values.has(row.parameter_id));
    const type = observationType(row.value);
    demand(type !== null && (!parameters.has(row.parameter_id) || parameters.get(row.parameter_id).value_type === type));
    values.set(row.parameter_id, row.value);
  }
  return values;
}

function domainFinding(parameter, value) {
  if (!parameter) return 'undeclared_observation_parameter';
  if (parameter.value_type === 'integer' && !inRange(value, parameter.allowed_min, parameter.allowed_max)) {
    return 'integer_out_of_range';
  }
  if (parameter.value_type === 'coded') {
    if (value.system !== parameter.allowed_system) return 'coded_system_mismatch';
    if (parameter.allowed_codes && !parameter.allowed_codes.includes(value.code)) return 'code_not_allowed';
  }
  return null;
}

const tableMetadata = ['guideline_id', 'guideline_version', 'published_reference_citation', 'intended_audience'];
const validMetadata = value => isId(value.guideline_id) && isId(value.guideline_version) &&
  isLine(value.published_reference_citation, 160) && value.intended_audience === AUDIENCE;
const validRule = rule => isId(rule.rule_id) && SEVERITIES.includes(rule.severity) &&
  isLine(rule.rule_citation, 160) && isId(rule.action_code) && rule.action_code.length <= 64;

const sensitivityFields = ['decisive_unknown_parameters', 'blocking_unknown_parameters', 'minimum_deciding_parameters'];
const RULE_STATUSES = ['fired', 'not_fired', 'indeterminate'];

function readRules(rules, parameters, evidence) {
  demand(list(rules, 1, MAX_RULES));
  const ids = new Set();
  const fields = evidence ? [...ruleSchema.required, 'status', ...sensitivityFields] : ruleSchema.required;
  let totalAtoms = 0;
  return rules.map(rule => {
    demand(closed(rule, fields) && validRule(rule) && !ids.has(rule.rule_id));
    if (evidence) {
      demand(RULE_STATUSES.includes(rule.status) &&
        sensitivityFields.every(key => list(rule[key], 0, MAX_PARAMETERS) && rule[key].every(isId)));
    }
    ids.add(rule.rule_id);
    let atoms = 0;

    function readCondition(node, depth) {
      demand(object(node) && depth <= MAX_DEPTH && (!evidence || TRUTH.includes(node.result)));
      const { op } = node;
      const resultField = evidence ? ['result'] : [];
      if (op === 'and' || op === 'or') {
        demand(closed(node, ['op', 'clauses', ...resultField]) && list(node.clauses, 1, MAX_CLAUSES));
        return { op, clauses: node.clauses.map(child => readCondition(child, depth + 1)) };
      }
      if (op === 'not') {
        demand(closed(node, ['op', 'clause', ...resultField]));
        return { op, clause: readCondition(node.clause, depth + 1) };
      }
      const schema = atomSchemas.get(op);
      const contextField = op === 'compare' ? 'unit' : op === 'code_in' ? 'allowed_system' : null;
      const observedFields = evidence ? ['observed_value', ...resultField, ...(contextField ? [contextField] : [])] : [];
      demand(schema && closed(node, [...schema.required, ...observedFields]));
      const parameter = parameters.get(node.parameter_id);
      demand(parameter && parameter.value_type === atomTypes.get(op));
      demand(++atoms <= MAX_RULE_ATOMS && ++totalAtoms <= MAX_TABLE_ATOMS);
      if (op === 'compare') {
        demand(comparators.has(node.comparator) && inRange(node.threshold, parameter.allowed_min, parameter.allowed_max));
      } else if (op === 'flag') {
        demand(typeof node.expected === 'boolean');
      } else {
        demand(isCodeList(node.codes, MAX_PREDICATE_CODES) &&
          (!parameter.allowed_codes || node.codes.every(code => parameter.allowed_codes.includes(code))));
      }
      if (evidence) readObservedValue(node, parameter, contextField, evidence);
      return project(node, schema.required);
    }

    return { ...project(rule, Object.keys(ruleFields)), condition: readCondition(rule.condition, 1) };
  });
}

function readObservedValue(node, parameter, contextField, { states, values, helpers }) {
  const id = parameter.parameter_id;
  const value = node.observed_value;
  const state = states.get(id);
  if (contextField) demand(node[contextField] === parameter[contextField]);
  if (state === 'missing') demand(value === null);
  else if (state === 'explicit_unknown') demand(value === UNKNOWN);
  else demand(value !== UNKNOWN && observationType(value) === parameter.value_type && !domainFinding(parameter, value));
  if (values.has(id)) demand(same(values.get(id), value, helpers));
  else values.set(id, value);
}

function readDocument(document, helpers) {
  demand(conforms(document, documentSchema) && isId(document.evaluation_id) &&
    (!has(document, 'subject_ref') || isLine(document.subject_ref, 128)) &&
    (!has(document, 'observed_ontology_snapshot_sha256') || helpers.isLowerHex(document.observed_ontology_snapshot_sha256, 64)));
  const { guideline_table: table, inputs } = document;
  demand(conforms(table, tableSchema) && validMetadata(table) && conforms(inputs, inputsSchema) &&
    (!has(table, 'ontology_snapshot_sha256') || helpers.isLowerHex(table.ontology_snapshot_sha256, 64)));
  const parameters = parametersById(table.parameters);
  readRules(table.rules, parameters);
  return { parameters, observations: observationsById(inputs.observations, parameters) };
}

function atomTruth(node, value) {
  if (node.op === 'flag') return value === node.expected;
  if (node.op === 'compare') return comparators.get(node.comparator)(value, node.threshold);
  return node.codes.includes(value);
}

function annotate(node, parameters, values) {
  const { op } = node;
  if (op === 'not') {
    const clause = annotate(node.clause, parameters, values);
    return { op, clause, result: clause.result === UNKNOWN ? UNKNOWN : !clause.result };
  }
  if (op === 'and' || op === 'or') {
    const clauses = node.clauses.map(child => annotate(child, parameters, values));
    const dominant = op === 'or';
    let result = !dominant;
    for (const child of clauses) {
      if (child.result === dominant) {
        result = dominant;
        break;
      }
      if (child.result === UNKNOWN) result = UNKNOWN;
    }
    return { op, clauses, result };
  }
  const parameter = parameters.get(node.parameter_id);
  const observed_value = values.get(node.parameter_id) ?? null;
  const result = observed_value === null || observed_value === UNKNOWN ? UNKNOWN :
    atomTruth(node, op === 'code_in' ? observed_value.code : observed_value);
  const context = op === 'compare' ? { unit: parameter.unit } :
    op === 'code_in' ? { allowed_system: parameter.allowed_system } : {};
  return { ...node, ...context, observed_value, result };
}

const OTHER = Symbol('unlisted code');

function truthClasses(parameter, atoms) {
  if (parameter.value_type === 'boolean') return [false, true];
  if (parameter.value_type === 'coded') {
    return parameter.allowed_codes ?? [...new Set(atoms.flatMap(node => node.codes)), OTHER];
  }
  const representatives = new Set([parameter.allowed_min]);
  for (const { threshold } of atoms) {
    representatives.add(threshold);
    if (threshold < parameter.allowed_max) representatives.add(threshold + 1);
  }
  return [...representatives];
}

// Build proof branches with shared tails. A successful path through the branches
// is a set of constraints on the legal values of the unknown parameters.
function compileProof(node, target, tail, tests) {
  if (!tail) return null;
  if (node.result !== UNKNOWN) return node.result === target ? tail : null;
  if (node.op === 'not') return compileProof(node.clause, !target, tail, tests);
  if (node.op === 'and' || node.op === 'or') {
    if ((node.op === 'and') === target) {
      for (let i = node.clauses.length - 1; i >= 0 && tail; i--) {
        tail = compileProof(node.clauses[i], target, tail, tests);
      }
      return tail;
    }
    const choices = node.clauses.map(child => compileProof(child, target, tail, tests)).filter(Boolean);
    return choices.length ? { choices } : null;
  }
  const { slot, yes, no } = tests.get(node);
  const allowed = target ? yes : no;
  return allowed ? { slot, allowed, tail } : null;
}

function sensitivity(condition, parameters) {
  const empty = { decisive_unknown_parameters: [], blocking_unknown_parameters: [], minimum_deciding_parameters: [] };
  if (condition.result !== UNKNOWN) return empty;
  const byId = new Map();
  function collect(node) {
    if (node.result !== UNKNOWN) return;
    if (node.clauses) node.clauses.forEach(collect);
    else if (node.clause) collect(node.clause);
    else {
      if (!byId.has(node.parameter_id)) byId.set(node.parameter_id, []);
      byId.get(node.parameter_id).push(node);
    }
  }
  collect(condition);

  const ids = [...byId.keys()].sort();
  const tests = new Map();
  // Earlier IDs occupy higher bits, so larger equal-size masks sort first as lists.
  const bits = ids.map((_, i) => 1n << BigInt(ids.length - i - 1));
  for (const [slot, id] of ids.entries()) {
    const atoms = byId.get(id);
    const classes = truthClasses(parameters.get(id), atoms);
    const full = (1n << BigInt(classes.length)) - 1n;
    for (const atom of atoms) {
      let yes = 0n;
      for (const [i, value] of classes.entries()) {
        if (atomTruth(atom, value)) yes |= 1n << BigInt(i);
      }
      tests.set(atom, { slot, yes, no: full ^ yes });
    }
  }

  const done = {};
  const active = ids.map(() => 0n);
  let minSize = Infinity;
  let decisive = 0n, blocking = 0n, witness = 0n;
  function visit(step, size, support) {
    if (step === done) {
      if (size === 1) decisive |= support;
      if (size < minSize) {
        minSize = size;
        blocking = witness = support;
      } else if (size === minSize) {
        blocking |= support;
        if (support > witness) witness = support;
      }
      return;
    }
    if (step.choices) {
      for (const choice of step.choices) visit(choice, size, support);
      return;
    }
    const { slot, allowed, tail } = step;
    const prior = active[slot];
    if (prior) {
      // Repeated atoms must admit the same underlying value.
      active[slot] = prior & allowed;
      if (active[slot]) visit(tail, size, support);
    } else if (size < minSize) {
      // Supports can only grow. This preserves all ties and all singleton proofs.
      active[slot] = allowed;
      visit(tail, size + 1, support | bits[slot]);
    }
    active[slot] = prior;
  }

  for (const target of [true, false]) {
    const start = compileProof(condition, target, done, tests);
    if (start) visit(start, 0, 0n);
  }
  const members = mask => ids.filter((_, i) => (mask & bits[i]) !== 0n);
  return {
    decisive_unknown_parameters: members(decisive),
    blocking_unknown_parameters: members(blocking),
    minimum_deciding_parameters: members(witness),
  };
}

const FIXED_STATEMENTS = {
  authoritative: false, applied_to_record: false, clinician_review_required: true, honesty_boundary: HONESTY_BOUNDARY,
};
const COUNT_RANGES = {
  parameter_count: [1, MAX_PARAMETERS], observation_count: [0, MAX_OBSERVATIONS], rule_count: [1, MAX_RULES],
  evaluated_rule_count: [0, MAX_RULES], fired_count: [0, MAX_RULES], not_fired_count: [0, MAX_RULES],
  indeterminate_count: [0, MAX_RULES],
};
const EMPTY_DECISION = {
  evaluated_rule_count: 0, fired_count: 0, not_fired_count: 0, indeterminate_count: 0,
  parameter_evidence: [], rule_trace: [], domain_violations: [], missing_required_parameters: [],
  finding_codes: [], verdict: NO_MATCH,
};
const DECISION_FIELDS = Object.keys(EMPTY_DECISION);
const BODY_FIELDS = [
  'kind', 'schema', 'doc_sha256', 'guideline_table_sha256', 'subject_ref_sha256', 'evaluation_id', ...tableMetadata,
  'expected_ontology_snapshot_sha256', 'observed_ontology_snapshot_sha256', 'ontology_pin_matched',
  'parameter_count', 'observation_count', 'rule_count', ...DECISION_FIELDS, ...Object.keys(FIXED_STATEMENTS),
];
const SEAL_FIELDS = ['observed_at', 'attestation_tier', 'production_audit_eligible', 'key_id', 'receipt_sha256', 'signatures'];
const RECEIPT_FIELDS = [...BODY_FIELDS, ...SEAL_FIELDS];
const receiptShape = value => closed(value, RECEIPT_FIELDS, ['tenant_id']);

const pinMatch = (expected, observed) => expected === null ? null : expected === observed;
const pinFinding = observed => observed === null ? 'ontology_pin_missing' : 'ontology_pin_mismatch';
const orderedDomainFindings = violations => DOMAIN_FINDINGS.filter(code => violations.some(row => row.finding_code === code));

function decide(rules, parameters, observations, parameter_evidence) {
  const missing_required_parameters = parameter_evidence
    .filter(({ declaration, input_state }) => declaration.required && input_state !== 'observed')
    .map(({ declaration }) => declaration.parameter_id).sort();
  const rule_trace = [];
  let fired_count = 0, not_fired_count = 0, indeterminate_count = 0;
  let redFlag = false;
  for (const rule of rules) {
    const condition = annotate(rule.condition, parameters, observations);
    let status;
    if (condition.result === true) {
      status = 'fired';
      fired_count++;
      if (rule.severity === 'red_flag') redFlag = true;
    } else if (condition.result === false) {
      status = 'not_fired';
      not_fired_count++;
    } else {
      status = 'indeterminate';
      indeterminate_count++;
    }
    rule_trace.push({ ...rule, condition, status, ...sensitivity(condition, parameters) });
  }
  const finding_codes = [];
  if (redFlag) finding_codes.push('red_flag_fired');
  if (missing_required_parameters.length) finding_codes.push('missing_required_input');
  if (indeterminate_count) finding_codes.push('indeterminate_rule');
  const verdict = fired_count ? MATCHED : (indeterminate_count || missing_required_parameters.length) ? INCOMPLETE : NO_MATCH;
  return {
    evaluated_rule_count: rule_trace.length, fired_count, not_fired_count, indeterminate_count,
    parameter_evidence, rule_trace, domain_violations: [], missing_required_parameters, finding_codes, verdict,
  };
}

function adjudicate(table, observedPin, parameters, observations) {
  if (pinMatch(table.ontology_snapshot_sha256 ?? null, observedPin) === false) {
    return { ...EMPTY_DECISION, verdict: PIN_REFUSAL, finding_codes: [pinFinding(observedPin)] };
  }
  const domain_violations = [];
  for (const [observation_index, [id, value]] of [...observations].entries()) {
    const finding_code = domainFinding(parameters.get(id), value);
    if (finding_code) domain_violations.push({ observation_index, finding_code });
  }
  if (domain_violations.length) {
    return { ...EMPTY_DECISION, verdict: DOMAIN_REFUSAL, domain_violations,
      finding_codes: orderedDomainFindings(domain_violations) };
  }
  const evidence = [...parameters].map(([id, declaration]) => ({
    declaration,
    input_state: !observations.has(id) ? 'missing' : observations.get(id) === UNKNOWN ? 'explicit_unknown' : 'observed',
  }));
  return decide(table.rules, parameters, observations, evidence);
}

function tableDigest(table, { canonicalize, sha256Hex }) {
  return sha256Hex(TABLE_DOMAIN + canonicalize(table));
}

function replay(document, canonicalBody, helpers) {
  const { parameters, observations } = readDocument(document, helpers);
  const table = document.guideline_table;
  const expected = table.ontology_snapshot_sha256 ?? null;
  const observed = document.observed_ontology_snapshot_sha256 ?? null;
  return {
    kind: KIND, schema: SCHEMA, doc_sha256: helpers.sha256Hex(canonicalBody),
    guideline_table_sha256: tableDigest(table, helpers),
    subject_ref_sha256: has(document, 'subject_ref') ? helpers.sha256Hex(document.subject_ref) : null,
    evaluation_id: document.evaluation_id, ...project(table, tableMetadata),
    expected_ontology_snapshot_sha256: expected, observed_ontology_snapshot_sha256: observed,
    ontology_pin_matched: pinMatch(expected, observed),
    parameter_count: parameters.size, observation_count: observations.size, rule_count: table.rules.length,
    ...adjudicate(table, observed, parameters, observations), ...FIXED_STATEMENTS,
  };
}

const BINDING_MISMATCH = 'Signed CDS guideline gate receipt disagrees with submitted request.';
function bind(document, canonicalBody, helpers) {
  const { canonicalize, parseJsonStrict } = helpers;
  let expected;
  try {
    demand(typeof canonicalBody === 'string' && canonicalBody.length <= MAX_BODY_BYTES &&
      new TextEncoder().encode(canonicalBody).length <= MAX_BODY_BYTES);
    const parsed = parseJsonStrict(canonicalBody, { exactNumbers: true });
    demand(canonicalize(document) === canonicalBody && canonicalize(parsed) === canonicalBody);
    expected = canonicalize(replay(parsed, canonicalBody, helpers));
  } catch {
    return () => BINDING_MISMATCH;
  }
  return receipt => {
    try {
      if (receiptShape(receipt) && canonicalize(project(receipt, BODY_FIELDS)) === expected) return null;
    } catch {
      // Do not reveal submitted values in a failed binding.
    }
    return BINDING_MISMATCH;
  };
}

const DEV_TENANT = /^dev_[A-Za-z0-9_.-]{1,120}$/u;
const STANDALONE_TENANT = /^(?!dev_|pub[_:])[A-Za-z0-9_.-]{1,128}$/u;
const UTC_TIME = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]+)?Z$/u;

function validUtc(value) {
  const match = typeof value === 'string' ? UTC_TIME.exec(value) : null;
  if (!match || match[0] !== value) return false;
  const [year, month, day] = match.slice(1).map(Number);
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  return year > 0 && date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
}

function validGrade(receipt) {
  const { attestation_tier: tier, production_audit_eligible: eligible, tenant_id } = receipt;
  switch (tier) {
    case 'public_sandbox':
      return eligible === false && !has(receipt, 'tenant_id');
    case 'sandbox_key':
    case 'test_billing_sandbox':
      return eligible === false && has(receipt, 'tenant_id') && matches(DEV_TENANT, tenant_id);
    case 'licensed_tier1':
      return eligible === true && has(receipt, 'tenant_id') &&
        (matches(DEV_TENANT, tenant_id) || matches(STANDALONE_TENANT, tenant_id));
    default:
      return false;
  }
}

function receiptHeader(receipt, { isLowerHex }) {
  if (!receiptShape(receipt)) return false;
  const { signatures, observed_ontology_snapshot_sha256: observed, expected_ontology_snapshot_sha256: expected } = receipt;
  const digest = value => isLowerHex(value, 64);
  return receipt.kind === KIND && receipt.schema === SCHEMA && validMetadata(receipt) &&
    isId(receipt.evaluation_id) && validGrade(receipt) && validUtc(receipt.observed_at) &&
    Object.entries(FIXED_STATEMENTS).every(([key, value]) => receipt[key] === value) &&
    [receipt.doc_sha256, receipt.guideline_table_sha256, receipt.key_id, receipt.receipt_sha256].every(digest) &&
    [expected, observed, receipt.subject_ref_sha256].every(value => value === null || digest(value)) &&
    receipt.ontology_pin_matched === pinMatch(expected, observed) &&
    closed(signatures, ['ed25519', 'ml_dsa_65']) &&
    isLowerHex(signatures.ed25519, 128) && isLowerHex(signatures.ml_dsa_65, 6618);
}

function countsInRange(receipt) {
  return object(receipt) && Object.entries(COUNT_RANGES).every(([key, [min, max]]) => inRange(receipt[key], min, max));
}

function conditionIntegers(node, depth = 1) {
  if (!object(node) || depth > MAX_DEPTH) return false;
  if (node.op === 'and' || node.op === 'or') {
    return list(node.clauses, 1, MAX_CLAUSES) && node.clauses.every(child => conditionIntegers(child, depth + 1));
  }
  if (node.op === 'not') return conditionIntegers(node.clause, depth + 1);
  if (node.op === 'compare') {
    return endpointNumber(node.threshold) && (node.observed_value === null || endpointNumber(node.observed_value));
  }
  return node.op === 'flag' || node.op === 'code_in';
}

function receiptIntegers(receipt) {
  return countsInRange(receipt) &&
    list(receipt.domain_violations, 0, MAX_OBSERVATIONS) &&
    receipt.domain_violations.every(row => inRange(row?.observation_index, 0, receipt.observation_count - 1)) &&
    list(receipt.parameter_evidence, 0, MAX_PARAMETERS) && receipt.parameter_evidence.every(row => {
      const declaration = row?.declaration;
      return object(declaration) && (declaration.value_type !== 'integer' ||
        (endpointNumber(declaration.allowed_min) && endpointNumber(declaration.allowed_max) &&
          declaration.allowed_min <= declaration.allowed_max));
    }) &&
    list(receipt.rule_trace, 0, MAX_RULES) && receipt.rule_trace.every(row => conditionIntegers(row?.condition));
}

function validDomainRefusal(receipt) {
  const { domain_violations: violations, observation_count: observations, parameter_count: parameters } = receipt;
  if (!list(violations, 1, observations)) return false;
  let priorIndex = -1, undeclared = 0;
  for (const row of violations) {
    if (!closed(row, ['observation_index', 'finding_code']) || !inRange(row.observation_index, priorIndex + 1, observations - 1) ||
        !DOMAIN_FINDINGS.includes(row.finding_code)) return false;
    priorIndex = row.observation_index;
    if (row.finding_code === 'undeclared_observation_parameter') undeclared++;
  }
  return observations - undeclared <= parameters;
}

function replayTrace(receipt, helpers) {
  const { parameter_evidence: evidence, rule_trace: trace, expected_ontology_snapshot_sha256: pin } = receipt;
  demand(list(evidence, receipt.parameter_count, receipt.parameter_count) &&
    list(trace, receipt.rule_count, receipt.rule_count));
  const states = new Map();
  let observations = 0;
  const declarations = evidence.map(row => {
    demand(closed(row, ['declaration', 'input_state']) && object(row.declaration));
    const { declaration, input_state } = row;
    demand(input_state === 'observed' || input_state === 'missing' ||
      (input_state === 'explicit_unknown' && declaration.value_type === 'boolean'));
    if (input_state !== 'missing') observations++;
    states.set(declaration.parameter_id, input_state);
    return declaration;
  });
  demand(observations === receipt.observation_count);
  const parameters = parametersById(declarations);
  const values = new Map();
  const rules = readRules(trace, parameters, { states, values, helpers });
  const table = {
    ...project(receipt, tableMetadata), parameters: declarations, rules,
    ...(pin === null ? {} : { ontology_snapshot_sha256: pin }),
  };
  demand(tableDigest(table, helpers) === receipt.guideline_table_sha256);
  return decide(rules, parameters, values, evidence);
}

function receiptDecision(receipt, helpers) {
  if (!countsInRange(receipt)) return false;
  try {
    let expected;
    if (receipt.ontology_pin_matched === false) {
      expected = { ...EMPTY_DECISION, verdict: PIN_REFUSAL,
        finding_codes: [pinFinding(receipt.observed_ontology_snapshot_sha256)] };
    } else if (receipt.verdict === DOMAIN_REFUSAL) {
      if (!validDomainRefusal(receipt)) return false;
      expected = { ...EMPTY_DECISION, verdict: DOMAIN_REFUSAL, domain_violations: receipt.domain_violations,
        finding_codes: orderedDomainFindings(receipt.domain_violations) };
    } else {
      expected = replayTrace(receipt, helpers);
    }
    return same(project(receipt, DECISION_FIELDS), expected, helpers);
  } catch {
    return false;
  }
}

function freezeTree(value) {
  if (value && (typeof value === 'object' || typeof value === 'function') && !Object.isFrozen(value)) {
    Object.values(value).forEach(freezeTree);
    Object.freeze(value);
  }
  return value;
}

const domain = 'Clinical & Healthcare Safety';
const scopeNote = 'Evaluate caller-submitted guideline rules and observations with an exact, clinician-reviewable trace.';
export default freezeTree({
  type: 'stateless', api: KIND, units: 3,
  catalog: {
    name: 'Clinical CDS Guideline Gate', domain, note: scopeNote,
    limit: '1–32 parameters and rules, 0–32 observations, depth 4, 1–8 clauses per group, 32 predicates per rule and 256 per table, ' +
      '1–64 allowed codes and 1–16 codes per predicate, domain endpoints within ±1,000,000,000 and safe integer observation tokens, ' +
      '128-character identifiers and subject references, 160-character citations, 64-character action and code tokens, ' +
      '32-character units, 64-hex ontology digests, 524,288 UTF-8 bytes',
  },
  release: { keywords: ['clinical', 'cds', 'guideline', 'clinician-review'], scopeNote, capabilityDomain: domain },
  operations: [{
    path: '/v1/clinical/cds-guideline-gate', kind: KIND, schema: SCHEMA,
    parse: { exactNumbers: true, exactIntCode: INVALID, responseExactNumbers: true },
    method: 'evaluateCdsGuideline', tool: 'evaluate_cds_guideline', command: 'evaluate-cds-guideline',
    label: 'Clinical CDS guideline evaluation',
    echoes: ['evaluation_id'], optionalEchoes: ['observed_ontology_snapshot_sha256'], openObjects: [],
    documentSchema,
    toolDescription: `${scopeNote} ${HONESTY_BOUNDARY}`,
    documentDescription: 'Supply a guideline table for licensed healthcare professionals and typed observations. Use synthetic samples and non-personal identifiers and references.',
    cli: { help: 'evaluate-cds-guideline <file|->' },
    release: {
      exampleFile: 'cds-guideline-gate.json',
      fixedStatements: ['authoritative: false', 'applied_to_record: false', 'clinician_review_required: true'],
      boundary: HONESTY_BOUNDARY,
    },
    verifier: {
      graded: true,
      alwaysFalse: ['authoritative', 'applied_to_record'],
      invariants: [
        { description: 'use the closed CDS receipt shape, grade, commitments, ontology pin and fixed clinical boundary', holds: receiptHeader },
        { description: 'report consistent refusal evidence or reproduce the committed guideline table, truth and sensitivity', holds: receiptDecision },
      ],
      integers: [{ description: 'use exact integers within the CDS receipt bounds', holds: receiptIntegers }],
      artifacts: [],
    },
    bind,
  }],
});
