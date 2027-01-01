import { publicIdentifier } from './policy-solve-names.mjs';

export const LIMITS = Object.freeze({
  bools: 512, ints: 16, width: 6, terms: 4, product: 1296, tuples: 65536,
  clauseWidth: 32, constraints: 1024, clauses: 8192, store: 9216, arena: 32768,
  conflicts: 2048, decisions: 4096, propagations: 500000, proof: 2048, rupWork: 16777216, vars: 608,
});
export const INVALID = 'invalid_policy_solve_request';
export const THEORIES = Object.freeze([
  'propositional', 'finite_domain_linear', 'nonlinear_real', 'unbounded_quantified', 'bitvector_unbounded',
]);
export const KINDS = Object.freeze([
  'clause', 'membership', 'linear_le', 'linear_ge', 'linear_eq', 'linear_ne',
  'reified_linear_le', 'reified_linear_ge',
]);
export const supported = theory => theory === 'propositional' || theory === 'finite_domain_linear';
export const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
export const literalOrder = (a, b) => Math.abs(a) - Math.abs(b) || a - b;
export const domainWidth = ({ lower, upper }) => BigInt(upper) - BigInt(lower) + 1n;
export const budgetDefaults = Object.freeze({ max_conflicts: LIMITS.conflicts, max_decisions: LIMITS.decisions });
export const preferenceDefaults = Object.freeze({ default_bool: false, prefer_low_int: true });

export const jsonRecord = value => value !== null && typeof value === 'object' &&
  [null, Object.prototype].includes(Object.getPrototypeOf(value));
export const exactRecord = (value, keys, extra = []) => jsonRecord(value) &&
  keys.every(key => Object.hasOwn(value, key)) &&
  Object.keys(value).every(key => keys.includes(key) || extra.includes(key));

const assertInput = valid => { if (!valid) throw new TypeError(INVALID); };
const unique = values => new Set(values).size === values.length;
const count = (items, min, max) => Array.isArray(items) && items.length >= min && items.length <= max;
const by = key => (left, right) => compare(left[key], right[key]);
const integer = n => {
  assertInput(Number.isSafeInteger(n));
  return n === 0 ? 0 : n;
};

export function normalizeProblem(doc) {
  assertInput(exactRecord(doc, ['problem_id', 'theory', 'bool_vars', 'constraints'],
    ['int_vars', 'budget', 'branch_preferences']));
  const { problem_id, theory } = doc;
  assertInput(publicIdentifier(problem_id) && THEORIES.includes(theory));
  const rawInts = Object.hasOwn(doc, 'int_vars') ? doc.int_vars : [];
  assertInput(count(doc.bool_vars, 0, LIMITS.bools) && count(rawInts, 0, LIMITS.ints) &&
    count(doc.constraints, 1, LIMITS.constraints));
  assertInput(doc.bool_vars.every(name => publicIdentifier(name, true)) && unique(doc.bool_vars));
  assertInput(!supported(theory) || doc.bool_vars.length + rawInts.length > 0);
  assertInput(theory !== 'propositional' || rawInts.length === 0);

  const bool_vars = [...doc.bool_vars].sort(compare);
  const bools = new Set(bool_vars);
  const int_vars = rawInts.map(value => {
    assertInput(exactRecord(value, ['name', 'lower', 'upper']));
    const { name } = value;
    const lower = integer(value.lower), upper = integer(value.upper);
    assertInput(publicIdentifier(name, true) && !bools.has(name) && lower <= upper);
    return { name, lower, upper };
  }).sort(by('name'));
  const ints = new Map(int_vars.map(value => [value.name, value]));
  assertInput(ints.size === int_vars.length);
  const parseLiteral = value => {
    assertInput(exactRecord(value, ['var', 'negated']) && bools.has(value.var) && typeof value.negated === 'boolean');
    return { var: value.var, negated: value.negated };
  };
  const constraints = doc.constraints.map(value => {
    assertInput(jsonRecord(value) && publicIdentifier(value.constraint_id) && KINDS.includes(value.kind));
    const { constraint_id, kind } = value;
    const base = ['constraint_id', 'kind'];
    if (kind === 'clause') {
      assertInput(exactRecord(value, [...base, 'literals']) && count(value.literals, 0, LIMITS.clauseWidth));
      const lits = value.literals.map(parseLiteral);
      const dedup = new Map(lits.map(lit => [(lit.negated ? '-' : '+') + lit.var, lit]));
      const literals = [...dedup.values()].sort((a, b) => compare(a.var, b.var) || Number(b.negated) - Number(a.negated));
      return { constraint_id, kind, literals };
    }
    assertInput(theory !== 'propositional');
    if (kind === 'membership') {
      assertInput(exactRecord(value, [...base, 'var', 'allowed_values']) && count(value.allowed_values, 0, LIMITS.width));
      const domain = ints.get(value.var);
      assertInput(domain && unique(value.allowed_values));
      const allowed_values = value.allowed_values.map(integer).sort((a, b) => a - b);
      assertInput(allowed_values.every(n => domain.lower <= n && n <= domain.upper));
      return { constraint_id, kind, var: value.var, allowed_values };
    }
    const reified = kind.startsWith('reified_');
    assertInput(exactRecord(value, [...base, 'terms', 'bound', ...(reified ? ['reifier'] : [])]) &&
      count(value.terms, 1, LIMITS.terms));
    const terms = value.terms.map(term => {
      assertInput(exactRecord(term, ['var', 'coeff']) && ints.has(term.var));
      const coeff = integer(term.coeff);
      assertInput(coeff !== 0);
      return { var: term.var, coeff };
    }).sort(by('var'));
    assertInput(unique(terms.map(term => term.var)));
    return { constraint_id, kind, terms, bound: integer(value.bound),
      ...(reified && { reifier: parseLiteral(value.reifier) }) };
  }).sort(by('constraint_id'));
  assertInput(unique(constraints.map(value => value.constraint_id)));

  const budget = { ...budgetDefaults };
  if (Object.hasOwn(doc, 'budget')) {
    assertInput(exactRecord(doc.budget, [], Object.keys(budget)));
    for (const [key, value] of Object.entries(doc.budget)) {
      assertInput(Number.isSafeInteger(value) && value >= 1 && value <= budget[key]);
      budget[key] = value;
    }
  }
  const branch_preferences = { ...preferenceDefaults };
  if (Object.hasOwn(doc, 'branch_preferences')) {
    assertInput(exactRecord(doc.branch_preferences, [], Object.keys(branch_preferences)));
    for (const [key, value] of Object.entries(doc.branch_preferences)) {
      assertInput(typeof value === 'boolean');
      branch_preferences[key] = value;
    }
  }
  return { problem_id, theory, bool_vars, constraints, int_vars, budget, branch_preferences };
}
