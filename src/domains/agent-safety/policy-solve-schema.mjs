import { LIMITS, KINDS, THEORIES, budgetDefaults, preferenceDefaults } from './policy-solve-input.mjs';
import { IDENTIFIER_PATTERN } from './policy-solve-names.mjs';

const integer = (minimum = Number.MIN_SAFE_INTEGER, maximum = Number.MAX_SAFE_INTEGER) =>
  ({ type: 'integer', minimum, maximum });
const flag = { type: 'boolean' };
const identifier = { type: 'string', pattern: IDENTIFIER_PATTERN, minLength: 1, maxLength: 128 };
const list = (items, minItems, maxItems) => ({ type: 'array', items, minItems, maxItems });
const record = (properties, required = Object.keys(properties)) =>
  ({ type: 'object', properties, required, additionalProperties: false });
const selected = (options, description) =>
  ({ oneOf: options, ...(description && { description }) });
const literal = record({ var: identifier, negated: flag });
const term = record({ var: identifier, coeff: { ...integer(), not: { const: 0 } } });
const domain = { name: identifier, lower: integer(), upper: integer() };
const budget = {
  max_conflicts: { ...integer(1, LIMITS.conflicts), default: budgetDefaults.max_conflicts },
  max_decisions: { ...integer(1, LIMITS.decisions), default: budgetDefaults.max_decisions },
};
const preferences = {
  default_bool: { ...flag, default: preferenceDefaults.default_bool },
  prefer_low_int: { ...flag, default: preferenceDefaults.prefer_low_int },
};

const comparison = { terms: list(term, 1, LIMITS.terms), bound: integer() };
const constraint = kind => record({
  constraint_id: identifier,
  kind: { const: kind },
  ...(kind === 'clause' ? { literals: list(literal, 0, LIMITS.clauseWidth) } :
    kind === 'membership' ? { var: identifier, allowed_values: { ...list(integer(), 0, LIMITS.width), uniqueItems: true } } :
      { ...comparison, ...(kind.startsWith('reified_') && { reifier: literal }) }),
});

export const sample = {
  problem_id: 'access-example',
  theory: 'finite_domain_linear',
  bool_vars: ['grant'],
  int_vars: [{ name: 'slots', lower: 1, upper: 2 }],
  constraints: [
    { constraint_id: 'require-grant', kind: 'clause', literals: [{ var: 'grant', negated: false }] },
    { constraint_id: 'require-slots', kind: 'reified_linear_ge', reifier: { var: 'grant', negated: false },
      terms: [{ var: 'slots', coeff: 1 }], bound: 2 },
  ],
};
export const caughtSample = { ...sample, int_vars: [{ name: 'slots', lower: 1, upper: 7 }] };
export const documentSchema = {
  ...record({
    problem_id: identifier,
    theory: { enum: THEORIES },
    bool_vars: { ...list(identifier, 0, LIMITS.bools), uniqueItems: true },
    int_vars: { ...list(record(domain), 0, LIMITS.ints), default: [] },
    constraints: list(selected(KINDS.map(constraint)), 1, LIMITS.constraints),
    budget: record(budget, []),
    branch_preferences: record(preferences, []),
  }, ['problem_id', 'theory', 'bool_vars', 'constraints']),
  examples: [sample, caughtSample],
};
export const KIND = 'policy_solve';
export const SCHEMA = 'presencis-policy-solve-v1';
export const PATH = '/v1/compute/policy-solve';
export const PROBLEM_DOMAIN = 'presencis/policy-solve-problem/v1\0';
export const WITNESS_DOMAIN = 'presencis/policy-solve-witness/v1\0';
export const HONESTY = 'This result covers only the submitted Boolean and bounded integer rules. A satisfying assignment is checked against every rule. A contradiction is checked by replaying its proof. The listed rules and integer domains support that contradiction and may include more than the smallest possible set. Branch preferences guide the search and give no guarantee of an optimal assignment. A refusal or exhausted budget leaves feasibility undecided. No policy is applied and no command is run.';

export const BOUNDS_REASONS = Object.freeze([
  'domain_width_exceeded', 'linear_product_exceeded', 'linear_tuple_limit_exceeded',
  'encoded_clause_limit_exceeded', 'encoded_literal_limit_exceeded',
]);
export const EXHAUSTION_REASONS = Object.freeze([
  'decision_budget_exceeded', 'conflict_budget_exceeded', 'propagation_budget_exceeded',
  'learned_clause_width_exceeded', 'clause_store_exceeded', 'literal_arena_exceeded',
  'proof_work_budget_exceeded', 'proof_step_budget_exceeded',
]);
export const VERDICTS = Object.freeze([
  'satisfiable', 'unsatisfiable', 'refuse_unsupported_theory', 'refuse_bounds_exceeded', 'solver_budget_exhausted',
]);
export const FIXED_FLAGS = Object.freeze(['commands_executed', 'llm_invoked', 'policy_applied']);
