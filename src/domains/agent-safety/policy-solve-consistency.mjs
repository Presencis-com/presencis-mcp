import { LIMITS, THEORIES, domainWidth, exactRecord, normalizeProblem, supported } from './policy-solve-input.mjs';
import { admission } from './policy-solve-encoding.mjs';
import { assignmentFits, assignmentShape, verifyProof, proofDimensionsHold, proofFits } from './policy-solve-check.mjs';
import { replayExhaustion } from './policy-solve-replay.mjs';
import { BOUNDS_REASONS, FIXED_FLAGS, HONESTY, KIND, PROBLEM_DOMAIN, SCHEMA,
  VERDICTS, WITNESS_DOMAIN } from './policy-solve-schema.mjs';
import { publicIdentifier, publicTenantId } from './policy-solve-names.mjs';

const WITNESS_KEYS = ['verdict', 'assignment', 'conflict_constraint_ids', 'conflict_int_domains', 'rup_proof', 'refusal_reason'];
const STATS = ['decisions_used', 'conflicts_used', 'propagations_used', 'learned_clauses_count', 'proof_step_count'];
const GRADE_KEYS = ['observed_at', 'attestation_tier', 'production_audit_eligible', 'key_id', 'receipt_sha256', 'signatures'];
const ENGINE_KEYS = [
  'kind', 'schema', 'doc_sha256', 'problem_sha256', 'problem_id', 'theory', 'bool_var_count', 'int_var_count',
  'constraint_count', 'encoded_clause_count', 'budget', 'branch_preferences', 'solver_stats',
  ...WITNESS_KEYS, 'witness_sha256', ...FIXED_FLAGS, 'honesty_boundary',
];
const within = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
const witnessFor = receipt => Object.fromEntries(WITNESS_KEYS.map(key => [key, receipt[key]]));

export function integersHold(receipt) {
  const stats = receipt.solver_stats;
  const budget = receipt.budget;
  if (!exactRecord(budget, ['max_conflicts', 'max_decisions']) || !exactRecord(stats, STATS) ||
      !within(budget.max_conflicts, 1, LIMITS.conflicts) || !within(budget.max_decisions, 1, LIMITS.decisions) ||
      !within(receipt.bool_var_count, 0, LIMITS.bools) || !within(receipt.int_var_count, 0, LIMITS.ints) ||
      !within(receipt.constraint_count, 1, LIMITS.constraints) || !within(receipt.encoded_clause_count, 0, LIMITS.clauses) ||
      !within(stats.decisions_used, 0, budget.max_decisions) || !within(stats.conflicts_used, 0, budget.max_conflicts) ||
      !within(stats.propagations_used, 0, LIMITS.propagations) ||
      !within(stats.learned_clauses_count, 0, Math.min(stats.conflicts_used, stats.decisions_used)) ||
      !within(stats.proof_step_count, 0, LIMITS.proof)) return false;
  if (receipt.assignment !== null && !assignmentShape(receipt)) return false;
  if (receipt.rup_proof === null) return true;
  if (!proofDimensionsHold(receipt)) return false;
  const { literal_map: map, steps } = receipt.rup_proof;
  return map.int_vars.every(domain => Number.isSafeInteger(domain?.lower) && Number.isSafeInteger(domain?.upper) &&
      within(domain?.base_var, 1, LIMITS.vars)) &&
    steps.every(row => row.lits.every(lit => within(lit, -LIMITS.vars, LIMITS.vars) && lit !== 0));
}

const domainRows = width => 1 + width * (width - 1) / 2;
const maxTuples = ints => LIMITS.width ** Math.min(ints, LIMITS.terms);
const maxEncodedClauses = (ints, rules) => ints * domainRows(LIMITS.width) + rules * maxTuples(ints);

function maxEncodedLiterals(bools, ints, rules, rowLimit) {
  const clauseWidth = Math.min(bools, LIMITS.clauseWidth);
  if (!ints) return rowLimit <= rules ? rowLimit * clauseWidth : -1;
  const terms = Math.min(ints, LIMITS.terms);
  const tupleWidth = terms + Number(bools > 0);
  let max = -1;
  // Domain axioms fit in the arena and precede rules. Enumerate nonincreasing widths.
  function visit(left, widest, axioms, literals, tuples) {
    if (axioms + left > rowLimit) return;
    if (left) {
      for (let width = 1; width <= widest; width++) {
        visit(left - 1, width, axioms + domainRows(width), literals + width * width,
          left > ints - terms ? tuples * width : tuples);
      }
      return;
    }
    const rows = rowLimit - axioms, capacity = rules * tuples;
    if (rows > capacity) return;
    // Tuples also bound membership. Each Boolean rule replaces up to tuples - 1 rows.
    const clauses = tuples === 1 ? rows : Math.min(rows, Math.floor((capacity - rows) / (tuples - 1)));
    max = Math.max(max, literals + rows * tupleWidth + clauses * Math.max(0, clauseWidth - tupleWidth));
  }
  visit(ints, LIMITS.width, 0, 0, 1);
  return max;
}

function exhaustionStats(receipt) {
  const stats = receipt.solver_stats;
  const { bool_var_count: bools, int_var_count: ints, constraint_count: rules, encoded_clause_count: clauses } = receipt;
  const learned = stats.learned_clauses_count;
  const diff = stats.conflicts_used - learned;
  const levels = stats.decisions_used - learned;
  const maxVars = bools + ints * LIMITS.width;
  const rowWidth = Math.min(LIMITS.clauseWidth, maxVars);
  const stored = clauses + learned;
  const reason = receipt.refusal_reason;
  const literalCapacity = () => maxEncodedLiterals(bools, ints, rules, clauses) + learned * rowWidth;
  if (diff === 0 && learned && (clauses < 2 || maxVars < 2 || stats.propagations_used < learned)) return false;
  // Between backjumps, each variable is assigned once and each literal can incur one watch visit per row.
  switch (reason) {
    case 'decision_budget_exceeded':
      return diff === 0 && stats.decisions_used === receipt.budget.max_decisions &&
        stats.decisions_used < (learned + 1) * maxVars;
    case 'conflict_budget_exceeded':
      return diff === 0 && stats.conflicts_used === receipt.budget.max_conflicts && stats.propagations_used > learned;
    case 'propagation_budget_exceeded':
      return diff === 0 && maxVars > 1 && stats.propagations_used === LIMITS.propagations &&
        (learned + 1) * Math.min(LIMITS.arena, literalCapacity()) > LIMITS.propagations;
    case 'learned_clause_width_exceeded': return diff === 1 && levels >= 2 && maxVars > LIMITS.clauseWidth;
    case 'clause_store_exceeded':
      return diff === 1 && levels > 0 && stored === LIMITS.store;
    case 'literal_arena_exceeded':
      return diff === 1 && levels > 0 && stored < LIMITS.store && literalCapacity() +
        (levels === 1 ? 1 : rowWidth) > LIMITS.arena;
    case 'proof_step_budget_exceeded':
    case 'proof_work_budget_exceeded': {
      if (diff !== 1) return false;
      const rows = stored + 1, derived = learned + 1;
      // Each explanation reaches one conflict row and at most one reason per variable.
      const retained = Math.min(rows, 1 + derived * (maxVars + 1));
      if (reason === 'proof_step_budget_exceeded') return retained > LIMITS.proof;
      const lits = Math.min(LIMITS.arena, literalCapacity());
      let work = 0;
      // The first pass sees all rows. Each retry sees only retained rows and must shrink to retry again.
      for (let size = rows; size > 0; size = Math.min(size - 1, retained)) {
        const indexed = Math.min(lits, (size - 1) * rowWidth);
        const dependencyLits = Math.min(indexed, (maxVars + 1) * rowWidth);
        // Per explanation: resets and units, assumptions, queue, scans and dependencies.
        const explain = 2 * (size - 1) + rowWidth + maxVars + 2 * (indexed + dependencyLits);
        work += indexed + Math.min(size, derived) * explain;
        if (work > LIMITS.rupWork) return true;
      }
      return false;
    }
    default: return false;
  }
}

function boundsRefusalHolds({ bool_var_count: bools, int_var_count: ints, constraint_count: rules,
    encoded_clause_count: clauses, refusal_reason: reason }) {
  if (!ints) return false;
  if (reason === 'domain_width_exceeded') return clauses === 0;
  const tuples = maxTuples(ints);
  if (reason === 'linear_product_exceeded') return clauses === 0 && tuples > LIMITS.product;
  if (reason === 'linear_tuple_limit_exceeded') return clauses === 0 && rules * tuples > LIMITS.tuples;

  if (reason === 'encoded_clause_limit_exceeded') {
    return clauses === LIMITS.clauses && maxEncodedClauses(ints, rules) > clauses;
  }
  return reason === 'encoded_literal_limit_exceeded' && clauses < LIMITS.clauses &&
    maxEncodedLiterals(bools, ints, rules, clauses + 1) > LIMITS.arena;
}

function verdictHolds(receipt) {
  const stats = receipt.solver_stats;
  const verdict = receipt.verdict;
  const reason = receipt.refusal_reason;
  const emptyCore = Array.isArray(receipt.conflict_constraint_ids) && receipt.conflict_constraint_ids.length === 0 &&
    Array.isArray(receipt.conflict_int_domains) && receipt.conflict_int_domains.length === 0;
  if (receipt.theory === 'propositional' && receipt.int_var_count !== 0) return false;
  if (verdict !== 'satisfiable' && receipt.assignment !== null) return false;
  if (verdict !== 'unsatisfiable' && (!emptyCore || receipt.rup_proof !== null || stats.proof_step_count !== 0)) return false;
  if (verdict === 'refuse_unsupported_theory') {
    return !supported(receipt.theory) && reason === 'unsupported_theory' &&
      receipt.encoded_clause_count === 0 && STATS.every(key => stats[key] === 0);
  }
  if (!supported(receipt.theory) || receipt.bool_var_count + receipt.int_var_count === 0) return false;
  if (verdict === 'refuse_bounds_exceeded') {
    return BOUNDS_REASONS.includes(reason) && STATS.every(key => stats[key] === 0) && boundsRefusalHolds(receipt);
  }
  const { int_var_count: ints, constraint_count: rules, encoded_clause_count: clauses } = receipt;
  if (clauses < ints || clauses > maxEncodedClauses(ints, rules) ||
      clauses + stats.learned_clauses_count > LIMITS.store ||
      (!clauses && (stats.conflicts_used || stats.propagations_used || stats.decisions_used > receipt.bool_var_count))) return false;
  if (verdict === 'solver_budget_exhausted') return exhaustionStats(receipt);
  if (reason !== null) return false;
  if (verdict === 'satisfiable') return stats.conflicts_used === stats.learned_clauses_count && assignmentShape(receipt);
  if (stats.conflicts_used !== stats.learned_clauses_count + 1 || !verifyProof(receipt)) return false;
  const widths = receipt.rup_proof.literal_map.int_vars.map(domain => Number(domainWidth(domain))).sort((a, b) => b - a);
  const axioms = widths.reduce((sum, width) => sum + domainRows(width), 0);
  const tuples = widths.slice(0, LIMITS.terms).reduce((product, width) => product * width, 1);
  return clauses >= axioms && clauses <= axioms + rules * tuples;
}

export function receiptHolds(receipt, { canonicalize, isLowerHex, sha256Hex }) {
  if (!exactRecord(receipt, [...ENGINE_KEYS, ...GRADE_KEYS], ['tenant_id']) ||
      receipt.kind !== KIND || receipt.schema !== SCHEMA || receipt.honesty_boundary !== HONESTY ||
      !publicIdentifier(receipt.problem_id) || !THEORIES.includes(receipt.theory) || !VERDICTS.includes(receipt.verdict) ||
      (Object.hasOwn(receipt, 'tenant_id') && !publicTenantId(receipt.tenant_id)) ||
      !['problem_sha256', 'doc_sha256', 'witness_sha256'].every(key => isLowerHex(receipt[key], 64)) ||
      !exactRecord(receipt.branch_preferences, ['default_bool', 'prefer_low_int']) ||
      !Object.values(receipt.branch_preferences).every(value => typeof value === 'boolean') ||
      !integersHold(receipt) || !verdictHolds(receipt)) return false;
  return receipt.witness_sha256 === sha256Hex(WITNESS_DOMAIN + canonicalize(witnessFor(receipt)));
}

const mismatch = 'The signed result does not answer the submitted policy problem.';
const invalidRequest = 'The signed policy solve receipt cannot match an invalid submitted request.';
export function bindPolicy(doc, body, { canonicalize, maxBodyBytes, sha256Hex }) {
  // The client checks the receipt kind, schema and request digest before calling this closure.
  return receipt => {
    if (new TextEncoder().encode(body).length > maxBodyBytes) return invalidRequest;
    let problem;
    try {
      problem = normalizeProblem(doc);
    } catch {
      return invalidRequest;
    }
    const problemDigest = sha256Hex(PROBLEM_DOMAIN + canonicalize(problem));
    const budget = canonicalize(problem.budget);
    const preferences = canonicalize(problem.branch_preferences);
    const encoding = admission(problem);
    if (receipt.problem_sha256 !== problemDigest || receipt.bool_var_count !== problem.bool_vars.length ||
        receipt.int_var_count !== problem.int_vars.length || receipt.constraint_count !== problem.constraints.length ||
        receipt.encoded_clause_count !== encoding.clauses.length || canonicalize(receipt.budget) !== budget ||
        canonicalize(receipt.branch_preferences) !== preferences) return mismatch;
    if (encoding.reason) {
      const verdict = encoding.reason === 'unsupported_theory' ? 'refuse_unsupported_theory' : 'refuse_bounds_exceeded';
      return receipt.verdict === verdict && receipt.refusal_reason === encoding.reason ? null : mismatch;
    }
    if (receipt.verdict === 'satisfiable') {
      return exactRecord(receipt.assignment, ['bools', 'ints']) && assignmentFits(receipt.assignment, problem) ? null : mismatch;
    }
    if (receipt.verdict === 'unsatisfiable') {
      const proof = receipt.rup_proof;
      return verifyProof(receipt) && proofFits(proof, encoding, canonicalize) ? null : mismatch;
    }
    if (receipt.verdict === 'solver_budget_exhausted') {
      const outcome = replayExhaustion(problem, encoding);
      return outcome && outcome.reason === receipt.refusal_reason &&
        canonicalize(outcome.stats) === canonicalize(receipt.solver_stats) ? null : mismatch;
    }
    return mismatch;
  };
}
