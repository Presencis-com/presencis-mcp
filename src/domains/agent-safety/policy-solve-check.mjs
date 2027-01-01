import { LIMITS, compare, domainWidth, exactRecord, jsonRecord } from './policy-solve-input.mjs';
import { comparison } from './policy-solve-encoding.mjs';
import { publicIdentifier } from './policy-solve-names.mjs';
import { allRowsContribute } from './policy-solve-replay.mjs';

export function assignmentFits({ bools, ints }, problem) {
  if (!exactRecord(bools, problem.bool_vars) || !exactRecord(ints, problem.int_vars.map(domain => domain.name))) return false;
  if (!problem.bool_vars.every(name => typeof bools[name] === 'boolean')) return false;
  if (!problem.int_vars.every(({ name, lower, upper }) =>
    Number.isSafeInteger(ints[name]) && lower <= ints[name] && ints[name] <= upper)) return false;
  const literal = ({ var: name, negated }) => negated ? !bools[name] : bools[name];
  for (const rule of problem.constraints) {
    switch (rule.kind) {
      case 'clause':
        if (!rule.literals.some(literal)) return false;
        break;
      case 'membership':
        if (!rule.allowed_values.includes(ints[rule.var])) return false;
        break;
      default: {
        if (rule.reifier && !literal(rule.reifier)) break;
        const total = rule.terms.reduce((sum, term) => sum + BigInt(term.coeff) * BigInt(ints[term.var]), 0n);
        if (!comparison(rule.kind, total, BigInt(rule.bound))) return false;
      }
    }
  }
  return true;
}

export const sameList = (left, right) => Array.isArray(left) && left.length === right.length &&
  right.every((value, index) => left[index] === value);

function sortedNames(values, max) {
  return Array.isArray(values) && values.length <= max && values.every((value, i) =>
    publicIdentifier(value, true) && (i === 0 || compare(values[i - 1], value) === -1));
}
function proofVariables(map, nBools, nInts) {
  if (!exactRecord(map, ['bool_vars', 'int_vars']) || !sortedNames(map.bool_vars, LIMITS.bools) ||
      map.bool_vars.length !== nBools || !Array.isArray(map.int_vars) || map.int_vars.length !== nInts ||
      nInts > LIMITS.ints) return null;
  const ids = new Set(map.bool_vars.map((_, i) => i + 1));
  const bools = new Set(map.bool_vars), domains = new Set();
  let previous;
  for (const [index, domain] of map.int_vars.entries()) {
    if (!exactRecord(domain, ['name', 'lower', 'upper', 'base_var']) || !publicIdentifier(domain.name, true) ||
        bools.has(domain.name) || (previous !== undefined && compare(previous, domain.name) !== -1) ||
        !Number.isSafeInteger(domain.lower) || !Number.isSafeInteger(domain.upper) ||
        domain.base_var !== nBools + index * LIMITS.width + 1) return null;
    const width = domainWidth(domain);
    if (width < 1n || width > BigInt(LIMITS.width)) return null;
    for (let offset = 0; offset < Number(width); offset++) ids.add(domain.base_var + offset);
    domains.add(domain.name);
    previous = domain.name;
  }
  return { ids, domains };
}

export function proofDimensionsHold(receipt) {
  const proof = receipt.rup_proof;
  if (!exactRecord(proof, ['literal_map', 'steps'])) return false;
  const { literal_map: map, steps } = proof;
  if (!exactRecord(map, ['bool_vars', 'int_vars']) ||
      !Array.isArray(map.bool_vars) || map.bool_vars.length > LIMITS.bools || map.bool_vars.length !== receipt.bool_var_count ||
      !Array.isArray(map.int_vars) || map.int_vars.length > LIMITS.ints || map.int_vars.length !== receipt.int_var_count ||
      !Array.isArray(steps) || steps.length < 2 || steps.length > LIMITS.proof ||
      steps.length !== receipt.solver_stats?.proof_step_count) return false;
  let literals = 0;
  for (const row of steps) {
    if (!Array.isArray(row?.lits) || row.lits.length > LIMITS.clauseWidth) return false;
    literals += row.lits.length;
    if (literals > LIMITS.arena) return false;
  }
  return true;
}

export function verifyProof(receipt) {
  if (!proofDimensionsHold(receipt)) return false;
  const { literal_map: map, steps } = receipt.rup_proof;
  const active = proofVariables(map, receipt.bool_var_count, receipt.int_var_count);
  if (!active) return false;
  const constraintIds = new Set(), domains = new Set();
  let deriving = false, axiomCount = 0, derivedCount = 0;
  for (const [index, row] of steps.entries()) {
    if (!exactRecord(row, ['derived', 'constraint_id', 'domain_var', 'lits'])) return false;
    let previous = 0;
    for (const lit of row.lits) {
      const id = Math.abs(lit);
      if (!Number.isSafeInteger(lit) || id <= previous || !active.ids.has(id)) return false;
      previous = id;
    }
    if (row.derived === true) {
      deriving = true;
      derivedCount++;
      if (row.constraint_id !== null || row.domain_var !== null ||
          (row.lits.length === 0) !== (index === steps.length - 1)) return false;
    } else if (row.derived === false && !deriving && index !== steps.length - 1) {
      axiomCount++;
      if (row.constraint_id === null && active.domains.has(row.domain_var)) domains.add(row.domain_var);
      else if (row.domain_var === null && publicIdentifier(row.constraint_id)) constraintIds.add(row.constraint_id);
      else return false;
    } else return false;
  }
  return axiomCount <= receipt.encoded_clause_count && derivedCount <= receipt.solver_stats.learned_clauses_count + 1 &&
    constraintIds.size <= receipt.constraint_count &&
    sameList(receipt.conflict_constraint_ids, [...constraintIds].sort(compare)) &&
    sameList(receipt.conflict_int_domains, [...domains].sort(compare)) && allRowsContribute(steps);
}

export function proofFits(proof, encoding, canonicalize) {
  if (canonicalize(proof.literal_map) !== canonicalize(encoding.map)) return false;
  let cursor = 0, deriving = false;
  for (const row of proof.steps) {
    if (row.derived === true) {
      deriving = true;
      continue;
    }
    if (row.derived !== false || deriving) return false;
    let found = false;
    while (cursor < encoding.clauses.length) {
      const expected = encoding.clauses[cursor++];
      if (expected.constraint_id === row.constraint_id && expected.domain_var === row.domain_var &&
          sameList(row.lits, expected.lits)) {
        found = true;
        break;
      }
    }
    if (!found) return false;
  }
  return true;
}

export function assignmentShape(receipt) {
  if (!exactRecord(receipt.assignment, ['bools', 'ints'])) return false;
  const { bools, ints } = receipt.assignment;
  if (!jsonRecord(bools) || !jsonRecord(ints)) return false;
  const bKeys = Object.keys(bools), iKeys = Object.keys(ints);
  return bKeys.length === receipt.bool_var_count && iKeys.length === receipt.int_var_count &&
    bKeys.every(key => publicIdentifier(key, true) && typeof bools[key] === 'boolean') &&
    iKeys.every(key => publicIdentifier(key, true) && !Object.hasOwn(bools, key) && Number.isSafeInteger(ints[key]));
}
