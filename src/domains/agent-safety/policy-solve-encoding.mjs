import { LIMITS, domainWidth, literalOrder, supported } from './policy-solve-input.mjs';

export function mapFor({ bool_vars, int_vars }) {
  return { bool_vars, int_vars: int_vars.map((variable, index) => ({
    ...variable, base_var: bool_vars.length + LIMITS.width * index + 1,
  })) };
}

export function comparison(kind, sum, bound) {
  switch (kind) {
    case 'linear_le': case 'reified_linear_le': return sum <= bound;
    case 'linear_ge': case 'reified_linear_ge': return sum >= bound;
    case 'linear_eq': return sum === bound;
    case 'linear_ne': return sum !== bound;
    default: return false;
  }
}

function* expectedRows(problem, map, domains, products) {
  const boolIds = new Map(map.bool_vars.map((name, index) => [name, index + 1]));
  const litId = ({ var: name, negated }) => negated ? -boolIds.get(name) : boolIds.get(name);
  for (const [name, { base_var, width }] of domains) {
    const ids = Array.from({ length: width }, (_, index) => base_var + index);
    yield { constraint_id: null, domain_var: name, lits: ids };
    for (let i = 0; i < ids.length; i++) for (let j = i + 1; j < ids.length; j++) {
      yield { constraint_id: null, domain_var: name, lits: [-ids[i], -ids[j]] };
    }
  }
  for (const rule of problem.constraints) {
    const source = { constraint_id: rule.constraint_id, domain_var: null };
    if (rule.kind === 'clause') {
      const lits = rule.literals.map(litId).sort(literalOrder);
      const unique = new Set(lits);
      if (lits.every(lit => !unique.has(-lit))) yield { ...source, lits };
      continue;
    }
    if (rule.kind === 'membership') {
      const { lower, base_var, width } = domains.get(rule.var);
      for (let i = 0; i < width; i++) {
        if (!rule.allowed_values.includes(lower + i)) yield { ...source, lits: [-base_var - i] };
      }
      continue;
    }
    const variables = rule.terms.map(term => domains.get(term.var));
    const coefficients = rule.terms.map(term => BigInt(term.coeff));
    for (let tuple = 0; tuple < products.get(rule.constraint_id); tuple++) {
      let remaining = tuple;
      let sum = 0n;
      const lits = [];
      for (const [i, { width, lower, base_var }] of variables.entries()) {
        const offset = remaining % width;
        remaining = Math.floor(remaining / width);
        sum += coefficients[i] * (BigInt(lower) + BigInt(offset));
        lits.push(-(base_var + offset));
      }
      if (comparison(rule.kind, sum, BigInt(rule.bound))) continue;
      if (rule.reifier) lits.push(-litId(rule.reifier));
      yield { ...source, lits: lits.sort(literalOrder) };
    }
  }
}

export function admission(problem) {
  const clauses = [];
  let literals = 0;
  const stop = reason => ({ clauses, literals, reason });
  if (!supported(problem.theory)) return stop('unsupported_theory');
  const map = mapFor(problem);
  const domains = new Map(map.int_vars.map(variable => [variable.name, { ...variable, width: domainWidth(variable) }]));
  for (const domain of domains.values()) {
    if (domain.width > BigInt(LIMITS.width)) return stop('domain_width_exceeded');
  }
  const products = new Map();
  let tuples = 0n;
  for (const rule of problem.constraints) {
    if (!rule.terms) continue;
    let combinations = 1n;
    for (const term of rule.terms) combinations *= domains.get(term.var).width;
    if (combinations > BigInt(LIMITS.product)) return stop('linear_product_exceeded');
    tuples += combinations;
    products.set(rule.constraint_id, Number(combinations));
  }
  if (tuples > BigInt(LIMITS.tuples)) return stop('linear_tuple_limit_exceeded');
  for (const domain of domains.values()) domain.width = Number(domain.width);
  for (const row of expectedRows(problem, map, domains, products)) {
    if (clauses.length >= LIMITS.clauses) return stop('encoded_clause_limit_exceeded');
    if (literals + row.lits.length > LIMITS.arena) return stop('encoded_literal_limit_exceeded');
    clauses.push({ ...row, derived: false });
    literals += row.lits.length;
  }
  return { clauses, literals, map, reason: null };
}
