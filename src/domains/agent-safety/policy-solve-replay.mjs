import { LIMITS, domainWidth, literalOrder } from './policy-solve-input.mjs';

// Replay uses the published branch, watch and proof-work order so exhaustion counters
// can be checked with a fresh local encoding. SAT and UNSAT claims use their witnesses.

const emptyStats = () => ({
  decisions_used: 0, conflicts_used: 0, propagations_used: 0, learned_clauses_count: 0, proof_step_count: 0,
});
const derivedRow = lits => ({ derived: true, constraint_id: null, domain_var: null, lits });
const literalSlot = lit => 2 * Math.abs(lit) + Number(lit < 0);
const literalValue = (values, lit) => values[Math.abs(lit)] * Math.sign(lit);

class Exhausted extends Error {}

function charge(stats, counter, limit, reason) {
  if (stats[counter] >= limit) throw new Exhausted(reason);
  stats[counter]++;
}

function learnedCapacity(width, stored, literals) {
  if (width > LIMITS.clauseWidth) throw new Exhausted('learned_clause_width_exceeded');
  if (stored >= LIMITS.store) throw new Exhausted('clause_store_exceeded');
  if (literals + width > LIMITS.arena) throw new Exhausted('literal_arena_exceeded');
}

function analyzeConflict(conflict, rows, trail, levels, reasons, level) {
  const seen = new Uint8Array(LIMITS.vars + 1);
  const other = [];
  let remaining = 0, position = trail.length, jump = 0, pivot = 0;
  for (;;) {
    const row = rows[conflict];
    if (!row) throw new Error('Missing implication reason');
    if (pivot && !row.lits.includes(pivot)) throw new Error('Invalid implication reason');
    for (const lit of row.lits) {
      const id = Math.abs(lit);
      if (id === Math.abs(pivot) || seen[id] || levels[id] === 0) continue;
      seen[id] = 1;
      if (levels[id] === level) remaining++;
      else {
        other.push(lit);
        jump = Math.max(jump, levels[id]);
      }
    }
    do {
      pivot = trail[--position];
      if (!pivot || levels[Math.abs(pivot)] < level) throw new Error('Missing implication pivot');
    } while (!seen[Math.abs(pivot)]);
    if (--remaining === 0) break;
    conflict = reasons[Math.abs(pivot)];
  }
  const asserting = -pivot;
  const lits = [...other, asserting].sort(literalOrder);
  const second = lits.findIndex(lit => lit !== asserting && levels[Math.abs(lit)] === jump);
  return { lits, asserting, second, jump };
}

function replaySearch(problem, admission) {
  const stats = emptyStats();
  const rows = [...admission.clauses];
  let literals = admission.literals;
  const values = new Int8Array(LIMITS.vars + 1);
  const levels = new Uint16Array(LIMITS.vars + 1);
  const reasons = new Int32Array(LIMITS.vars + 1).fill(-1);
  const watches = Array.from({ length: 2 * (LIMITS.vars + 1) }, () => []);
  const first = new Uint8Array(LIMITS.store), second = new Uint8Array(LIMITS.store);
  const trail = [];
  const boundaries = [];
  let head = 0;

  function enqueue(lit, reason) {
    const id = Math.abs(lit);
    if (values[id] !== 0) return literalValue(values, lit) === 1;
    values[id] = Math.sign(lit);
    levels[id] = boundaries.length;
    reasons[id] = reason;
    trail.push(lit);
    return true;
  }

  function attach(index, a, b) {
    first[index] = a;
    second[index] = b;
    const { lits } = rows[index];
    watches[literalSlot(lits[a])].push(index);
    watches[literalSlot(lits[b])].push(index);
  }

  function propagate() {
    while (head < trail.length) {
      const falseLit = -trail[head++];
      const list = watches[literalSlot(falseLit)];
      let write = 0;
      for (let i = 0; i < list.length; i++) {
        charge(stats, 'propagations_used', LIMITS.propagations, 'propagation_budget_exceeded');
        const index = list[i];
        const { lits } = rows[index];
        const moveFirst = lits[first[index]] === falseLit;
        const movable = moveFirst ? first : second;
        const fixed = moveFirst ? second[index] : first[index];
        const other = lits[fixed];
        if (literalValue(values, other) !== 1) {
          const replacement = lits.findIndex((lit, slot) =>
            slot !== fixed && slot !== movable[index] && literalValue(values, lit) >= 0);
          if (replacement !== -1) {
            movable[index] = replacement;
            watches[literalSlot(lits[replacement])].push(index);
            continue;
          }
          if (!enqueue(other, index)) {
            // Keep the current and all unvisited watches in insertion order.
            for (; i < list.length; i++) list[write++] = list[i];
            list.length = write;
            return index;
          }
        }
        list[write++] = index;
      }
      list.length = write;
    }
    return -1;
  }

  const { default_bool, prefer_low_int } = problem.branch_preferences;
  const domains = admission.map.int_vars.map(domain => ({
    base: domain.base_var, width: Number(domainWidth(domain)),
  }));
  function decide() {
    for (let id = 1; id <= admission.map.bool_vars.length; id++) {
      if (!values[id]) return default_bool ? id : -id;
    }
    for (const { base, width } of domains) {
      let candidate = 0;
      let selected = false;
      for (let offset = 0; offset < width; offset++) {
        const id = base + offset;
        if (values[id] === 1) {
          selected = true;
          break;
        }
        if (!values[id] && (!candidate || !prefer_low_int)) candidate = id;
      }
      if (selected) continue;
      if (candidate) return candidate;
      throw new Error('Integer domain has no active value at the search fixpoint');
    }
    return 0;
  }

  try {
    let conflict = -1;
    for (let i = 0; i < rows.length; i++) {
      const { lits } = rows[i];
      if (lits.length === 0 || (lits.length === 1 && !enqueue(lits[0], i))) {
        conflict = i;
        break;
      }
      if (lits.length > 1) attach(i, 0, 1);
    }
    for (;;) {
      if (conflict === -1) conflict = propagate();
      if (conflict === -1) {
        const lit = decide();
        if (!lit) return { values, stats };
        charge(stats, 'decisions_used', problem.budget.max_decisions, 'decision_budget_exceeded');
        boundaries.push(trail.length);
        enqueue(lit, -1);
        continue;
      }

      charge(stats, 'conflicts_used', problem.budget.max_conflicts, 'conflict_budget_exceeded');
      if (boundaries.length === 0) return { rows: [...rows, derivedRow([])], stats };
      const learned = analyzeConflict(conflict, rows, trail, levels, reasons, boundaries.length);
      learnedCapacity(learned.lits.length, rows.length, literals);
      const cut = boundaries[learned.jump];
      while (trail.length > cut) {
        const id = Math.abs(trail.pop());
        values[id] = 0;
        levels[id] = 0;
        reasons[id] = -1;
      }
      boundaries.length = learned.jump;
      head = cut;
      if (literalValue(values, learned.asserting) !== 0 ||
          learned.lits.some(lit => lit !== learned.asserting && literalValue(values, lit) !== -1)) {
        throw new Error('Learned clause does not assert after backjump');
      }
      const index = rows.length;
      rows.push(derivedRow(learned.lits));
      literals += learned.lits.length;
      stats.learned_clauses_count++;
      if (learned.lits.length > 1) attach(index, learned.lits.indexOf(learned.asserting), learned.second);
      enqueue(learned.asserting, index);
      conflict = -1;
    }
  } catch (error) {
    if (!(error instanceof Exhausted)) throw error;
    return { reason: error.message, stats };
  }
}

class ProofWork {
  used = 0;

  charge() {
    charge(this, 'used', LIMITS.rupWork, 'proof_work_budget_exceeded');
  }
}

// Index each immutable clause once per pass. Lists are in increasing row order.
function workspace(rows, work) {
  const occurrences = Array.from({ length: 2 * (LIMITS.vars + 1) }, () => []);
  for (let row = 0; row < rows.length; row++) {
    for (const lit of rows[row].lits) {
      work.charge();
      occurrences[literalSlot(lit)].push(row);
    }
  }
  const residual = new Uint8Array(rows.length);
  const values = new Int8Array(LIMITS.vars + 1);
  const reasons = new Int32Array(LIMITS.vars + 1);
  const units = [];
  const queue = new Int16Array(LIMITS.vars + 1);
  let length = 0;

  function assign(lit, reason) {
    const value = literalValue(values, lit);
    if (value) return value > 0;
    const id = Math.abs(lit);
    values[id] = Math.sign(lit);
    reasons[id] = reason;
    queue[length++] = lit;
    return true;
  }

  function propagate(end) {
    values.fill(0);
    length = 0;
    units.length = 0;
    for (let row = 0; row < end; row++) {
      work.charge();
      const size = rows[row].lits.length;
      residual[row] = size;
      if (size <= 1) units.push(row);
    }
    for (const lit of rows[end].lits) {
      work.charge();
      if (!assign(-lit, -1)) throw new Error('Conflicting proof assumptions');
    }
    for (const row of units) {
      const lits = rows[row].lits;
      if (!lits.length) return row;
      work.charge();
      if (!assign(lits[0], row)) return row;
    }
    for (let head = 0; head < length; head++) {
      work.charge();
      const list = occurrences[literalSlot(-queue[head])];
      for (const row of list) {
        if (row >= end) break;
        work.charge();
        if (residual[row] <= 1 || --residual[row] !== 1) continue;
        let available = 0;
        for (const lit of rows[row].lits) {
          work.charge();
          if (literalValue(values, lit) >= 0) {
            available = lit;
            break;
          }
        }
        if (!available) return row;
        assign(available, row);
      }
    }
    return -1;
  }

  const visited = new Uint16Array(rows.length);
  let generation = 0;
  return function explain(end, keep) {
    const conflict = propagate(end);
    if (conflict < 0) return false;
    generation++;
    const pending = [conflict];
    visited[conflict] = generation;
    for (let i = 0; i < pending.length; i++) {
      const row = pending[i];
      keep[row] = 1;
      for (const lit of rows[row].lits) {
        work.charge(); // Literal examined.
        if (literalValue(values, lit) !== -1) continue;
        work.charge(); // Edge to the reason for a false literal.
        const reason = reasons[Math.abs(lit)];
        if (reason < 0 || visited[reason] === generation) continue;
        visited[reason] = generation;
        pending.push(reason);
      }
    }
    return true;
  };
}

function proofDependencies(rows, work) {
  const explain = workspace(rows, work);
  const keep = new Uint8Array(rows.length);
  keep[rows.length - 1] = 1;
  for (let i = rows.length - 1; i >= 0; i--) {
    if (keep[i] && rows[i].derived && !explain(i, keep)) return null;
  }
  return keep;
}

function checkProofSize(size) {
  if (size > LIMITS.proof) throw new Exhausted('proof_step_budget_exceeded');
}

function trimProof(rows) {
  const work = new ProofWork();
  try {
    for (;;) {
      const keep = proofDependencies(rows, work);
      if (!keep) throw new Error('Learned clause fails reverse unit propagation');
      const retained = rows.filter((_, i) => keep[i]);
      if (retained.length === rows.length) {
        checkProofSize(retained.length);
        return { steps: retained, work: work.used };
      }
      rows = retained;
    }
  } catch (error) {
    if (!(error instanceof Exhausted)) throw error;
    return { reason: error.message };
  }
}

export function replayExhaustion(problem, encoding) {
  const outcome = replaySearch(problem, encoding);
  if (outcome.reason) return outcome;
  if (!outcome.rows) return null;
  const proof = trimProof(outcome.rows);
  return proof.reason ? { reason: proof.reason, stats: outcome.stats } : null;
}

export function allRowsContribute(steps) {
  try {
    return proofDependencies(steps, new ProofWork())?.every(Boolean) === true;
  } catch (error) {
    if (error instanceof Exhausted) return false;
    throw error;
  }
}
