import { compare, compareCells, insist, split } from './excel-model-compile-input.mjs';
import { LIMITS } from './excel-model-compile-schema.mjs';
import { normalizeDecimal, parse } from './excel-model-compile-parser.mjs';

function finishOrder(keys, adjacency) {
  const seen = new Set(), finished = [];
  function dfs(cell) {
    if (seen.has(cell)) return;
    seen.add(cell);
    for (const target of adjacency.get(cell)) dfs(target);
    finished.push(cell);
  }
  keys.forEach(dfs);
  return finished;
}
function cyclicGroups(keys, dependencies, readers) {
  const completed = finishOrder(keys, dependencies).reverse(), claimed = new Set(), groups = [];
  for (const first of completed) {
    if (claimed.has(first)) continue;
    const members = [first];
    claimed.add(first);
    for (let i = 0; i < members.length; i++) {
      for (const next of readers.get(members[i])) {
        if (claimed.has(next)) continue;
        claimed.add(next);
        members.push(next);
      }
    }
    if (members.length > 1 || dependencies.get(first).includes(first)) groups.push(members.sort(compareCells));
  }
  return groups;
}
function comparePaths(a, b) {
  if (a.length !== b.length) return a.length - b.length;
  for (let i = 0; i < a.length; i++) {
    const order = compareCells(a[i], b[i]);
    if (order !== 0) return order;
  }
  return 0;
}
function shortestPath(group, dependencies, readers) {
  const members = new Set(group);
  let best;
  for (const start of group) {
    const distance = new Map([[start, 0]]);
    const queue = [start];
    for (let i = 0; i < queue.length; i++) {
      const current = queue[i];
      for (const prev of readers.get(current)) {
        if (!members.has(prev) || distance.has(prev)) continue;
        distance.set(prev, distance.get(current) + 1);
        queue.push(prev);
      }
    }
    const next = dependencies.get(start).filter(cell => distance.has(cell))
      .sort((a, b) => distance.get(a) - distance.get(b) || compareCells(a, b))[0];
    const path = [start, next];
    let step = next;
    while (step !== start) {
      const target = distance.get(step) - 1;
      step = dependencies.get(step).find(cell => distance.get(cell) === target);
      path.push(step);
    }
    // Every rotation is considered as a start in this search.
    if (!best || comparePaths(path, best) < 0) best = path;
  }
  return best;
}
function executionOrder(keys, dependencies) {
  const installed = new Set(), order = [];
  while (order.length < keys.length) {
    const next = keys.find(key => !installed.has(key) && dependencies.get(key).every(dep => installed.has(dep)));
    if (next === undefined) break;
    installed.add(next);
    order.push(next);
  }
  return order;
}
export function graphFor(model, source) {
  const keys = [...model.cells.keys()].sort(compareCells);
  const counters = { tokens: 0, references: model.checkExpansion, nodes: 0, expanded: model.checkExpansion };
  const dependencies = new Map(), readers = new Map(keys.map(cell => [cell, []]));
  const programs = new Map(), used = new Set();
  let chars = 0, edges = 0, formulaCount = 0;
  for (const cell of keys) {
    const item = model.cells.get(cell), refs = new Set(), params = new Set();
    let program;
    if (item.formula === undefined) {
      program = { instructions: [{ op: 'decimal', value: normalizeDecimal(item.value) }], root: 0 };
    } else {
      formulaCount++;
      chars += item.formula.length;
      insist(chars <= LIMITS.formulaChars);
      program = parse(item.formula, split(cell).sheet, model, counters);
    }
    for (const op of program.instructions) {
      if (op.op === 'reference') refs.add(op.cell);
      if (op.op === 'range') op.cells.forEach(member => refs.add(member));
      if (op.op === 'parameter') {
        params.add(op.name);
        used.add(op.name);
      }
    }
    edges += refs.size;
    insist(edges <= LIMITS.edges);
    const parents = [...refs].sort(compareCells);
    dependencies.set(cell, parents);
    for (const parent of parents) readers.get(parent).push(cell);
    programs.set(cell, { ...program, params });
  }
  const witnesses = cyclicGroups(keys, dependencies, readers).map(group => shortestPath(group, dependencies, readers)).sort(comparePaths)
    .map(path => ({ code: 'circular_reference', path, edge_count: path.length - 1 }));
  const outputs = source.outputs.map(row => row.cell);
  for (const guard of source.guardrails) outputs.push(...(guard.balance ? [guard.balance] : [guard.revenue, guard.cost]));
  const visible = new Set();
  for (const cell of finishOrder(outputs, dependencies)) for (const name of programs.get(cell).params) visible.add(name);
  const names = [...model.parameters.keys()].sort(compare);
  return {
    keys, dependencies, programs, formulaCount, witnesses, order: executionOrder(keys, dependencies),
    unused: names.filter(name => !used.has(name)), orphaned: names.filter(name => used.has(name) && !visible.has(name)),
  };
}
