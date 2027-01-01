import { ACL, GROUP, K8S, codes, ensure, limits } from './firewall-schema.mjs';
import { addressEnd, allowsMatch, portEnd } from './firewall-interpret.mjs';
import { decisionIndex, pointsOf, sizeOf } from './firewall-equivalence.mjs';

const ascending = (a, b) => a - b;
const fullPort = [0, portEnd];

function minimalGrid(model, inspected) {
  const locate = decisionIndex(inspected.grid);
  const targetAt = (point, protocol) => inspected.data[locate(point, protocol)];
  const cuts = inspected.grid.map(axis => new Set([axis[0], axis.at(-1)]));
  const extent = [[addressEnd, 0], [addressEnd, 0]];
  const positions = inspected.grid.map(axis => new Map(axis.map((value, index) => [value, index])));
  for (const { point, widths, protocol, index } of pointsOf(inspected.grid)) {
    const action = inspected.data[index];
    if (action !== model.defaultAction) {
      for (const dimension of [0, 1]) {
        extent[dimension][0] = Math.min(extent[dimension][0], point[dimension]);
        extent[dimension][1] = Math.max(extent[dimension][1], point[dimension] + widths[dimension]);
      }
    }
    if (model.dialect === GROUP && protocol < 3 && targetAt(point, 3)) ensure(action, codes.native);
    const dimensions = protocol < 2 ? [0, 1, 2, 3] : [0, 1];
    for (const dimension of dimensions) {
      if (cuts[dimension].has(point[dimension])) continue;
      const prev = point.slice();
      prev[dimension] = inspected.grid[dimension][positions[dimension].get(point[dimension]) - 1];
      if (targetAt(prev, protocol) !== action) cuts[dimension].add(point[dimension]);
    }
  }
  if (extent[0][1] === 0) return null;
  if (model.dialect !== ACL) ensure(cuts[model.near].size === 2 && cuts[2].size === 2, codes.native);
  if (model.dialect === K8S) cuts[3].add(1);
  const grid = cuts.map((axis, dimension) =>
    dimension > 1 || (model.dialect !== ACL && model.near === dimension) ? [...axis].sort(ascending) :
      prefixGrid(extent[dimension], axis));
  return { grid, targetAt };
}

function prefixGrid([low, high], cuts) {
  // Walk the prefix tree from its smallest subtree enclosing the support.
  let from = 0, to = addressEnd;
  while (to - from > 1) {
    const middle = (from + to) / 2;
    if (high <= middle) to = middle;
    else if (low >= middle) from = middle;
    else break;
  }
  const interior = [...cuts].filter(value => value > from && value < to);
  const boundaries = [];
  const stack = [[from, to, interior]];
  while (stack.length) {
    const [lo, hi, inside] = stack.pop();
    if (!inside.length) {
      boundaries.push(lo);
    } else {
      const mid = (lo + hi) / 2;
      stack.push([mid, hi, inside.filter(cut => cut > mid)], [lo, mid, inside.filter(cut => cut < mid)]);
    }
  }
  boundaries.push(to);
  return boundaries;
}

function prefixes(axis) {
  const endpoints = new Set(axis);
  const ranges = [];
  const stack = [[axis[0], axis.at(-1)]];
  while (stack.length) {
    const [low, high] = stack.pop();
    ranges.push([low, high]);
    const mid = (low + high) / 2;
    if (endpoints.has(mid)) stack.push([mid, high], [low, mid]);
  }
  return ranges;
}

function bands(edges, minimum) {
  const result = [];
  for (let start = 0; start < edges.length - 1; start++) {
    if (edges[start] < minimum) continue;
    for (let end = start + 1; end < edges.length; end++) result.push([edges[start], edges[end]]);
  }
  return result;
}

function coordinateRank(a, b) {
  return b.coverage - a.coverage ||
    a.lower[0] - b.lower[0] || b.upper[0] - a.upper[0] ||
    a.lower[1] - b.lower[1] || b.upper[1] - a.upper[1] ||
    a.protocol - b.protocol || a.lower[2] - b.lower[2] || a.upper[2] - b.upper[2] ||
    a.lower[3] - b.lower[3] || a.upper[3] - b.upper[3];
}

function grammar(model, grid, size, targetAt) {
  const generic = model.dialect === ACL;
  const transportOnly = model.dialect === K8S;
  const addresses = [0, 1].map(axis => !generic && axis === model.near ? [model.domain[axis]] : prefixes(grid[axis]));
  const [src, dst] = addresses;
  const n = grid[2].length - 1;
  const m = grid[3].length - 1 - Number(transportOnly);
  const rangeCount = width => width * (width + 1) / 2;
  const products = src.length * dst.length * (2 * (generic ? rangeCount(n) : 1) * rangeCount(m) + (transportOnly ? 0 : 2));
  const ranked = products * (model.ordered ? 2 : 1);
  ensure(ranked <= limits.candidates && ranked * size <= limits.candidateCells, codes.proof);
  const sourcePorts = generic ? bands(grid[2], 0) : [fullPort];
  const destinationPorts = bands(grid[3], Number(transportOnly));
  let want = 0n;
  const points = Array.from(pointsOf(grid), ({ point, protocol, index }) => {
    const bit = 1n << BigInt(index);
    if (targetAt(point, protocol) !== model.defaultAction) want |= bit;
    return { point, protocol, bit };
  });
  const all = (1n << BigInt(size)) - 1n;
  const legal = [];
  let generated = 0;
  for (const source of src) {
    for (const dest of dst) {
      for (let protocol = 0; protocol < (transportOnly ? 2 : 4); protocol++) {
        const origins = protocol < 2 ? sourcePorts : [fullPort];
        const destinations = protocol < 2 ? destinationPorts : [fullPort];
        for (const [u, uEnd] of origins) {
          for (const [v, vEnd] of destinations) {
            ensure(++generated <= products, codes.inconsistent);
            const rectangle = { lower: [source[0], dest[0], u, v], upper: [source[1], dest[1], uEnd, vEnd], protocol };
            let members = 0n, coverage = 0;
            for (const cell of points) {
              if (allowsMatch(rectangle, cell.point, cell.protocol)) {
                members |= cell.bit;
                coverage++;
              }
            }
            if (model.ordered || (members & ~want) === 0n) legal.push({ ...rectangle, members, coverage });
          }
        }
      }
    }
  }
  legal.sort(coordinateRank);
  const changing = legal.map(rectangle => ({ ...rectangle, action: !model.defaultAction }));
  return { choices: model.ordered ? changing.concat(legal.map(rectangle => ({ ...rectangle, action: model.defaultAction }))) : changing,
    want, initial: model.ordered ? all : want };
}

function prove(model, size, { choices, want, initial }) {
  let transition_probes = 0, mask_word_visits = 0;
  const wordCount = Math.ceil(size / 32);
  const closed = new Set([initial]);
  let frontier = [{ set: initial, steps: [] }];
  for (let depth = 0; depth < limits.depth; depth++) {
    const nextLevel = [];
    for (const { set, steps } of frontier) {
      const pivot = model.ordered ? 0n : set & -set;
      for (let i = 0; i < choices.length; i++) {
        ensure(++transition_probes <= limits.probes, codes.proof);
        const { members, action } = choices[i];
        if (pivot) {
          ensure(++mask_word_visits <= limits.words, codes.proof);
          if ((members & pivot) === 0n) continue;
        }
        const effective = set & members;
        const opposite = effective & (action === model.defaultAction ? want : ~want);
        // The optimizer inspects words in ascending order, stopping at the
        // first mixed word. Compute that charge from the least bad member.
        const words = opposite === 0n ? wordCount : Math.ceil((opposite & -opposite).toString(2).length / 32);
        mask_word_visits += words;
        ensure(mask_word_visits <= limits.words, codes.proof);
        if (opposite || !effective) continue;
        const remaining = set ^ effective;
        if (closed.has(remaining)) continue;
        ensure(closed.size < limits.states, codes.proof);
        closed.add(remaining);
        const path = [...steps, i];
        if (!(remaining & want)) {
          if (!model.ordered) path.sort(ascending);
          return { path, explored_states: closed.size, transition_probes, mask_word_visits };
        }
        nextLevel.push({ set: remaining, steps: path });
      }
    }
    if (!nextLevel.length) break;
    frontier = nextLevel;
  }
  ensure(false, codes.proof);
}

export function verifyMinimum(model, inspected) {
  const method = model.ordered ? 'ordered_exact_v1' : 'additive_exact_v1';
  const reduced = minimalGrid(model, inspected);
  if (!reduced) return { rules: [], certificate: {
    method, synthesis_cell_count: 0, candidate_count: 0, minimum_rule_count: 0, selected_candidate_indices: [],
    explored_states: 1, transition_probes: 0, mask_word_visits: 0,
  } };
  const size = sizeOf(reduced.grid);
  ensure(size <= limits.synthesis, codes.proof);
  const search = grammar(model, reduced.grid, size, reduced.targetAt);
  const { path, ...counts } = prove(model, size, search);
  return { rules: path.map(index => search.choices[index]), certificate: {
    method, synthesis_cell_count: size, candidate_count: search.choices.length,
    minimum_rule_count: path.length, selected_candidate_indices: path, ...counts,
  } };
}
