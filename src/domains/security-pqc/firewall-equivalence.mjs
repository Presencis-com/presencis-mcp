import { codes, ensure, limits } from './firewall-schema.mjs';
import { allowsMatch, concrete } from './firewall-interpret.mjs';

export function boundaries(domain, regions) {
  return domain.map(([from, to], axis) => {
    const points = [from, to];
    for (const { lower, upper } of regions) {
      if (lower[axis] > from && lower[axis] < to) points.push(lower[axis]);
      if (upper[axis] > from && upper[axis] < to) points.push(upper[axis]);
    }
    return [...new Set(points)].sort((a, b) => a - b);
  });
}

export function sizeOf(grid) {
  const counts = grid.map(values => values.length - 1);
  return 2 * counts[0] * counts[1] * (1 + counts[2] * counts[3]);
}

export function* pointsOf(grid) {
  const intervals = grid.map(values => values.slice(1).map((end, i) => [values[i], end]));
  let index = 0;
  for (const [x, right] of intervals[0]) {
    for (const [y, top] of intervals[1]) {
      for (const protocol of [0, 1, 2, 3]) {
        const origins = protocol < 2 ? intervals[2] : [[0, 1]];
        const destinations = protocol < 2 ? intervals[3] : [[0, protocol === 3 ? 253 : 1]];
        for (const [u, uEnd] of origins) {
          for (const [v, vEnd] of destinations) {
            yield { point: [x, y, u, v], widths: [right - x, top - y, uEnd - u, vEnd - v], protocol, index: index++ };
          }
        }
      }
    }
  }
}

function evaluate(model, point, protocol) {
  for (const rule of model.rules) if (allowsMatch(rule, point, protocol)) return rule.action;
  return model.defaultAction;
}

function intersection(first, second) {
  if (first.protocol !== second.protocol && first.protocol !== 3 && second.protocol !== 3) return null;
  const point = first.lower.map((low, dimension) => Math.max(low, second.lower[dimension]));
  if (point.some((value, dimension) => value >= Math.min(first.upper[dimension], second.upper[dimension]))) return null;
  const protocol = first.protocol === 3 ? second.protocol === 3 ? 0 : second.protocol : first.protocol;
  return concrete(point, protocol);
}

function diagnosticsFor(model) {
  const records = model.nativeRules.map((_, index) => ({
    rule_index: index, matched_cells: 0, effective_cells: 0, delete_delta_cells: 0,
    first_effective_packet: null, first_delete_counterexample: null, related: new Set(),
  }));
  const intersections = [];
  const pairs = new Map();
  for (let i = 0; i < model.rules.length; i++) {
    const earlier = model.rules[i];
    for (let j = i + 1; j < model.rules.length; j++) {
      const later = model.rules[j];
      if (model.ordered && earlier.action === later.action) continue;
      const packet = intersection(earlier, later);
      if (!packet) continue;
      if (!model.ordered) {
        records[earlier.index].related.add(later.index);
        records[later.index].related.add(earlier.index);
      } else {
        ensure(intersections.length < limits.overlaps, codes.partition);
        const report = { earlier_rule_index: earlier.index, later_rule_index: later.index, affects_original_decisions: false, packet };
        pairs.set(earlier.index * limits.rules + later.index, report);
        intersections.push(report);
      }
    }
  }
  return { records, pairs, intersections };
}

export function inspect(model) {
  const grid = boundaries(model.domain, [...model.rules, ...model.rejected, ...model.required]);
  const cells = sizeOf(grid);
  ensure(cells <= limits.analysis, codes.partition);
  const { records, pairs, intersections } = diagnosticsFor(model);
  const data = [];
  let original = 0n, forbidden = 0n, requiredTotal = 0n;
  let conflict = null, denied = null;
  for (const cell of pointsOf(grid)) {
    const { point, protocol, widths } = cell;
    const matching = [];
    for (const rule of model.rules) {
      if (allowsMatch(rule, point, protocol)) matching.push(rule);
    }
    const winner = matching[0];
    const allowed = winner ? winner.action : model.defaultAction;
    const potential = matching[1] ? matching[1].action : model.defaultAction;
    for (const rule of matching) {
      const record = records[rule.index];
      record.matched_cells++;
      if (model.ordered && rule !== winner) {
        record.related.add(winner.index);
        const pair = pairs.get(winner.index * limits.rules + rule.index);
        if (pair) pair.affects_original_decisions = true;
        continue;
      }
      record.effective_cells++;
      if (record.first_effective_packet === null) record.first_effective_packet = concrete(point, protocol);
      if (model.ordered ? allowed !== potential : matching.length === 1) {
        record.delete_delta_cells++;
        if (record.first_delete_counterexample === null) record.first_delete_counterexample = concrete(point, protocol);
      }
    }
    const bad = model.rejected.find(region => allowsMatch(region, point, protocol));
    const need = model.required.find(region => allowsMatch(region, point, protocol));
    const target = allowed && !bad;
    data.push(target);
    if (allowed || need) {
      let volume = 1n;
      for (const width of widths) volume *= BigInt(width);
      if (allowed) original += volume;
      if (allowed && bad) forbidden += volume;
      if (need) {
        requiredTotal += volume;
        if (bad && !conflict) conflict = { required_flow_id: need.id, forbidden_exposure_id: bad.id, packet: concrete(point, protocol) };
        if (!allowed && !denied) denied = { required_flow_id: need.id, forbidden_exposure_id: null, packet: concrete(point, protocol) };
      }
    }
  }
  const diagnostics = records.map(({ related, ...fields }) => ({
    ...fields, shadowed: model.ordered && fields.effective_cells === 0, redundant: fields.delete_delta_cells === 0,
    partially_shadowed: model.ordered && fields.effective_cells > 0 && fields.effective_cells < fields.matched_cells,
    covering_rule_indices: Array.from(related).sort((a, b) => a - b),
  }));
  return { grid, cells, data, original, forbidden, requiredTotal, conflict, denied, diagnostics, intersections };
}

export function decisionIndex(grid) {
  const ports = (grid[2].length - 1) * (grid[3].length - 1);
  const row = ports * 2 + 2;
  function intervalOf(axis, point) {
    const cuts = grid[axis];
    let lo = 0;
    let hi = cuts.length - 1;
    while (hi - lo > 1) {
      const middle = (hi + lo) >>> 1;
      if (point < cuts[middle]) hi = middle;
      else lo = middle;
    }
    return lo;
  }
  return (point, protocol) => {
    const destinationBands = grid[1].length - 1;
    const ipPair = intervalOf(0, point[0]) * destinationBands + intervalOf(1, point[1]);
    if (protocol >= 2) return ipPair * row + ports * 2 + protocol - 2;
    return ipPair * row + protocol * ports + intervalOf(2, point[2]) * (grid[3].length - 1) + intervalOf(3, point[3]);
  };
}

export function verifyRelation(original, proposed) {
  const grid = boundaries(original.domain, [...original.rules, ...original.rejected, ...original.required, ...proposed.rules]);
  ensure(sizeOf(grid) <= limits.audit, codes.proof);
  for (const { point, protocol } of pointsOf(grid)) {
    const allowed = evaluate(original, point, protocol);
    const removed = original.rejected.some(region => allowsMatch(region, point, protocol));
    const needed = original.required.some(region => allowsMatch(region, point, protocol));
    const after = evaluate(proposed, point, protocol);
    ensure(after === (allowed && !removed) && (!needed || after), codes.inconsistent);
  }
}
