import { addressOf, compareCells, insist, rectangle, split } from './excel-model-compile-input.mjs';
import { graphFor } from './excel-model-compile-graph.mjs';
import { LIMITS } from './excel-model-compile-schema.mjs';

const operators = {
  add: ['+', 2], subtract: ['-', 2], multiply: ['*', 3], divide: ['/', 3], compare: [null, 1],
};
function relativeShape(tree, offset, sheet, cells) {
  function project(ref) {
    const col = ref.lockCol ? ref.col : ref.col + offset.col;
    const row = ref.lockRow ? ref.row : ref.row + offset.row;
    return { ...ref, col, row };
  }
  function render(part) {
    if (part.start) {
      const start = project(part.start), end = part.end ? project(part.end) : start;
      const tab = part.explicit ?? sheet;
      const a = addressOf(start), b = addressOf(end);
      insist(rectangle(tab, start, end).every(key => cells.has(key)));
      return [(part.explicit ? part.explicit + '!' : '') + a + (part.end ? ':' + b : ''), 5];
    }
    if (part.op === 'decimal') return [part.value, 5];
    if (part.op === 'boolean') return [part.value ? 'TRUE' : 'FALSE', 5];
    if (part.op === 'parameter') return [part.name, 5];
    const args = part.children.map(render);
    if (part.op === 'call') return [part.name + '(' + args.map(arg => arg[0]).join(',') + ')', 5];
    const format = ([value, rank], parent) => rank < parent ? '(' + value + ')' : value;
    if (part.op === 'negate' || part.op === 'positive') return [
      (part.op === 'negate' ? '-' : '+') + format(args[0], 4), 4,
    ];
    const [symbol, rank] = operators[part.op];
    return [format(args[0], rank) + (symbol ?? part.comparator) + format(args[1], rank + 1), rank];
  }
  try {
    return '=' + render(tree)[0];
  } catch {
    return null;
  }
}
const offsetKey = (cell, col, row) => cell.sheet + '!' + addressOf({ col, row });
function neighbors(from, model, graph) {
  const to = split(from), pairs = [];
  for (const dim of ['row', 'col']) {
    const ceiling = dim === 'row' ? LIMITS.rows : LIMITS.columns;
    if (to[dim] <= 1 || to[dim] >= ceiling) continue;
    const positions = [-1, 1].map(delta => ({ ...to, [dim]: to[dim] + delta }));
    const support = positions.map(pos => offsetKey(to, pos.col, pos.row));
    const ast = support.map(key => graph.programs.get(key)?.ast);
    if (ast.some(tree => !tree)) continue;
    const candidates = ast.map((tree, i) => relativeShape(tree, {
      col: to.col - positions[i].col, row: to.row - positions[i].row,
    }, to.sheet, model.cells));
    if (candidates[0] !== null && candidates[0] === candidates[1]) pairs.push({ after: candidates[0], support });
  }
  return pairs;
}
export const item = (phase, code, severity, cell = null, scenario = null, evidence = [], parameter = null) =>
  ({ phase, code, severity, cell, parameter, scenario, evidence });

export function structural(model, graph, phase) {
  const findings = [], proposals = [];
  const note = (code, severity, cell, evidence = []) => findings.push(item(phase, code, severity, cell, null, evidence));
  for (const cycle of graph.witnesses) note('circular_reference', 'error', cycle.path[0], cycle.path);
  for (const name of graph.unused) findings.push(item(phase, 'unused_parameter', 'warning', null, null, [], name));
  for (const name of graph.orphaned) findings.push(item(phase, 'orphaned_parameter', 'warning', null, null, [], name));
  for (const cell of graph.keys) {
    const tree = graph.programs.get(cell).ast, before = model.cells.get(cell), at = split(cell);
    if (!tree) {
      const alternatives = neighbors(cell, model, graph);
      if (alternatives.length) {
        const supporting_cells = [...new Set(alternatives.flatMap(pair => pair.support))].sort(compareCells);
        if (alternatives.some(pair => pair.after !== alternatives[0].after)) note('ambiguous_formula_pattern', 'review', cell, supporting_cells);
        else {
          note('hardcoded_override', 'review', cell, supporting_cells);
          proposals.push({
            kind: 'restore_formula', cell, before: before.value, after: alternatives[0].after,
            supporting_cells, evidence_code: 'hardcoded_override',
          });
        }
      }
    }
    const target = model.sums.get(cell);
    const single = tree?.op === 'call' && tree.name === 'SUM' && tree.children.length === 1 ? tree.children[0] : null;
    const range = single?.op === 'range' ? single : null;
    const actualSheet = range ? range.explicit ?? at.sheet : null;
    if (target) {
      const intended = new Set(target.members);
      const actual = new Set(range?.cells);
      if (actual.size === intended.size && [...actual].every(member => intended.has(member))) continue;
      const inside = range && [...actual].every(member => intended.has(member));
      const missing = inside ? target.members.filter(key => !actual.has(key)) : [];
      const code = missing.length ? 'truncated_sum' : 'sum_boundary_mismatch';
      note(code, 'review', cell, missing.length ? missing : [target.expected]);
      if (!missing.length) continue;
      const { begin, end } = target;
      const axis = begin.col === end.col || begin.row === end.row;
      const starts = range.start.row === begin.row && range.start.col === begin.col;
      const ends = range.end.row === end.row && range.end.col === end.col;
      if (axis && starts !== ends) {
        const left = addressOf({ ...range.start, col: begin.col, row: begin.row });
        const right = addressOf({ ...range.end, col: end.col, row: end.row });
        const qualifier = range.explicit || (actualSheet === at.sheet ? '' : actualSheet);
        proposals.push({
          kind: 'extend_sum', cell, before: before.formula, supporting_cells: missing,
          after: '=SUM(' + (qualifier ? qualifier + '!' : '') + left + ':' + right + ')', evidence_code: code,
        });
      }
    } else if (range && actualSheet === at.sheet) {
      const vertical = at.col === range.start.col && at.col === range.end.col && at.row - range.end.row === 2;
      const horizontal = at.row === range.start.row && at.row === range.end.row && at.col - range.end.col === 2;
      if (vertical || horizontal) {
        const gap = offsetKey(at, at.col - Number(horizontal), at.row - Number(vertical));
        if (model.cells.has(gap)) note('possible_truncated_sum', 'warning', cell, [gap]);
      }
    }
  }
  return { findings, proposals };
}

export function authorized(source, model, graph, proposals) {
  const requests = [...source.repairs].sort((a, b) => compareCells(a.cell, b.cell));
  const matched = requests.map(row => proposals.find(offer =>
    offer.cell === row.cell && offer.before === row.expected_before && offer.kind === row.kind));
  const reject = reason => ({
    model, graph, applied: [],
    refused: requests.map((row, i) => ({ ...row, reason: reason ?? (matched[i] ? 'batch_conflict' : 'no_matching_candidate') })),
  });
  if (!requests.length) return { model, graph, applied: [], refused: [] };
  if (graph.witnesses.length) return reject('existing_cycle');
  if (matched.includes(undefined)) return reject(undefined);
  const revised = { ...model, cells: new Map(model.cells) };
  for (const candidate of matched) revised.cells.set(candidate.cell, {
    address: model.cells.get(candidate.cell).address, formula: candidate.after,
  });
  const rebuilt = graphFor(revised, source);
  return rebuilt.witnesses.length ? reject('introduced_cycle') : {
    model: revised, graph: rebuilt, applied: matched, refused: [],
  };
}
