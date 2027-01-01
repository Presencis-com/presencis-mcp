import { FUNCTIONS, LIMITS, request } from './excel-model-compile-schema.mjs';

export function insist(condition) {
  if (!condition) throw new Error('Invalid spreadsheet model evidence.');
}
export const compare = (a, b) => a === b ? 0 : a < b ? -1 : 1;
export const sorted = (rows, field) => [...rows].sort((a, b) => compare(a[field], b[field]));
export const bytes = text => new TextEncoder().encode(text).length;

const regexes = new Map();
export function matchesShape(value, schema) {
  if (Object.hasOwn(schema, 'const') && schema.const !== value) return false;
  if (schema.enum && !schema.enum.includes(value)) return false;
  if (schema.not && matchesShape(value, schema.not)) return false;
  if (schema.oneOf && schema.oneOf.reduce((n, option) => n + Number(matchesShape(value, option)), 0) !== 1) return false;
  if (schema.properties) {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
    if (schema.required?.some(key => !Object.hasOwn(value, key))) return false;
    for (const [key, member] of Object.entries(schema.properties)) {
      if (Object.hasOwn(value, key) && !matchesShape(value[key], member)) return false;
    }
    return schema.additionalProperties !== false || Object.keys(value).every(key => Object.hasOwn(schema.properties, key));
  }
  if (schema.minItems !== undefined && !(Array.isArray(value) && value.length >= schema.minItems) ||
      schema.maxItems !== undefined && !(Array.isArray(value) && value.length <= schema.maxItems)) return false;
  switch (schema.type) {
    case 'null': return value === null;
    case 'boolean': return value === true || value === false;
    case 'integer':
      return Number.isSafeInteger(value) && !Object.is(value, -0) && value >= schema.minimum && value <= schema.maximum;
    case 'array':
      return Array.isArray(value) && (!schema.uniqueItems || new Set(value).size === value.length) &&
        Array.from(value, (item, i) => Object.hasOwn(value, i) && matchesShape(item, schema.items)).every(Boolean);
    case 'string': {
      if (typeof value !== 'string' || !(value.length >= (schema.minLength ?? 0) && value.length <= (schema.maxLength ?? Infinity))) return false;
      if (!schema.pattern) return true;
      if (!regexes.has(schema.pattern)) regexes.set(schema.pattern, new RegExp(schema.pattern, 'u'));
      return regexes.get(schema.pattern).test(value);
    }
    default: return true;
  }
}
export function point(address) {
  const m = /^(\$?)(A[A-Z]|[A-Z])(\$?)([1-9][0-9]{0,2})$/u.exec(address);
  insist(m !== null && m[0] === address);
  const letters = m[2];
  return {
    col: letters.charCodeAt(letters.length - 1) - 64 + (letters.length - 1) * 26,
    row: Number(m[4]), lockCol: m[1] === '$', lockRow: m[3] === '$',
  };
}
export function addressOf({ col, row, lockCol = false, lockRow = false }) {
  insist(col >= 1 && col <= LIMITS.columns && row >= 1 && row <= LIMITS.rows);
  const colText = (col > 26 ? 'A' : '') + String.fromCharCode(65 + (col - 1) % 26);
  return (lockCol ? '$' : '') + colText + (lockRow ? '$' : '') + row;
}
export function split(cell) {
  const bang = cell.indexOf('!');
  return { sheet: cell.slice(0, bang), ...point(cell.slice(bang + 1)) };
}
export function compareCells(a, b) {
  if (!a || !b || a === b) return compare(a, b);
  const p = split(a), q = split(b);
  return compare(p.sheet, q.sheet) || p.row - q.row || p.col - q.col;
}
export function rectangle(sheet, a, b, counters) {
  const width = b.col - a.col + 1, height = b.row - a.row + 1;
  insist(width > 0 && height > 0 && width * height <= LIMITS.range);
  if (counters) insist((counters.expanded += width * height) <= LIMITS.expanded);
  return Array.from({ length: width * height }, (_, i) => sheet + '!' + addressOf({
    col: a.col + i % width, row: a.row + Math.floor(i / width),
  }));
}
function unique(items, key) {
  insist(new Set(items.map(item => item[key])).size === items.length);
}
export function admit(source, canonicalize) {
  insist(matchesShape(source, request) && bytes(canonicalize(source)) <= LIMITS.source);
  const cells = new Map(), parameters = new Map(), sums = new Map();
  unique(source.sheets, 'name');
  unique(source.parameters, 'name');
  for (const { name, value } of source.parameters) {
    insist(!/^[A-Z]{1,3}[0-9]+$/u.test(name) && ![...FUNCTIONS, 'TRUE', 'FALSE'].includes(name));
    parameters.set(name, value);
  }
  for (const sheet of source.sheets) {
    unique(sheet.cells, 'address');
    for (const cell of sheet.cells) {
      insist(cells.size < LIMITS.cells);
      cells.set(sheet.name + '!' + cell.address, cell);
    }
  }
  unique(source.outputs, 'cell');
  unique(source.repairs, 'cell');
  unique(source.sum_checks, 'cell');
  unique(source.guardrails, 'id');
  unique(source.scenarios, 'id');
  for (const { cell } of [...source.outputs, ...source.repairs, ...source.sum_checks]) insist(cells.has(cell));
  for (const guard of source.guardrails) {
    insist(guard.kind === 'min_balance' ? cells.has(guard.balance) : cells.has(guard.revenue) && cells.has(guard.cost));
  }
  for (const { overrides } of source.scenarios) {
    unique(overrides, 'name');
    insist(overrides.every(item => parameters.has(item.name)));
  }
  const counters = { expanded: 0 };
  for (const row of source.sum_checks) {
    const [first, last] = row.expected.split(':');
    const begin = split(first), end = point(last);
    const members = rectangle(begin.sheet, begin, end, counters);
    insist(members.every(member => cells.has(member)));
    sums.set(row.cell, { begin, end, members, expected: row.expected });
  }
  return { cells, parameters, sums, checkExpansion: counters.expanded };
}
