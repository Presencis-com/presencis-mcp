import { BOUNDS, LIMIT, count, patchText, plain, requireAirlock, safeKey, size, unicode } from './airlock-contract.mjs';
import { normalizedLabel } from './airlock-normalize.mjs';

export function jsonBudget(code = BOUNDS) {
  let nodes = 0;
  return {
    take(depth) { requireAirlock(++nodes <= LIMIT.nodes && depth <= LIMIT.depth, code); },
    width(length, limit) { requireAirlock(length <= limit, code); },
  };
}

// Lexemes retain string offsets for embedded documents. The caller chooses the wire number policy.
export function parseAirlockJson(raw, {
  code = 'invalid_airlock_json', budget = jsonBudget(), depth = 0, strictNumbers = false,
  maxBytes = LIMIT.request, bounds = BOUNDS,
} = {}) {
  requireAirlock(unicode(raw), code);
  requireAirlock(raw.length <= maxBytes && size(raw) <= maxBytes, bounds);
  const space = /[ \t\r\n]*/y;
  const scalar = /true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
  let i = 0;
  const skip = () => { space.lastIndex = i; space.exec(raw); i = space.lastIndex; };
  function take(c) {
    skip();
    if (raw[i] !== c) return false;
    i++;
    return true;
  }
  function string() {
    const start = i;
    requireAirlock(raw[i++] === '"', code);
    while (i < raw.length) {
      const c = raw[i++];
      if (c === '\\') i++;
      else if (c === '"') {
        let value;
        try { value = JSON.parse(raw.slice(start, i)); } catch { requireAirlock(false, code); }
        requireAirlock(unicode(value), code);
        return { value, start: start + 1, end: i - 1 };
      }
    }
    requireAirlock(false, code);
  }
  function read(level) {
    budget.take(level);
    skip();
    if (raw[i] === '"') return string();
    if (take('{')) {
      const value = Object.create(null);
      const members = new Map();
      if (!take('}')) {
        do {
          skip();
          const key = string().value;
          requireAirlock(safeKey(key) && !members.has(key), code);
          budget.take(level + 1);
          budget.width(size(key), LIMIT.key);
          budget.width(members.size + 1, LIMIT.properties);
          requireAirlock(take(':'), code);
          const node = read(level + 1);
          members.set(key, node);
          value[key] = node.value;
        } while (take(','));
        requireAirlock(take('}'), code);
      }
      return { value, members };
    }
    if (take('[')) {
      const items = [];
      if (!take(']')) {
        do {
          budget.width(items.length + 1, LIMIT.array);
          items.push(read(level + 1));
        } while (take(','));
        requireAirlock(take(']'), code);
      }
      return { value: items.map(node => node.value), items };
    }
    scalar.lastIndex = i;
    const token = scalar.exec(raw)?.[0];
    requireAirlock(token !== undefined, code);
    i = scalar.lastIndex;
    const value = JSON.parse(token);
    if (typeof value === 'number') {
      const [mantissa, exponent = '0'] = token.toLowerCase().split('e');
      const fraction = (mantissa.split('.')[1]?.length ?? 0) - Number(exponent);
      const digits = mantissa.replace(/[-.]/g, '');
      requireAirlock(Number.isSafeInteger(value) && (!Object.is(value, -0)) &&
        !(fraction > 0 && /[1-9]/.test(digits.slice(-fraction))) &&
        (!strictNumbers || !/[.eE]/.test(token)), code);
    }
    return { value };
  }
  const result = read(depth);
  skip();
  requireAirlock(i === raw.length, code);
  return result;
}

export function embeddedStringEdits(raw, node, edits) {
  if (!edits.length) return [];
  const offsets = [node.start];
  for (let i = node.start; i < node.end;) {
    i += raw[i] !== '\\' ? 1 : raw[i + 1] === 'u' ? 6 : 2;
    offsets.push(i);
  }
  return edits.map(({ start, end, value }) => ({
    start: offsets[start], end: offsets[end], value: JSON.stringify(value).slice(1, -1),
  }));
}

export function walkJson(value, visit, budget, depth = 0, context = '', code = 'invalid_airlock_json') {
  budget.take(depth);
  if (typeof value === 'string') return patchText(value, visit(value, context));
  if (Array.isArray(value)) {
    budget.width(value.length, LIMIT.array);
    return Array.from(value, entry => walkJson(entry, visit, budget, depth + 1, context, code));
  }
  if (plain(value)) {
    const keys = Object.keys(value).sort();
    budget.width(keys.length, LIMIT.properties);
    const copy = Object.create(null);
    for (const key of keys) {
      requireAirlock(safeKey(key) && unicode(key), code);
      budget.take(depth + 1);
      budget.width(size(key), LIMIT.key);
      visit(key, '', 'structural');
      copy[key] = walkJson(value[key], visit, budget, depth + 1, normalizedLabel(key), code);
    }
    return copy;
  }
  if (typeof value === 'number') {
    requireAirlock(Number.isSafeInteger(value) && !Object.is(value, -0), code);
    visit(String(value), context, 'numeric');
  } else requireAirlock(value === null || typeof value === 'boolean', code);
  return value;
}

export function canonicalJson(value) {
  if (value === null || typeof value === 'boolean' || unicode(value) ||
      (typeof value === 'number' && count(Math.abs(value), Number.MAX_SAFE_INTEGER) && !Object.is(value, -0))) {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  requireAirlock(plain(value));
  return '{' + Object.keys(value).sort().map(key => {
    requireAirlock(unicode(key) && safeKey(key));
    return JSON.stringify(key) + ':' + canonicalJson(value[key]);
  }).join(',') + '}';
}
