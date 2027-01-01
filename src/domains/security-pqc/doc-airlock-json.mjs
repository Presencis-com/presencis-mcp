import { createHash } from 'node:crypto';
import { INVALID, LIMIT, bytes, dangerousKey, exactInt, limits, object, scalars } from './doc-airlock-schema.mjs';

export class AirlockInputError extends Error {
  constructor(code = INVALID) { super(code); }
}
export class GrammarError extends Error {
  constructor(code, start, end) {
    super(code);
    Object.assign(this, { start, end });
  }
}
export function bad(start, end, code = 'delimiter') { throw new GrammarError(code, start, end); }
const reject = () => { throw new AirlockInputError(); };

export function canonicalJson(value) {
  if (value === null || typeof value === 'boolean') return String(value);
  if (typeof value === 'number' && exactInt(value)) return String(value);
  if (typeof value === 'string' && scalars(value)) return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + [...value].map(canonicalJson).join(',') + ']';
  if (object(value)) {
    return '{' + Object.keys(value).sort().map(key => canonicalJson(key) + ':' + canonicalJson(value[key])).join(',') + '}';
  }
  return reject();
}
export const sha256 = value => createHash('sha256').update(value, 'utf8').digest('hex');
export const jsonHash = value => sha256(canonicalJson(value));

const numberToken = /^(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?$/;
function integerToken(raw) {
  const [, sign, whole, fraction = '', exponent = '0'] = numberToken.exec(raw);
  const result = Number(raw);
  if (!exactInt(result)) return null;
  const coefficient = (whole + fraction).replace(/^0+/, '');
  if (!coefficient) return result;
  const shift = Number(exponent) - fraction.length;
  const places = coefficient.length + shift;
  if (!Number.isSafeInteger(shift) || places < 1 || places > 16) return null;
  if (shift < 0 && /[1-9]/.test(coefficient.substring(places))) return null;
  const integer = shift < 0 ? coefficient.substring(0, places) : coefficient.padEnd(places, '0');
  return String(result) === sign + integer ? result : null;
}

const scalarToken = /true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
const blank = /[ \t\r\n]*/y;
const stringPart = /\\u[dD][89aAbB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\["\\/bfnrt]|[^"\\\x00-\x1f]/uy;

export function decodeQuoted(source, start, bound = source.length, mapped = true) {
  const scan = new RegExp(stringPart);
  const view = [];
  let text = '';
  for (let from = start + 1; from < bound;) {
    if (source[from] === '"') return { text, view, end: from + 1 };
    scan.lastIndex = from;
    const raw = scan.exec(source)?.[0];
    if (!raw || scan.lastIndex > bound) bad(from, from + 1);
    const value = raw[0] === '\\' ? JSON.parse('"' + raw + '"') : raw;
    if (!scalars(value)) bad(from, from + 1);
    const end = scan.lastIndex;
    if (mapped) view.push({ value, start: from, end });
    text += value;
    from = end;
  }
  bad(start, start + 1);
}

export function readJson(source, { unit, count, limit, outer = false }) {
  const lexer = new RegExp(scalarToken);
  const skip = new RegExp(blank);
  const frames = [];
  let cursor = 0;
  let root;
  let occupied = false;
  const malformed = () => bad(cursor, cursor + 1);
  function place(value) {
    const frame = frames.at(-1);
    if (!frame) {
      root = value;
      occupied = true;
      return;
    }
    if (outer && frame.map) frame.container[frame.key] = value;
    if (outer && !frame.map) frame.container.push(value);
    frame.step = 'separator';
  }
  while (true) {
    skip.lastIndex = cursor;
    skip.exec(source);
    cursor = skip.lastIndex;
    const start = cursor;
    const char = source[cursor];
    const frame = frames.at(-1);
    if (!frame && occupied) {
      if (char === undefined) break;
      bad(cursor, source.length, /^[{[<"]/.test(char) ? 'polyglot' : 'delimiter');
    }
    if (frame) {
      if (char === frame.close && ['initial', 'separator'].includes(frame.step)) {
        cursor++;
        count();
        frames.pop();
        continue;
      }
      if (frame.step === 'separator') {
        if (char !== ',') malformed();
        cursor++;
        count();
        frame.step = frame.map ? 'key' : 'value';
        continue;
      }
      if (frame.step === 'colon') {
        if (char !== ':') malformed();
        cursor++;
        count();
        frame.step = 'value';
        continue;
      }
      if (frame.map && ['initial', 'key'].includes(frame.step)) {
        if (char !== '"') malformed();
        if (++frame.length > limits.members) limit();
        const key = decodeQuoted(source, cursor, source.length, !outer);
        cursor = key.end;
        if (bytes(key.text) > limits.key) limit();
        unit(start, cursor, 'key', key.view);
        if (dangerousKey(key.text) || frame.keys.has(key.text)) bad(start, cursor, 'unsupported');
        frame.keys.add(key.text);
        frame.key = key.text;
        frame.step = 'colon';
        continue;
      }
      if (!frame.map && ++frame.length > limits.items) limit();
    }
    if (char === '{' || char === '[') {
      if (frames.length >= limits.depth) limit();
      cursor++;
      count();
      const map = char === '{';
      const container = map ? Object.create(null) : [];
      place(container);
      frames.push({ map, container, keys: new Set(), close: map ? '}' : ']', step: 'initial', length: 0 });
      continue;
    }
    if (char === '"') {
      const item = decodeQuoted(source, cursor, source.length, !outer);
      cursor = item.end;
      unit(start, cursor, 'value', item.view);
      place(item.text);
      continue;
    }
    lexer.lastIndex = cursor;
    const raw = lexer.exec(source)?.[0];
    if (!raw) malformed();
    cursor = lexer.lastIndex;
    const numeric = /^[-0-9]/.test(raw);
    const value = numeric ? integerToken(raw) : JSON.parse(raw);
    if (numeric && value === null) bad(start, cursor, 'unsupported');
    const view = numeric && raw !== String(value) ? Array.from(String(value), value => ({ value, start, end: cursor })) : undefined;
    unit(start, cursor, 'value', view);
    place(value);
  }
  return root;
}

export function parseLocalJson(raw) {
  try {
    return readJson(raw, { outer: true, unit() {}, count() {}, limit() { throw new AirlockInputError(LIMIT); } });
  } catch (error) {
    if (error instanceof GrammarError) reject();
    throw error;
  }
}
