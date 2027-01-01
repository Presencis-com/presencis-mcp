import { bytes, dangerousKey, limits } from './doc-airlock-schema.mjs';
import { bad, decodeQuoted, readJson } from './doc-airlock-json.mjs';

export const asciiLower = text => text.replace(/[A-Z]/g, letter => String.fromCharCode(letter.charCodeAt(0) + 32));
export const textOf = view => view.map(atom => atom.value).join('');
export function coordinates(source) {
  const index = new Map([[0, 0]]);
  let units = 0;
  let octets = 0;
  for (const scalar of source) {
    units += scalar.length;
    octets += bytes(scalar);
    index.set(units, octets);
  }
  return index;
}

export function atoms(source, start, end) {
  let pos = start;
  return Array.from(source.slice(start, end), value => {
    const atom = { value, start: pos, end: pos + value.length };
    pos = atom.end;
    return atom;
  });
}

function physicalLines(source) {
  const spans = [];
  let start = 0;
  for (const separator of source.matchAll(/\r\n|[\r\n]/g)) {
    spans.push([start, separator.index]);
    start = separator.index + separator[0].length;
  }
  if (start < source.length) spans.push([start, source.length]);
  return spans;
}

function plain(source, { unit }) {
  for (const [start, end] of physicalLines(source)) unit(start, end, 'text');
}

function doubled(raw, start, pattern) {
  return Array.from(raw.slice(1, -1).matchAll(pattern), ({ index, 0: value }) => ({
    value: value.length === 2 && value[0] === raw[0] ? raw[0] : value,
    start: start + 1 + index, end: start + 1 + index + value.length,
  }));
}

function yaml(source, { unit, limit }) {
  const keys = new Set();
  for (const [start, end] of physicalLines(source)) {
    const line = source.slice(start, end);
    const pair = /^([a-z][a-z0-9_-]*): +(.+)$/i.exec(line);
    if (!pair?.[2].trim() || line.includes('\t')) bad(start, end, 'unsupported');
    const [, key, value] = pair;
    if (keys.has(key) || dangerousKey(key)) bad(start, start + key.length, 'unsupported');
    if (keys.size === limits.members || bytes(key) > limits.key) limit();
    keys.add(key);
    const offset = end - value.length;
    unit(start, start + key.length, 'key');
    if (value.startsWith('"')) {
      const decoded = decodeQuoted(source, offset, end);
      if (/[^ ]/.test(source.slice(decoded.end, end))) bad(decoded.end, end, 'unsupported');
      unit(offset, decoded.end, 'value', decoded.view);
    } else if (value.startsWith("'")) {
      const raw = /^'(?:[^']|'')*'(?!')/.exec(value)?.[0];
      if (!raw || /[^ ]/.test(value.slice(raw.length))) bad(offset, end);
      unit(offset, offset + raw.length, 'value', doubled(raw, offset, /''|[\s\S]/gu));
    } else {
      const scalar = value.trimEnd();
      const numeric = /^-?\d/.test(scalar) && /^[+-]?[0-9.eE+-]+$/.test(scalar);
      if (/^[!&*|>{[<%@#\x60]|^[-?:](?: |$)| #|:(?: |$)|[\[\]{},]/.test(scalar) ||
          (numeric && (!/^-?(?:0|[1-9]\d*)$/.test(scalar) ||
          !Number.isSafeInteger(Number(scalar)) || scalar === '-0'))) bad(offset, end, 'unsupported');
      unit(offset, end, 'value');
    }
  }
}

function csv(source, { unit, limit }) {
  const field = /"(?:[^"]|"")*"(?!")|[^",\r\n]*/y;
  let cursor = 0;
  let shapes = 0;
  let expected;
  let separator;
  let cells = 0;
  let rows = 0;
  do {
    const start = cursor;
    if (++cells > limits.cells || ++shapes > limits.columns) limit();
    field.lastIndex = cursor;
    const token = field.exec(source)[0];
    if (!token && source[start] === '"') bad(start, source.length);
    cursor = field.lastIndex;
    const after = source[cursor];
    unit(start, cursor, 'cell', token[0] === '"' ? doubled(token, start, /""|[\s\S]/gu) : undefined);
    if (after === ',') {
      cursor++;
      continue;
    }
    if (expected !== undefined && shapes !== expected) bad(start, cursor);
    expected = shapes;
    if (++rows > limits.rows) limit();
    if (after === undefined) return;
    const lineEnd = source.slice(cursor, cursor + 2) === '\r\n' ? '\r\n' : after;
    if ((lineEnd !== '\r\n' && lineEnd !== '\n') || (separator && lineEnd !== separator)) {
      bad(cursor, cursor + lineEnd.length);
    }
    separator = lineEnd;
    cursor += lineEnd.length;
    shapes = 0;
    if (cursor === source.length) return;
  } while (true);
}

const elements = {
  html: new Set(('p div span section article header footer h1 h2 h3 h4 h5 h6 ul ol li blockquote ' +
    'strong em b i u small pre code br hr table thead tbody tfoot tr th td a img').split(' ')),
  svg: new Set('svg g title desc text tspan path rect circle ellipse line polyline polygon'.split(' ')),
};
const script = /^(?:script|iframe|frame|frameset|object|embed|applet|style|link)$/;
const active = /^(?:script|animate|animatemotion|animatetransform|set|discard|foreignobject|use|image|filter|feimage|a|style|mpath)$/;
const preamble = /^<\?xml[ \t\r\n]+version[ \t\r\n]*=[ \t\r\n]*(?:"1\.0"|'1\.0')[ \t\r\n]+encoding[ \t\r\n]*=[ \t\r\n]*(?:"[Uu][Tt][Ff]-8"|'[Uu][Tt][Ff]-8')[ \t\r\n]*\?>/;
const name = /^[A-Za-z_][A-Za-z0-9_.:-]*/;
const visibleSvg = /^(?:title|desc|text|tspan)$/;
const voidHtml = /^(?:br|hr|img)$/;
const entityMap = new Map([['amp', '&'], ['apos', "'"], ['gt', '>'], ['lt', '<'], ['quot', '"']]);
const attributeName = /^[ \t\r\n]+([A-Za-z_][A-Za-z0-9_.:-]*)/;
const resource = /^(?:[^:]+:)?(?:href|src|srcset|action|formaction|poster|background|cite|data|longdesc|usemap)$/;

function entityView(source, start, end, note) {
  const raw = source.slice(start, end);
  const decoded = [];
  let pos = start;
  for (const match of raw.matchAll(/&(?:#(?:[0-9]{1,8}|x[0-9a-fA-F]{1,8})|[A-Za-z][A-Za-z0-9]{0,31});|&/g)) {
    const from = start + match.index;
    const to = from + match[0].length;
    decoded.push(...atoms(source, pos, from));
    const token = match[0].slice(1, -1);
    let value = entityMap.get(token);
    if (token.startsWith('#')) {
      const point = token[1] === 'x' ? Number('0x' + token.slice(2)) : Number(token.slice(1));
      if (point > 0 && point < 0x110000 && (point < 0xd800 || point > 0xdfff)) value = String.fromCodePoint(point);
    }
    if (value === undefined) {
      note('entity', from, to);
      decoded.push(...atoms(source, from, to));
    } else decoded.push({ value, start: from, end: to });
    pos = to;
  }
  return decoded.concat(atoms(source, pos, end));
}

export function attributeRole(attribute) {
  const key = asciiLower(attribute.key);
  if (attribute.standardNamespace) return 'namespace';
  if (/^on/.test(key)) return 'event';
  if (resource.test(key)) return 'destination';
  return key === 'style' ? 'style' : 'attribute';
}

function markup(source, format, { unit, count, limit, note }) {
  const html = format === 'html';
  const svg = format === 'svg';
  const open = [];
  const declaration = format === 'xml' ? source.match(preamble)?.[0] : '';
  let offset = declaration?.length ?? 0;
  if (offset) count();
  let hasRoot = false;
  while (offset < source.length) {
    const start = offset;
    if (source[start] !== '<') {
      const next = source.indexOf('<', offset);
      offset = next === -1 ? source.length : next;
      const view = entityView(source, start, offset, note);
      const raw = source.slice(start, offset);
      if (!html && !open.length && /[^ \t\r\n]/.test(raw)) bad(start, offset);
      if (format === 'xml' && raw.includes(']]>')) bad(start, offset);
      unit(start, offset, html || (open.length && (!svg || visibleSvg.test(open.at(-1)))) ? 'text' : 'inactive', view);
      continue;
    }
    const rest = source.slice(offset);
    if (rest.startsWith('<!--')) bad(start, Math.max(start + 4, source.indexOf('-->', start + 4) + 3), 'hidden');
    if (/^<!(?:doctype|entity)\b/i.test(rest)) bad(start, source.length, 'entity');
    if (/^<[!?]/.test(rest)) bad(start, source.length, 'unsupported');
    const closing = rest[1] === '/';
    const nameStart = start + (closing ? 2 : 1);
    const rawName = name.exec(source.slice(nameStart))?.[0];
    if (!rawName) bad(nameStart, nameStart + 1);
    const element = html ? asciiLower(rawName) : rawName;
    const nameEnd = nameStart + rawName.length;
    offset = nameEnd;
    const folded = asciiLower(element);
    if (closing) {
      offset += /^[ \t\r\n]*/.exec(source.slice(offset))[0].length;
      if (source[offset++] !== '>' || open.pop() !== element) bad(start, offset);
      unit(start, offset, 'syntax');
      continue;
    }
    if (script.test(folded)) note('script', start, nameEnd);
    if (svg && active.test(folded)) note('svg_active', start, nameEnd);
    if ((html && /^(?:svg|math|html|body)$/.test(folded)) || (format === 'xml' && /^(?:svg|html)$/.test(folded))) {
      note('polyglot', start, nameEnd);
    }
    if ((html && !elements.html.has(element) && !script.test(folded)) ||
        (svg && !elements.svg.has(element) && !active.test(folded)) || element.includes(':')) {
      note('unsupported', nameStart, nameEnd);
    }
    if (!html && !open.length) {
      if (hasRoot || (svg && element !== 'svg')) note('polyglot', start, nameEnd);
      hasRoot = true;
    }

    const attrs = [];
    const used = new Set();
    let self = false;
    while (true) {
      const tail = source.slice(offset);
      const finish = /^[ \t\r\n]*(\/?>)/.exec(tail);
      if (finish) {
        offset += finish[0].length;
        self = finish[1] === '/>';
        break;
      }
      const attr = attributeName.exec(tail);
      if (!attr) {
        const at = offset + /^[ \t\r\n]*/.exec(tail)[0].length;
        bad(at, at + 1);
      }
      const lower = asciiLower(attr[1]);
      const key = html ? lower : attr[1];
      const keyEnd = offset + attr[0].length;
      const attrStart = keyEnd - key.length;
      if (used.has(key)) bad(attrStart, keyEnd);
      if (used.size === limits.attributes) limit();
      used.add(key);
      count();
      const after = /^[ \t\r\n]*(?:=[ \t\r\n]*)?/.exec(source.slice(keyEnd))[0];
      const quoteAt = keyEnd + after.length;
      if (!after.includes('=') && /^(?:hidden|inert|aria-hidden|type)$/.test(lower)) note('hidden', attrStart, keyEnd);
      const quote = source[quoteAt];
      if (!after.includes('=') || (quote !== '"' && quote !== "'")) bad(attrStart, quoteAt + 1);
      const valueStart = quoteAt + 1;
      const close = source.indexOf(quote, valueStart);
      if (close < 0) bad(attrStart, source.length);
      offset = close + 1;
      const valueEnd = offset - 1;
      const valueRaw = source.slice(valueStart, close);
      if (bytes(valueRaw) > limits.attribute) limit();
      if (valueRaw.includes('<')) note('delimiter', valueStart, valueEnd);
      const view = entityView(source, valueStart, valueEnd, note);
      const value = textOf(view);
      const standardNamespace = svg && !open.length && element === 'svg' && key === 'xmlns' && value === 'http://www.w3.org/2000/svg';
      if ((lower === 'xmlns' && !standardNamespace) || lower.startsWith('xmlns:') ||
          (key.includes(':') && (!html || !resource.test(lower)))) note('unsupported', attrStart, keyEnd);
      if (/^(?:hidden|inert)$/.test(lower) || (lower === 'aria-hidden' && /^true$/i.test(value)) ||
          (/^(?:aria-hidden|type)$/.test(lower) && /^hidden$/i.test(value))) note('hidden', attrStart, offset);
      if (lower === 'style' && /(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?![.0-9]))/i.test(value)) {
        note('hidden', attrStart, offset);
      }
      if (svg && (resource.test(lower) || lower === 'style' || /url\s*\(/i.test(value))) note('svg_active', attrStart, offset);
      attrs.push({ start: attrStart, end: offset, key, keyEnd, view, standardNamespace });
    }
    if (html && self && !voidHtml.test(element)) bad(start, offset);
    if (open.length === limits.depth) limit();
    if (!self && !(html && voidHtml.test(element))) open.push(element);
    if (attrs.some(attr => /^on/i.test(attr.key))) unit(start, offset, 'tag', [], { attrs });
    else {
      count();
      for (const attr of attrs) unit(attr.start, attr.end, 'attribute', attr.view, { attrs: [attr] }, false);
    }
  }
  if (open.length || (!html && !hasRoot)) bad(0, source.length);
}

function markdown(source, { unit, count, limit, note }) {
  const opensFence = /^ {0,3}(\x60{3,}|~{3,})(.*)$/;
  const block = /^ {0,3}(?:#{1,6}(?= )|[-+*](?= )|\d{1,9}[.)](?= )|>(?= |$)) */;
  const marker = /!\[|\[|\]|\x60+|\*+|_+|[<>\\]/g;
  let fence;
  for (const [start, end] of physicalLines(source)) {
    const raw = source.slice(start, end);
    const markerLine = opensFence.exec(raw);
    if (fence) {
      if (markerLine?.[1][0] === fence[0] && markerLine[1].length >= fence.length && !/[^ ]/.test(markerLine[2])) {
        fence = undefined;
        count();
      } else if (raw) unit(start, end, 'inactive');
      continue;
    }
    if (markerLine) {
      fence = markerLine[1];
      count();
      if (/[^A-Za-z0-9 _-]/.test(markerLine[2])) note('unsupported', start, end);
      continue;
    }
    if (/^ {0,3}\[[^\]]+\]:/.test(raw)) bad(start, end, 'unsupported');
    const stack = [];
    let after = block.exec(raw)?.[0].length ?? 0;
    marker.lastIndex = after;
    for (let token; (token = marker.exec(raw));) {
      const { index: at, 0: symbol } = token;
      let right = at + symbol.length;
      if (/^[*_]$/.test(symbol) && /[0-9A-Za-z]/.test(source[start + at - 1] ?? '') &&
          /[0-9A-Za-z]/.test(source[start + right] ?? '')) continue;
      if (at > after) unit(start + after, start + at, 'text');
      if (symbol.startsWith('\x60')) {
        let closer;
        while ((closer = marker.exec(raw)) && closer[0] !== symbol) continue;
        if (!closer) bad(start + at, end);
        count();
        if (closer.index > right) unit(start + right, start + closer.index, 'text');
        right = marker.lastIndex;
      } else if (symbol === '![' || symbol === '[') {
        if (stack.includes('[')) bad(start + at, start + right, 'unsupported');
        stack.push('[');
        count();
      } else if (symbol === ']') {
        if (stack.pop() !== '[' || raw[right] !== '(') bad(start + at, end);
        const destination = /^\(([^\s()<>]+)\)/.exec(raw.slice(right));
        if (!destination) bad(start + right, end);
        unit(start + right + 1, start + right + destination[0].length - 1, 'destination');
        right += destination[0].length;
      } else if (/^[<>]$/.test(symbol)) {
        bad(start + at, end);
      } else if (symbol === '\\') {
        const escaped = raw[right];
        if (!escaped || !/[\\\x60*_[\]()!#.+>-]/.test(escaped)) bad(start + at, start + right);
        right++;
        unit(start + at, start + right, 'text', [{ value: escaped, start: start + at, end: start + right }]);
      } else {
        if (symbol.length > 3) bad(start + at, start + right, 'unsupported');
        if (stack.at(-1) === symbol) stack.pop();
        else stack.push(symbol);
        count();
      }
      if (stack.length > 8) limit();
      after = marker.lastIndex = right;
    }
    if (stack.length) bad(start, end);
    if (raw.length > after) unit(start + after, end, 'text');
  }
  if (fence) bad(0, source.length);
}

export function read(source, format, context) {
  switch (format) {
    case 'text': return plain(source, context);
    case 'csv': return csv(source, context);
    case 'json': return readJson(source, context);
    case 'yaml': return yaml(source, context);
    case 'markdown': return markdown(source, context);
    default: return markup(source, format, context);
  }
}
