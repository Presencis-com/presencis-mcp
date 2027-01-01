import { BOUNDS, LIMIT, patchText, requireAirlock } from './airlock-contract.mjs';
import { normalizedLabel } from './airlock-normalize.mjs';

const INVALID = 'invalid_airlock_sql';
const syntax = condition => requireAirlock(condition, INVALID);

// Map decoded quote pairs back to their original byte-for-byte spelling.
export function quoted(source, start, quote, code) {
  const offsets = [start + 1];
  const parts = [];
  for (let i = start + 1; i < source.length;) {
    const c = source[i++];
    if (c === quote) {
      if (source[i] !== quote) return { start: start + 1, end: i - 1, next: i, offsets, text: parts.join('') };
      i++;
    }
    parts.push(c);
    offsets.push(i);
  }
  requireAirlock(false, code);
}

export function sourceEdits(segment, edits, quote) {
  return edits.map(({ start, end, value }) => ({
    start: segment.offsets ? segment.offsets[start] : segment.start + start,
    end: segment.offsets ? segment.offsets[end] : segment.start + end,
    value: quote ? value.replaceAll(quote, quote + quote) : value,
  }));
}

const keywords = new Set('INSERT INTO VALUES SELECT FROM WHERE AND OR UPDATE SET DELETE NULL TRUE FALSE AS JOIN UNION ORDER GROUP LIMIT RETURNING'.split(' '));

function lex(source, bounds) {
  const tokens = [];
  const segments = [];
  const space = /[ \t\r\n]+/y;
  const word = /[A-Za-z_][A-Za-z0-9_]*/y;
  const integer = /[+-]?[0-9]+/y;
  function match(regex, at) {
    regex.lastIndex = at;
    return regex.exec(source)?.[0];
  }
  let count = 0;
  for (let i = 0; i < source.length;) {
    const whitespace = match(space, i);
    if (whitespace) { i += whitespace.length; continue; }
    requireAirlock(++count <= LIMIT.sqlTokens, bounds);
    const c = source[i];
    const two = source.slice(i, i + 2);
    if (two === '--' || two === '/*') {
      const start = i + 2;
      let end = start;
      if (two === '--') {
        while (end < source.length && !/[\r\n]/.test(source[end])) end++;
        i = end;
      } else {
        syntax(!/^(?:[!+]|m!)/i.test(source.slice(start, start + 2)));
        end = source.indexOf('*/', start);
        syntax(end !== -1 && !source.slice(start, end).includes('/*'));
        i = end + 2;
      }
      segments.push({ start, end, text: source.slice(start, end), comment: two });
    } else if (c === "'" || c === '"') {
      const segment = quoted(source, i, c, INVALID);
      syntax(!segment.text.includes('\\') && !segment.text.includes('\0'));
      const type = c === "'" ? 'string' : 'identifier';
      tokens.push({ type, segment, text: segment.text });
      segments.push({ ...segment, mode: type === 'identifier' ? 'structural' : undefined, quote: c, token: tokens.at(-1) });
      i = segment.next;
    } else if (',();=.*'.includes(c)) {
      tokens.push({ type: c });
      i++;
    } else {
      const name = match(word, i);
      if (name !== undefined) {
        const upper = name.toUpperCase();
        const type = keywords.has(upper) ? upper : 'identifier';
        const token = { type, text: name };
        tokens.push(token);
        if (type === 'identifier') segments.push({ start: i, end: i + name.length, text: name, mode: 'structural' });
        i += name.length;
      } else {
        const text = match(integer, i);
        syntax(text !== undefined && Number.isSafeInteger(Number(text)));
        const token = { type: 'integer', text };
        tokens.push(token);
        segments.push({ start: i, end: i + text.length, text, mode: 'numeric', token });
        i += text.length;
      }
    }
  }
  return { tokens, segments };
}

export function walkSql(source, visit, bounds = BOUNDS) {
  const { tokens, segments } = lex(source, bounds);
  let i = 0;
  let cells = 0;
  let tuples = 0;
  function take(type) {
    if (tokens[i]?.type !== type) return null;
    return tokens[i++];
  }
  const need = type => {
    const token = take(type);
    syntax(token !== null);
    return token;
  };
  function identifier() {
    let token = need('identifier');
    if (take('.')) token = need('identifier');
    syntax(token.text.length > 0);
    return token.text;
  }
  function value(context = '') {
    requireAirlock(++cells <= LIMIT.sqlCells, bounds);
    const token = take('string') || take('integer') || take('TRUE') || take('FALSE') || take('NULL');
    syntax(token !== null);
    token.context = context;
  }
  function names() {
    const result = [];
    do {
      requireAirlock(result.length < LIMIT.sqlCells, bounds);
      result.push(need('identifier').text);
    } while (take(','));
    syntax(result.every(Boolean) && new Set(result.map(name => name.toLowerCase())).size === result.length);
    return result;
  }
  function assignments(separator) {
    do {
      const context = normalizedLabel(identifier());
      need('=');
      value(context);
    } while (take(separator));
  }
  if (take('INSERT')) {
    need('INTO');
    identifier();
    need('(');
    const columns = names().map(normalizedLabel);
    need(')');
    need('VALUES');
    do {
      requireAirlock(++tuples <= LIMIT.tuples, bounds);
      need('(');
      for (const [index, column] of columns.entries()) {
        if (index) need(',');
        value(column);
      }
      need(')');
    } while (take(','));
  } else if (take('SELECT')) {
    do {
      if (tokens[i]?.type === 'identifier') identifier();
      else if (!take('*')) value();
      if (take('AS')) need('identifier');
    } while (take(','));
    if (take('FROM')) identifier();
    if (take('WHERE')) assignments('AND');
  } else if (take('UPDATE')) {
    identifier();
    need('SET');
    assignments(',');
    need('WHERE');
    assignments('AND');
  } else {
    need('DELETE');
    need('FROM');
    identifier();
    need('WHERE');
    assignments('AND');
  }
  take(';');
  syntax(i === tokens.length);
  const patches = [];
  for (const segment of segments) {
    const edits = visit(segment.text, segment.token?.context ?? '', segment.mode);
    if (edits.length && segment.comment) {
      const rendered = patchText(segment.text, edits);
      syntax(segment.comment === '--' ? !/[\r\n]/.test(rendered) : !/\/\*|\*\//.test(rendered));
    }
    patches.push(...sourceEdits(segment, edits, segment.quote));
  }
  if (!patches.length) return source;
  const rendered = patchText(source, patches);
  const checked = lex(rendered, bounds);
  const comments = list => list.flatMap(segment => segment.comment ?? []);
  syntax(comments(checked.segments).join('') === comments(segments).join('') &&
    checked.tokens.length === tokens.length && checked.tokens.every((token, index) => token.type === tokens[index].type));
  return rendered;
}
