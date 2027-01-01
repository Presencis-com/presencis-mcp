import { addressOf, insist, point, rectangle } from './excel-model-compile-input.mjs';
import { decimal, LIMITS } from './excel-model-compile-schema.mjs';

const token = / +|[0-9]+(?:\.[0-9]*)?|[A-Za-z$][A-Za-z0-9_$]*|<>|<=|>=|[=<>+*/(),:!-]/y;
const decimalPattern = new RegExp(decimal.pattern, 'u');
const binary = {
  '=': [1, 'compare'], '<>': [1, 'compare'], '<': [1, 'compare'], '>': [1, 'compare'],
  '<=': [1, 'compare'], '>=': [1, 'compare'],
  '+': [2, 'add'], '-': [2, 'subtract'], '*': [3, 'multiply'], '/': [3, 'divide'],
};
export const normalizeDecimal = value => value.includes('.') ? value.replace(/\.?0+$/u, '') : value;

function tokenize(source, counters) {
  insist(source.startsWith('=') && source.length <= LIMITS.formula);
  const tokens = [];
  for (let at = 1; at < source.length;) {
    token.lastIndex = at;
    const match = token.exec(source);
    insist(match !== null);
    at = token.lastIndex;
    if (match[0][0] === ' ') continue;
    insist(tokens.length < LIMITS.tokens && ++counters.tokens <= LIMITS.totalTokens);
    tokens.push(match[0].toUpperCase());
  }
  return tokens;
}

function functionType(name, args) {
  const types = args.map(arg => arg.type), all = type => types.every(item => item === type);
  const arity = args.length, signature = types.join('/');
  switch (name) {
    case 'SUM': case 'AVERAGE': case 'MIN': case 'MAX':
      insist(!types.includes('bool'));
      break;
    case 'SUMPRODUCT': {
      insist(arity >= 2 && arity <= 4 && all('range'));
      const width = arg => arg.end.col - arg.start.col;
      const height = arg => arg.end.row - arg.start.row;
      insist(args.every(arg => width(arg) === width(args[0]) && height(arg) === height(args[0])));
      break;
    }
    case 'ROUND': case 'ROUNDUP': case 'ROUNDDOWN': {
      insist(signature === 'number/number');
      const precision = args[1];
      const negative = precision.op === 'negate';
      const member = negative || precision.op === 'positive' ? precision.children[0] : precision;
      insist(member.op === 'decimal' && /^[0-9]+$/u.test(member.raw) && BigInt(member.raw) <= (negative ? 6n : 8n));
      break;
    }
    case 'IF': insist(signature === 'bool/number/number'); break;
    case 'AND': case 'OR': insist(arity >= 2 && all('bool')); return 'bool';
    case 'NOT': insist(signature === 'bool'); return 'bool';
    case 'ABS': insist(signature === 'number'); break;
    case 'IFERROR': insist(signature === 'number/number'); break;
    case 'NPV':
      insist(arity >= 2 && (signature === 'number/range' || all('number')) &&
        (args[1].cells?.length ?? arity - 1) <= LIMITS.periods);
      break;
    default: insist(false);
  }
  return 'number';
}

export function parse(source, owner, model, counters) {
  const tokens = tokenize(source, counters), instructions = [];
  let cursor = 0;
  const peek = () => tokens[cursor];
  function consume(value) {
    if (peek() !== value) return false;
    cursor++;
    return true;
  }
  const expect = value => insist(consume(value));
  function node(op, type, fields = {}, children = [], syntax = {}) {
    const height = 1 + children.reduce((max, child) => Math.max(max, child.height), 0);
    insist(height <= LIMITS.depth && ++counters.nodes <= LIMITS.nodes);
    const index = instructions.length;
    instructions.push(children.length ? { op, ...fields, args: children.map(child => child.index) } : { op, ...fields });
    return { op, type, height, index, children, ...fields, ...syntax };
  }
  function prefix(depth) {
    insist(depth <= LIMITS.depth && peek() !== undefined);
    const head = tokens[cursor++];
    if (head === '(') {
      const inner = climb(1, depth + 1);
      insist(inner.type !== 'range');
      expect(')');
      return inner;
    }
    if (head === '+' || head === '-') {
      const inner = prefix(depth + 1);
      insist(inner.type === 'number');
      return node(head === '+' ? 'positive' : 'negate', 'number', {}, [inner]);
    }
    if (decimalPattern.test(head)) return node('decimal', 'number', { value: normalizeDecimal(head) }, [], { raw: head });
    insist(/^[A-Z$]/u.test(head));
    if (consume('(')) {
      const args = [];
      do {
        insist(args.length < LIMITS.args);
        args.push(climb(1, depth + 1));
      } while (consume(','));
      expect(')');
      return node('call', functionType(head, args), { name: head }, args);
    }
    const explicit = consume('!') ? head : null;
    if (!explicit && ['TRUE', 'FALSE'].includes(head)) return node('boolean', 'bool', { value: head === 'TRUE' });
    if (explicit === null && !/^\$?[A-Z]{1,3}\$?[0-9]+$/u.test(head)) {
      insist(model.parameters.has(head));
      return node('parameter', 'number', { name: head });
    }
    const start = point(explicit ? tokens[cursor++] : head), sheet = explicit ?? owner;
    if (!consume(':')) {
      const cell = sheet + '!' + addressOf({ col: start.col, row: start.row });
      insist(model.cells.has(cell) && ++counters.references <= LIMITS.references);
      return node('reference', 'number', { cell }, [], { start, explicit });
    }
    const end = point(tokens[cursor++]), cells = rectangle(sheet, start, end, counters);
    counters.references += cells.length;
    insist(counters.references <= LIMITS.references &&
      cells.every(cell => model.cells.has(cell)));
    return node('range', 'range', { cells }, [], { start, end, explicit });
  }
  function climb(minimum, depth) {
    let lhs = prefix(depth);
    while (Object.hasOwn(binary, peek()) && binary[peek()][0] >= minimum) {
      const symbol = tokens[cursor++], [priority, op] = binary[symbol];
      const rhs = climb(priority + 1, depth);
      insist(lhs.type === 'number' && rhs.type === 'number');
      lhs = node(op, priority === 1 ? 'bool' : 'number', priority === 1 ? { comparator: symbol } : {}, [lhs, rhs]);
    }
    return lhs;
  }
  const ast = climb(1, 1);
  insist(cursor === tokens.length && ast.type === 'number');
  return { ast, instructions, root: ast.index };
}
