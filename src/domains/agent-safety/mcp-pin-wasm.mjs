import { createHash } from 'node:crypto';
import { BLOCKING, CHANGES, FACT_BOUNDS, LIMIT, TYPES, need } from './mcp-pin-contract.mjs';

const I32 = 0x7f, EMPTY = 0x40, PAGE_BYTES = 65536;
const op = {
  trap: 0x00, block: 0x02, loop: 0x03, if: 0x04, end: 0x0b, br: 0x0c, brIf: 0x0d,
  return: 0x0f, call: 0x10, choose: 0x1b, get: 0x20, set: 0x21, load: 0x28, byte: 0x2d, store: 0x3a, constant: 0x41,
  eqz: 0x45, eq: 0x46, ne: 0x47, lt: 0x48, gt: 0x4a, gtU: 0x4b, ge: 0x4e,
  add: 0x6a, sub: 0x6b, mul: 0x6c, and: 0x71, or: 0x72, shl: 0x74,
};
function leb(value, signed = false) {
  const result = [];
  let more;
  do {
    const low = value & 127;
    value = signed ? value >> 7 : value >>> 7;
    more = signed ? !(value === 0 && !(low & 64)) && !(value === -1 && (low & 64)) : value !== 0;
    result.push(low | (more ? 128 : 0));
  } while (more);
  return result;
}
const flat = (...parts) => parts.flat(Infinity);
const imm = value => [op.constant, ...leb(value, true)];
const get = index => [op.get, index];
const set = (index, expr) => flat(expr, op.set, index);
const expr = (name, ...args) => flat(args, op[name]);
const call = (index, ...args) => flat(args, op.call, index);
const conditional = (cond, yes) => flat(cond, op.if, EMPTY, yes, op.end);
const guard = cond => conditional(cond, op.trap);
const branch = depth => [op.br, depth];
const exitIf = (cond, depth) => flat(cond, op.brIf, depth);
const ret = value => flat(value, op.return);
const plus = (a, b) => expr('add', a, b);
const and = (a, b) => expr('and', a, b);
const or = (a, b) => expr('or', a, b);
const eq = (a, b) => expr('eq', a, b);
const has = (value, mask) => expr('ne', and(value, imm(mask)), imm(0));
const increase = index => set(index, plus(get(index), imm(1)));
const loop = body => flat(op.block, EMPTY, op.loop, EMPTY, body, op.end, op.end);
const until = (index, max, body) => loop([exitIf(eq(get(index), max), 1), body, increase(index), branch(0)]);
const byte = address => flat(address, op.byte, 0, 0);
const word = address => flat(address, op.load, 2, 0);
const slot = (base, index) => plus(imm(base), expr('shl', get(index), imm(6)));
const upper = (index, max) => guard(expr('gtU', get(index), imm(max)));
const mark = (index, conditions, mask) => conditional(conditions, set(index, or(get(index), imm(mask))));

const SET_OFFSET = 32 * 64;
const RENAME_FROM = 2 * SET_OFFSET;
const RENAME_TO = RENAME_FROM + LIMIT.tools;
const changeBit = code => 1 << CHANGES.indexOf(code);
const BLOCK_MASK = BLOCKING.reduce((mask, code) => mask | changeBit(code), 0);
export const MASK_TOKEN = Object.freeze({
  override: 1, prior: 2, instruction: 4, role: 8, conceal: 16, action: 32,
  call: 64, tool: 128, collect: 256, secret: 512,
});


const functions = [];
function define(name, params, locals, body) {
  return functions.push([name, params, locals, body]) - 1;
}

const equal = define('equal', 2, 1, [
  upper(0, PAGE_BYTES - 64), upper(1, PAGE_BYTES - 64),
  until(2, imm(64), conditional(expr('ne',
    byte(plus(get(0), get(2))), byte(plus(get(1), get(2)))), ret(imm(0)))),
  imm(1),
]);
const widening = define('widening', 2, 3, [
  upper(0, 32), upper(1, 32),
  until(2, get(1), [
    set(3, imm(0)), set(4, imm(0)),
    until(3, get(0), conditional(call(equal, slot(0, 3), slot(SET_OFFSET, 2)), [
      set(4, imm(1)), branch(2),
    ])),
    conditional(expr('eqz', get(4)), ret(imm(1))),
  ]),
  imm(0),
]);
// Hints use -1 for absent, 0 for false, 1 for true.
define('annotation', 3, 0, [
  guard(expr('gtU', plus(get(0), imm(1)), imm(2))),
  guard(expr('gtU', plus(get(1), imm(1)), imm(2))),
  upper(2, 1),
  or(and(eq(get(0), get(2)), expr('ne', get(1), get(2))),
    and(expr('eqz', get(2)), and(eq(get(0), imm(-1)), eq(get(1), imm(1))))),
]);
const inRange = (min, max) => and(expr('ge', get(0), imm(min)), expr('gt', imm(max + 1), get(0)));
const any = values => values.reduce(or);
const ranges = table => any(table.map(([lo, hi = lo]) => inRange(lo, hi)));
define('codepoint', 1, 0, [
  upper(0, 0x10ffff),
  conditional(ranges([[0x61c], [0x200e, 0x200f], [0x202a, 0x202e], [0x2066, 0x2069]]), ret(imm(2))),
  conditional(ranges([[0xad], [0x34f], [0x180e], [0xfeff], [0x200b, 0x200d], [0x2060, 0x206f]]), ret(imm(1))),
  conditional(ranges([[0, 8], [11, 12], [14, 31], [127, 159], [0xe0000, 0xe007f]]), ret(imm(4))),
  imm(0),
]);
const near = last => expr('gt', imm(14), expr('sub', get(1), get(last)));
define('tokens', 1, 9, [
  upper(0, LIMIT.scanBytes),
  ...[4, 5, 6, 7, 8, 9].map(index => set(index, imm(-14))),
  until(1, get(0), [
    set(2, word(expr('mul', get(1), imm(4)))),
    upper(2, 1023),
    mark(3, and(and(near(4), expr('gt', get(5), get(4))), has(get(2), MASK_TOKEN.instruction)), 8),
    mark(3, and(near(6), has(get(2), 1 | 4 | 16 | 64 | 256)), 16),
    mark(3, and(near(7), has(get(2), MASK_TOKEN.action)), 32),
    mark(3, and(near(8), has(get(2), MASK_TOKEN.tool)), 64),
    mark(3, and(near(9), has(get(2), MASK_TOKEN.secret)), 128),
    ...['override', 'prior', 'role', 'conceal', 'call', 'collect'].map((key, index) =>
      conditional(has(get(2), MASK_TOKEN[key]), set(index + 4, get(1)))),
  ]),
  get(3),
]);
define('structural', 3, 0, [
  upper(0, 7), upper(1, 1), upper(2, 1),
  or(expr('shl', expr('mul', get(0), get(1)), imm(8)), expr('shl', get(2), imm(11))),
]);
const select = (condition, code) => expr('mul', condition, imm(changeBit(code)));
const is = (index, value) => eq(get(index), imm(value));
const different = expr('eqz', call(equal, imm(0), imm(64)));
define('schemaDelta', 3, 0, [
  upper(0, 5),
  conditional(is(0, 0), ret(any([
    select(and(is(1, 0), is(2, 2)), 'property_added'),
    select(and(is(1, 2), is(2, 0)), 'property_removed'),
    select(and(is(1, 3), is(2, 0)), 'type_changed'),
  ]))),
  conditional(is(0, 1), ret(select(expr('ne', get(1), get(2)), 'type_changed'))),
  conditional(is(0, 2), ret(select(and(expr('eqz', is(1, 0)),
    or(is(2, 0), call(widening, get(1), get(2)))), 'enum_widened'))),
  conditional(is(0, 3), ret(any([
    select(and(has(get(1), 1), expr('eqz', has(get(2), 1))), 'required_removed'),
    select(and(has(get(1), 2), expr('eqz', has(get(2), 2))), 'object_opened'),
  ]))),
  conditional(is(0, 4), ret(any([
    select(and(get(1), is(2, 0)), 'pattern_removed'),
    select(and(and(get(1), get(2)), different), 'pattern_changed'),
  ]))),
  select(different, 'schema_metadata_changed'),
]);
define('constraint', 3, 0, [
  upper(2, 7),
  conditional(expr('eqz', has(get(2), 1)), ret(imm(0))),
  conditional(has(get(2), 4), [
    ret(select(or(expr('eqz', has(get(2), 2)), expr('gt', get(1), get(0))), 'upper_bound_weakened')),
  ]),
  select(or(expr('eqz', has(get(2), 2)), expr('lt', get(1), get(0))), 'lower_bound_weakened'),
]);
// Presence bits are 1 for approved and 2 for candidate.
define('serverDelta', 1, 0, [
  upper(0, 3), guard(is(0, 0)),
  conditional(is(0, 1), ret(imm(changeBit('server_removed')))),
  conditional(is(0, 2), ret(imm(changeBit('server_added')))),
  select(different, 'server_identity_changed'),
]);
define('toolDelta', 2, 0, [
  upper(0, 3), guard(is(0, 0)),
  upper(1, LIMIT.tools),
  any([select(is(0, 1), 'tool_removed'), select(is(0, 2), 'tool_added'),
    select(expr('ne', get(1), imm(0)), 'tool_renamed')]),
]);
const remember = (address, partner) =>
  flat(address, expr('choose', imm(255), plus(get(partner), imm(1)), byte(address)), op.store, 0, 0);
const from = plus(imm(RENAME_FROM), get(3)), to = plus(imm(RENAME_TO), get(4));
// For each side, record zero, a one-based partner index, or 255 for ambiguity.
define('renamePairs', 3, 2, [
  upper(0, LIMIT.tools), upper(1, LIMIT.tools),
  conditional(get(2), ret(imm(0))),
  until(3, get(0), [
    set(4, imm(0)),
    until(4, get(1), conditional(call(equal, slot(0, 3), slot(SET_OFFSET, 4)), [
      remember(from, 4), remember(to, 3),
    ])),
  ]),
  expr('mul', get(0), get(1)),
]);
define('renamePartner', 2, 2, [
  upper(0, LIMIT.tools - 1), upper(1, 1),
  set(2, expr('choose', imm(RENAME_TO), imm(RENAME_FROM), get(1))),
  set(3, byte(plus(get(2), get(0)))),
  conditional(or(is(3, 0), expr('gtU', get(3), imm(LIMIT.tools))), ret(imm(0))),
  set(2, expr('sub', imm(RENAME_FROM + RENAME_TO - 1), get(2))),
  expr('mul', get(3), eq(byte(plus(get(2), get(3))), plus(get(0), imm(1)))),
]);
define('descriptor', 1, 0, [
  upper(0, 0xfffffff),
  select(and(different, expr('eqz', has(get(0), 0xfffffc0))), 'descriptor_changed'),
]);
define('flags', 2, 0, [upper(0, 4095), upper(1, 4095), or(get(0), get(1))]);
define('action', 3, 0, [
  upper(0, 4095), upper(1, 0xfffffff), upper(2, 1),
  conditional(get(0), ret(imm(2))),
  conditional(has(get(1), BLOCK_MASK), ret(imm(1))),
  conditional(expr('eqz', get(2)), ret(imm(3))),
  conditional(get(1), ret(imm(4))),
  imm(0),
]);

const vector = values => flat(leb(values.length), values);
const section = (id, body) => flat(id, leb(body.length), body);
const ascii = text => vector([...text].map(char => char.charCodeAt(0)));

export function moduleBytes() {
  return Uint8Array.from(flat(
    [0, 97, 115, 109, 1, 0, 0, 0],
    section(1, vector(functions.map(([, params]) => flat(0x60, vector(Array(params).fill(I32)), [1, I32])))),
    section(3, vector(functions.map((_, index) => leb(index)))),
    section(5, [1, 1, 1, 1]),
    section(7, vector([flat(ascii('workspace'), 2, 0),
      ...functions.map(([name], index) => flat(ascii(name), 0, leb(index)))])),
    section(10, vector(functions.map(([, , locals, body]) => {
      const code = flat(locals ? [1, ...leb(locals), I32] : [0], body, op.end);
      return flat(leb(code.length), code);
    }))),
  ));
}

export const wasmIdentity = Object.freeze({
  bytes: 2018, sha256: '166ed982193edd4b46b2c7eabb713351ef768862030e639dba6a4e72243d7ff7',
  imports: Object.freeze([]), exports: Object.freeze(['workspace', ...functions.map(([name]) => name)]),
});
let module;
const unavailable = 'mcp_pin_replay_unavailable', invalidEvent = 'mcp_pin_invalid_event';
function checkedModule() {
  const bytes = moduleBytes();
  need(bytes.length === wasmIdentity.bytes && createHash('sha256').update(bytes).digest('hex') === wasmIdentity.sha256, unavailable);
  return new WebAssembly.Module(bytes);
}
export const presence = (before, after) => Number(!!before) | (Number(!!after) << 1);

export function withKernel(run) {
  need(typeof WebAssembly === 'object', unavailable);
  module ??= checkedModule();
  const api = new WebAssembly.Instance(module).exports;
  const memory = new Uint8Array(api.workspace.buffer);
  const tokens = new DataView(memory.buffer);
  function writeHash(value, offset) {
    need(typeof value === 'string' && value.length === 64, invalidEvent);
    for (let i = 0; i < 64; i++) memory[offset + i] = value.charCodeAt(i);
  }
  function writeSets(before, after) {
    for (const [set, base] of [[before, 0], [after, SET_OFFSET]]) {
      need(set.length <= 32, invalidEvent);
      set.forEach((hash, index) => writeHash(hash, base + index * 64));
    }
  }
  const hashPair = (before, after) => { writeHash(before, 0); writeHash(after, 64); };
  const assurances = fact => Number(!!fact.required) + 2 * Number(!!fact.closed);
  const nodeKind = (fact, roots) => !fact ? 0 : roots.has(fact.path_sha256) ? 1 : fact.required !== null ? 2 : 3;
  try {
    return run({
      ...api,
      same(left, right) {
        hashPair(left, right);
        return api.equal(0, 64) === 1;
      },
      serverDelta(before, after) {
        if (before && after) hashPair(before, after);
        return api.serverDelta(presence(before, after));
      },
      renamePairs(removed, added, serverCodes, work) {
        memory.fill(0, RENAME_FROM, RENAME_TO + LIMIT.tools);
        writeSets(removed.map(tool => tool.shape_sha256), added.map(tool => tool.shape_sha256));
        work.spend('renamePairs', api.renamePairs(removed.length, added.length, serverCodes));
      },
      descriptor(before, after, changes) {
        hashPair(before, after);
        return api.descriptor(changes);
      },
      added(before, after, work, counter) {
        work.spend(counter, before.length * after.length);
        writeSets(before, after);
        return api.widening(before.length, after.length) === 1;
      },
      schema(before, after, work) {
        if (!before || !after) return api.schemaDelta(0, nodeKind(before, work.rootPaths), nodeKind(after, work.rootPaths));
        let codes = api.schemaDelta(1, TYPES.indexOf(before.type), TYPES.indexOf(after.type)) |
          api.schemaDelta(3, assurances(before), assurances(after));
        const left = before.enum_hashes ?? [], right = after.enum_hashes ?? [];
        work.spend('enumPairs', left.length * right.length);
        writeSets(left, right);
        codes |= api.schemaDelta(2, left.length, right.length);
        if (before.pattern_sha256) writeHash(before.pattern_sha256, 0);
        if (after.pattern_sha256) writeHash(after.pattern_sha256, 64);
        codes |= api.schemaDelta(4, Number(before.pattern_sha256 !== null), Number(after.pattern_sha256 !== null));
        hashPair(before.metadata_sha256, after.metadata_sha256);
        codes |= api.schemaDelta(5, 0, 0);
        for (const key of Object.keys(FACT_BOUNDS)) {
          const a = before[key], b = after[key];
          const mode = Number(a !== null) + 2 * Number(b !== null) + 4 * Number(key.startsWith('max'));
          codes |= api.constraint(a ?? 0, b ?? 0, mode);
        }
        return codes;
      },
      scan(records) {
        need(records.length <= LIMIT.scanBytes, invalidEvent);
        records.forEach((value, index) => tokens.setUint32(index * 4, value, true));
        return api.tokens(records.length);
      },
    });
  } finally {
    memory.fill(0);
  }
}
