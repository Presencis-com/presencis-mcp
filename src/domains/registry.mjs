import * as core from './core-identities.mjs';
import { validateNativeJobDescriptor } from './native-job.mjs';

const { freeze, hasOwn } = Object;
const slug = /^[a-z][a-z0-9_]{0,63}$/;
const command = /^[a-z][a-z0-9-]{0,63}$/;
const method = /^[a-z][A-Za-z0-9]{0,95}$/;
const member = /^[A-Za-z_][A-Za-z0-9_]*$/;
const flag = /^--[a-z][a-z0-9-]*$/;
const route = /^\/v1(?:\/[a-z0-9_-]+)+$/;
const integerFields = ['exactIntFields', 'exactIntObjects', 'exactIntArrays', 'exactSignedIntOrBoolObjects'];
const schemaTypes = ['object', 'array', 'string', 'boolean', 'integer', 'number', 'null'];
const hookPath = /^(operations|writes)\.\d+\.(?:bind|artifactRequested|cli\.(?:applyFlags|run)|verifier\.(?:artifacts\.\d+\.(?:due|matches)|(?:invariants|integers)\.\d+\.holds))$/;
const credentialFlag = /^--(?:(?:api|access|auth|bearer|client|presencis)-)?(?:key|keys|token|credentials?|authorization|bearer|secret|password)$/;
const plain = value => value !== null && typeof value === 'object' &&
  [null, Object.prototype].includes(Object.getPrototypeOf(value));
const safe = key => typeof key === 'string' && key !== 'prototype' &&
  !hasOwn(Object.prototype, key) && !/\p{Surrogate}/u.test(key);
const named = (re, value) => safe(value) && value !== core.LEGACY_API && re.exec(value)?.[0] === value;
const text = value => typeof value === 'string' && value.trim() !== '';
const natural = value => Number.isSafeInteger(value) && value >= 0;
const nonempty = value => Array.isArray(value) && value.length > 0;
const unique = (value, test) => Array.isArray(value) && value.every(test) && new Set(value).size === value.length;
const hook = value => typeof value === 'function';
const bool = value => typeof value === 'boolean';
const names = value => unique(value, name => named(member, name));
const optional = (obj, key, valid) => !hasOwn(obj, key) || valid(obj[key]);
const within = (root, path) => root === path || path.startsWith(root + '/');

function check(owner) {
  return (ok, field, reason = 'invalid or missing value') => {
    if (!ok) throw new TypeError(`Domain registry: ${owner} ${field}: ${reason}`);
  };
}
function own(value, key, require, field) {
  const slot = Object.getOwnPropertyDescriptor(value, key);
  require(safe(key) && slot?.enumerable && hasOwn(slot, 'value'), field, 'unsafe member');
  return slot.value;
}
function list(value, require, field) {
  require(Array.isArray(value) && Object.getPrototypeOf(value) === Array.prototype &&
    Reflect.ownKeys(value).length === value.length + 1, field, 'expected a dense array');
  return Array.from({ length: value.length }, (_, i) => own(value, String(i), require, field));
}
function copy(value, require, path = '', seen = new Set()) {
  const field = path || 'descriptor';
  if (value === null || typeof value === 'boolean' || Number.isFinite(value) ||
      (typeof value === 'string' && !/\p{Surrogate}/u.test(value))) return value;
  // Only declared hooks cross this boundary. The compiled descriptor owns the wrapper.
  if (hook(value) && hookPath.test(path)) return freeze((...args) => Reflect.apply(value, undefined, args));
  require(!seen.has(value), field, 'cycle');
  seen.add(value);
  const child = (item, key) => copy(item, require, path ? path + '.' + key : key, seen);
  let result;
  if (Array.isArray(value)) result = list(value, require, field).map(child);
  else {
    require(plain(value), field, 'expected JSON data or declared hook');
    result = Object.fromEntries(Reflect.ownKeys(value).map(key => [key, child(own(value, key, require, field), key)]));
  }
  seen.delete(value);
  return freeze(result);
}
function fields(value, required, optional, require, field) {
  const allowed = (required + ' ' + optional).split(' ');
  require(plain(value) && Object.keys(value).every(key => key && allowed.includes(key)), field, 'invalid shape or unknown field');
  for (const key of required.split(' ')) if (key) require(hasOwn(value, key), field + '.' + key);
}

const schemaMaps = ['properties', '$defs'];
const schemaBranches = ['allOf', 'anyOf', 'oneOf'];
const schemaChildren = ['additionalProperties', 'propertyNames', 'items', 'not', 'if', 'then', 'else'];
const schemaChecks = freeze({
  type: value => schemaTypes.includes(value) || (nonempty(value) && unique(value, item => schemaTypes.includes(item))),
  required: value => unique(value, safe),
  enum: nonempty, examples: Array.isArray,
  const: () => true, default: () => true,
  minimum: Number.isFinite, maximum: Number.isFinite,
  exclusiveMinimum: Number.isFinite, exclusiveMaximum: Number.isFinite,
  multipleOf: value => Number.isFinite(value) && value > 0,
  minLength: natural, maxLength: natural, minItems: natural, maxItems: natural,
  minProperties: natural, maxProperties: natural,
  title: text, description: text, format: text, $comment: text,
  pattern: validPattern,
  uniqueItems: bool, deprecated: bool, readOnly: bool, writeOnly: bool,
});

function validPattern(value) {
  if (typeof value !== 'string') return false;
  try { new RegExp(value, 'u'); return true; } catch { return false; }
}

function jsonSchema(schema, require, field) {
  const targets = new Set(), refs = [];
  const escape = key => key.replaceAll('~', '~0').replaceAll('/', '~1');
  function visit(value, path) {
    require(plain(value) || typeof value === 'boolean', field, 'invalid JSON Schema');
    targets.add(path);
    if (typeof value === 'boolean') return;
    for (const [key, item] of Object.entries(value)) {
      const name = field + '.' + key;
      const at = path + '/' + key;
      if (hasOwn(schemaChecks, key)) require(schemaChecks[key](item), name);
      else if (key === '$ref') {
        require(typeof item === 'string' && (item === '#' || item.startsWith('#/')), name);
        refs.push(item);
      } else if (schemaMaps.includes(key)) {
        require(plain(item), name);
        for (const [child, nested] of Object.entries(item)) visit(nested, at + '/' + escape(child));
      } else if (schemaBranches.includes(key)) {
        require(nonempty(item), name);
        item.forEach((nested, i) => visit(nested, at + '/' + i));
      } else if (schemaChildren.includes(key)) visit(item, at);
      else require(false, name, 'unsupported JSON Schema keyword');
    }
  }
  visit(schema, '');
  for (const ref of refs) {
    let target;
    try { target = decodeURIComponent(ref.slice(1)); } catch { require(false, field + '.$ref', 'invalid reference'); }
    require(targets.has(target), field + '.$ref', 'broken local reference');
  }
}

// A local schema reference is relative to the original schema root, even after embedding in a tool.
export function embedSchema(schema, pointer) {
  if (typeof schema === 'boolean') return schema;
  return freeze(Object.fromEntries(Object.entries(schema).map(([key, value]) => {
    if (key === '$ref') return [key, '#' + pointer + value.slice(1)];
    if (schemaMaps.includes(key)) return [key, freeze(Object.fromEntries(Object.entries(value)
      .map(([name, child]) => [name, embedSchema(child, pointer)])))];
    if (schemaBranches.includes(key)) return [key, freeze(value.map(child => embedSchema(child, pointer)))];
    if (schemaChildren.includes(key)) return [key, embedSchema(value, pointer)];
    return [key, value];
  })));
}

function readonlySet(values) {
  const set = new Set(values);
  return freeze({ size: set.size, has: freeze(key => set.has(key)), [Symbol.iterator]: freeze(() => set.values()) });
}

function policy(parse, openObjects, require) {
  if (parse !== false) {
    fields(parse, '', 'exactNumbers exactIntCode monetary responseExactNumbers receiptExactNumbers ' + integerFields.join(' '), require, 'parse');
  }
  const { exactNumbers = false, monetary = false } = parse;
  if (parse !== false) {
    require(optional(parse, 'responseExactNumbers', bool), 'parse.responseExactNumbers');
    require(optional(parse, 'receiptExactNumbers', bool), 'parse.receiptExactNumbers');
    require(!(parse.responseExactNumbers && parse.receiptExactNumbers), 'parse',
      'responseExactNumbers and receiptExactNumbers cannot both be true');
    for (const field of integerFields) require(optional(parse, field, names), 'parse.' + field);
    const integers = exactNumbers || integerFields.some(field => parse[field]?.length);
    require(bool(exactNumbers) && bool(monetary) && (monetary || integers || parse.responseExactNumbers || parse.receiptExactNumbers) &&
      (integers || hasOwn(parse, 'exactIntCode') ? named(slug, parse.exactIntCode) : true), 'parse');
  }
  return { exactNumbers, monetary, responseExactNumbers: Boolean(parse.responseExactNumbers),
    receiptExactNumbers: Boolean(parse.receiptExactNumbers), openObjects: readonlySet(openObjects),
    ...Object.fromEntries(integerFields.map(field => [field, readonlySet(parse[field])])) };
}

const localFlags = ['--offline', '--out', '--policy', '--shelf-life-years', '--max-files', '--format', '--force', '--ci'];
const flagName = (value, run) => named(flag, value) && !credentialFlag.test(value) &&
  (!core.CORE_FLAGS.includes(value) || (run && localFlags.includes(value)));
function cliContract(cli, require) {
  fields(cli, 'help', 'flags applyFlags run usage', require, 'cli');
  const { flags = [], applyFlags, run } = cli;
  require(text(cli.help) && optional(cli, 'run', hook) && optional(cli, 'usage', text), 'cli');
  require(Array.isArray(flags) && (!run && flags.length ? hook(applyFlags) : applyFlags === undefined), 'cli.flags/applyFlags');
  const seen = new Set();
  for (const item of flags) {
    fields(item, 'name type description', 'required values minimum maximum', require, 'cli.flags');
    const { name, type, values, minimum, maximum } = item;
    require(flagName(name, run) && !seen.has(name), 'cli.flags.name');
    seen.add(name);
    require(['boolean', 'string', 'integer', 'enum'].includes(type) && text(item.description) &&
      optional(item, 'required', bool), 'cli.flags');
    require(type === 'enum' ? nonempty(values) && unique(values, text) : values === undefined, 'cli.flags.values');
    const bounds = [minimum, maximum].filter(value => value !== undefined);
    require(type === 'integer' ? bounds.every(Number.isSafeInteger) && (bounds.length < 2 || minimum <= maximum) :
      bounds.length === 0, 'cli.flags.bounds');
  }
}

export function domainUsage(op) {
  if (op.cli?.usage) return `${op.command} ${op.cli.usage.trim().replace(/[\r\n]+/g, ' ')}`;
  const id = !op.cli?.run && op.idField && op.location !== 'root' ? ` <${op.idField}>` : '';
  const file = op.cli && !op.cli.run ? ' <file|->' : '';
  const flags = (op.cli?.flags ?? []).map(flag => {
    const value = flag.type === 'enum' ? ` <${flag.values.join('|')}>` : flag.type === 'boolean' ? '' : ` <${flag.type}>`;
    return flag.required ? ` ${flag.name}${value}` : ` [${flag.name}${value}]`;
  }).join('');
  const tape = op.action === 'tape' ? ' [--after N] [--prev <hex>]' : '';
  return `${op.command}${id}${file}${flags}${tape}`;
}

function receiptRules(rules, require, claim, ledger) {
  fields(rules, 'graded invariants', 'alwaysFalse integers artifacts', require, 'verifier');
  const { graded, invariants, integers = [], artifacts = [] } = rules;
  require(graded === true && nonempty(invariants) && optional(rules, 'integers', nonempty) &&
    optional(rules, 'alwaysFalse', names) && Array.isArray(artifacts), 'verifier');
  require(!ledger || (integers.length && artifacts.length === 0), 'verifier ledger integers/artifacts');
  for (const item of [...invariants, ...integers]) {
    fields(item, 'description holds', '', require, 'verifier.invariant');
    require(text(item.description) && hook(item.holds), 'verifier.invariant');
  }
  for (const rule of artifacts) {
    fields(rule, 'fields digestField due matches', 'alwaysFalse optional', require, 'verifier.artifacts');
    require(plain(rule.fields) && Object.keys(rule.fields).length && hook(rule.due) && hook(rule.matches) &&
      optional(rule, 'alwaysFalse', names) && optional(rule, 'optional', bool), 'verifier.artifacts');
    claim('artifact', rule.digestField, member);
    for (const [field, schema] of Object.entries(rule.fields)) {
      claim('artifact', field, member);
      jsonSchema(schema, require, 'artifact schema');
    }
  }
}

export function assertClientMethod(prototype, name, require) {
  for (let owner = prototype; owner !== null; owner = Object.getPrototypeOf(owner)) {
    if (hasOwn(owner, name)) require(false, 'method', 'already owned by the client prototype chain');
  }
}

export function compileDomains(barrels, { clientPrototype = Object.prototype } = {}) {
  const column = (rows, at) => rows.map(row => row[at]).filter(Boolean);
  const { CORE_COMPUTE: comp, CORE_OTHER_ROUTES: other, CORE_LEDGERS: ledgers, CORE_RECEIPT_FAMILIES: families } = core;
  const tools = column(comp, 4);
  const used = Object.fromEntries(Object.entries({
    api: [...column(comp, 0), ...column(other, 1), ...column(ledgers, 1)],
    path: [...column(comp, 1), ...column(other, 0)],
    prefix: [...core.CORE_ROUTE_ROOTS, ...column(ledgers, 0)],
    kind: [...column(comp, 2), ...column(other, 2), ...families.flatMap(row => row.slice(1))],
    schema: [...column(comp, 3), ...column(other, 3), ...column(families, 0),
      'presencis-mcp-session-tape-v1', 'presencis-snomed-snapshot-v1'],
    engine_id: [],
    tool: [...tools, ...core.CORE_TOOLS],
    command: [...tools.map(name => name.replaceAll('_', '-')), ...core.CORE_COMMANDS],
    method: core.CORE_CLIENT_NAMES,
    idField: [...column(ledgers, 3), ...core.CORE_LEDGER_IDS, ...core.OFFLINE_SELECTORS, ...core.CORE_ARTIFACTS],
    idFlag: core.CORE_FLAGS,
    artifact: [...core.CORE_ARTIFACTS, ...core.CORE_LEDGER_IDS, ...core.OFFLINE_SELECTORS],
  }).map(([field, values]) => [field, new Map(values.map(value => [value, 'CORE']))]));

  function compile(raw, lane) {
    const api = plain(raw) && Object.getOwnPropertyDescriptor(raw, 'api')?.value;
    const owner = named(slug, api) ? lane + '/' + api : lane;
    const require = check(owner);
    const claim = (field, value, grammar) => {
      require(!grammar || named(grammar, value), field);
      const index = used[field];
      require(!index.has(value), field, 'already owned by ' + index.get(value));
      index.set(value, owner);
    };
    if (plain(raw) && Object.getOwnPropertyDescriptor(raw, 'type')?.value === 'native_job') {
      const job = validateNativeJobDescriptor(raw, owner);
      for (const field of ['api', 'kind', 'schema', 'engine_id']) claim(field, job[field]);
      return job;
    }
    const descriptor = copy(raw, require);
    const ledger = descriptor?.type === 'ledger';
    const validate = (obj, required, field, extras = '') => fields(obj, required, extras, require, field);
    const claimRoute = (field, path) => {
      require(named(route, path), field);
      for (const [root, prior] of used.prefix) {
        require(!within(root, path) && (!ledger || !within(path, root)), field, 'overlaps ' + prior);
      }
      if (ledger) for (const [other, prior] of used.path) require(!within(path, other), field, 'overlaps ' + prior);
      claim(field, path, route);
    };
    validate(descriptor, 'type api units catalog release ' + (ledger ? 'prefix idField idFlag writes reads' : 'operations'), 'descriptor');
    require(ledger || descriptor.type === 'stateless', 'type');
    claim('api', api, slug);
    const { units, catalog, release, idField, idFlag, prefix } = descriptor;
    validate(catalog, 'name domain note limit', 'catalog');
    validate(release, 'keywords scopeNote capabilityDomain', 'release');
    require(Object.values(catalog).every(text), 'catalog');
    require(nonempty(release.keywords) && unique(release.keywords, text) &&
      text(release.scopeNote) && text(release.capabilityDomain), 'release');
    if (ledger) {
      claimRoute('prefix', prefix);
      claim('idField', idField, /^[a-z][a-z0-9_]*_id$/);
      claim('idFlag', idFlag, flag);
      require(!credentialFlag.test(idFlag), 'idFlag');
      validate(units, 'read write', 'units');
      require(units.read === 1 && units.write === core.CLASS_B_WRITE_UNITS, 'units');
    } else require(Number.isSafeInteger(units) && units >= 1 && units <= core.MAX_UNIT_COST, 'units');

    const identity = op => {
      claim('method', op.method, method);
      assertClientMethod(clientPrototype, op.method, require);
      claim('tool', op.tool, slug);
      claim('command', op.command, command);
      require(text(op.toolDescription), 'toolDescription');
    };
    const actions = new Set();
    const addAction = action => {
      require(named(/^[a-z][a-z0-9_-]{0,63}$/, action) && !actions.has(action), 'action');
      actions.add(action);
    };
    let root;
    const ops = ledger ? descriptor.writes : descriptor.operations;
    require(nonempty(ops), ledger ? 'writes' : 'operations');
    const writes = freeze(ops.map(op => {
      validate(op, 'method tool command kind schema label parse documentSchema toolDescription documentDescription verifier cli release ' +
        (ledger ? 'action location' : 'path'), 'operation', 'echoes bind' +
        (ledger ? '' : ' optionalEchoes openObjects artifactRequested maxResponseBytes'));
      identity(op);
      claim('kind', op.kind, slug);
      claim('schema', op.schema, /^presencis-[a-z0-9-]+-v[1-9][0-9]*$/);
      require(text(op.label) && text(op.documentDescription), 'label/documentDescription');
      for (const field of ['echoes', 'optionalEchoes', 'openObjects']) {
        require(optional(op, field, names), field);
      }
      require(!(op.echoes ?? []).some(field => op.optionalEchoes?.includes(field)), 'optionalEchoes');
      require(optional(op, 'bind', hook), 'bind');
      require(optional(op, 'artifactRequested', hook), 'artifactRequested');
      require(optional(op, 'maxResponseBytes', value => Number.isSafeInteger(value) && value > 0), 'maxResponseBytes');
      require(plain(op.documentSchema) && op.documentSchema.type === 'object', 'documentSchema');
      require(ledger || ['properties', 'additionalProperties', 'allOf', 'anyOf', 'oneOf'].some(key =>
        hasOwn(op.documentSchema, key)), 'documentSchema', 'missing object contract');
      jsonSchema(op.documentSchema, require, 'documentSchema');
      receiptRules(op.verifier, require, claim, ledger);
      const arts = op.verifier.artifacts ?? [], optArts = arts.filter(r => r.optional).length;
      require((!optArts || hook(op.artifactRequested)) && (!hook(op.artifactRequested) || optArts > 0 || arts.length === 1), 'artifactRequested');
      cliContract(op.cli, require);
      validate(op.release, 'exampleFile', 'operation.release', 'fixedStatements boundary');
      require(named(/^(?:[a-zA-Z0-9_-]+\/)*[a-zA-Z0-9_-]+\.json$/, op.release.exampleFile) &&
        optional(op.release, 'fixedStatements', values => unique(values, text)) && optional(op.release, 'boundary', text), 'operation.release');
      if (ledger) {
        addAction(op.action);
        require(!core.CORE_LEDGER_READ_ACTIONS.includes(op.action) &&
          (op.location === 'member' || (op.location === 'root' && root === undefined)), 'writes.location/action');
        if (op.location === 'root') root = op.kind;
      } else claimRoute('path', op.path);
      const path = ledger ? (op.location === 'root' ? prefix : `${prefix}/{${idField}}/${op.action}`) : op.path;
      return freeze({ echoes: freeze([]), optionalEchoes: freeze([]), bind: null, artifactRequested: null,
        ...op, ...policy(op.parse, op.openObjects ?? [], require), lane, api, units, path, ...(ledger && { idField }) });
    }));
    if (!ledger) return freeze({ ...descriptor, lane, operations: writes });
    require(Array.isArray(descriptor.reads), 'reads');
    const reads = freeze(descriptor.reads.map(op => {
      validate(op, 'action method tool command toolDescription help', 'reads');
      require(['head', 'tape'].includes(op.action) && text(op.help), 'reads.action/help');
      addAction(op.action);
      identity(op);
      return freeze({ ...op, lane, api, idField, path: `${prefix}/{${idField}}/${op.action}` });
    }));
    const members = freeze(writes.filter(op => op.location === 'member').map(op => op.kind));
    const sequence = freeze({
      expectedKinds: freeze(writes.map(op => op.kind)),
      allowedGenesisKinds: root === undefined ? members : freeze([root]),
      allowedSubsequentKinds: members,
      genesisKind: root ?? (members.length === 1 ? members[0] : null),
      subsequentKind: members.length === 1 ? members[0] : null,
    });
    return freeze({ ...descriptor, lane, writes, reads, sequence });
  }
  const require = check('registry'), lanes = new Set();
  const domains = list(barrels, require, 'barrels').map(row => {
    const pair = list(row, require, 'barrel');
    const [lane, barrel] = pair;
    require(pair.length === 2 && named(command, lane) && !lanes.has(lane), 'barrel');
    lanes.add(lane);
    const entries = list(barrel, check(lane), 'plugins').map(raw => compile(raw, lane));
    return freeze({ lane, plugins: freeze(entries.filter(entry => entry.type !== 'native_job')),
      nativeJobs: freeze(entries.filter(entry => entry.type === 'native_job')) });
  });
  // Check selectors after every ledger has claimed its flag, including later barrels.
  for (const { lane, plugins } of domains) for (const plugin of plugins) {
    const requireFlag = check(lane + '/' + plugin.api);
    for (const op of plugin.operations ?? plugin.writes) for (const { name } of op.cli.flags ?? []) {
      const selectorOwner = used.idFlag.get(name);
      requireFlag(selectorOwner === undefined || selectorOwner === 'CORE', 'cli.flags.name', 'reserved ledger selector');
    }
  }
  return freeze(domains);
}

// Hooks inspect snapshots. Their inputs cannot mutate a request or a verified response.
export function immutableJson(value) {
  function seal(node) {
    if (node !== null && typeof node === 'object') {
      Object.values(node).forEach(seal);
      freeze(node);
    }
    return node;
  }
  return seal(structuredClone(value));
}
