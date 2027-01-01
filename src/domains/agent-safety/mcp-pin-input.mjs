import {
  BASELINE, BOUNDS, BOUND_FIELDS, HINTS, LIMIT, MAX_BOUND, MODES, SCHEMA_FLAGS, TYPES, UNSUPPORTED,
  bytes, closed, digest, need, plain, publicName, safeKey, schemaGroups, unicode,
} from './mcp-pin-contract.mjs';

const { entries, hasOwn, keys, values } = Object;
const common = ['type', 'title', 'description', 'default', 'examples', ...SCHEMA_FLAGS];
const keywords = Object.fromEntries(TYPES.map(type =>
  [type, common.concat(...schemaGroups.filter(([types]) => types.includes(type)).map(([, keys]) => keys))]));
const toolFields = ['title', 'description', 'outputSchema', 'annotations', 'scopes'];

function walk(value, work, depth = 1) {
  need(depth <= LIMIT.depth && ++work.nodes <= LIMIT.nodes, BOUNDS);
  if (Array.isArray(value)) {
    need(value.length <= LIMIT.array, BOUNDS);
    value.forEach(item => walk(item, work, depth + 1));
  } else if (plain(value)) {
    const pairs = entries(value);
    need(pairs.length <= LIMIT.members && (work.nodes += pairs.length) <= LIMIT.nodes, BOUNDS);
    for (const [key, item] of pairs) {
      need(safeKey(key) && unicode(key));
      walk(item, work, depth + 1);
    }
  } else need(value === null || typeof value === 'boolean' || unicode(value) || Number.isSafeInteger(value));
}
function list(value, max, unique = false) {
  need(Array.isArray(value));
  need(value.length <= max, BOUNDS);
  if (unique) distinct(value);
}
const distinct = values => need(new Set(values).size === values.length);
function text(value, max, totals) {
  need(typeof value === 'string');
  const length = bytes(value);
  need(length <= max && (totals.text += length) <= LIMIT.text, BOUNDS);
}
function literal(value, totals, depth = 1) {
  need(depth <= LIMIT.literalDepth && ++totals.literals <= LIMIT.literalNodes, BOUNDS);
  if (typeof value === 'string') text(value, LIMIT.literalBytes, totals);
  if (plain(value)) for (const key of keys(value)) text(key, LIMIT.literalBytes, totals);
  if (value !== null && typeof value === 'object') {
    for (const item of values(value)) literal(item, totals, depth + 1);
  }
}
const schemaText = entries({ title: LIMIT.title, description: LIMIT.description, pattern: LIMIT.pattern, format: LIMIT.literalBytes });
const bool = value => typeof value === 'boolean';
function schema(node, totals, work, depth = 1) {
  need(depth <= LIMIT.schemaDepth && ++totals.toolNodes <= LIMIT.toolNodes &&
    ++totals.schemaNodes <= LIMIT.schemaNodes, BOUNDS);
  work.spend('schemaNodes');
  need(plain(node) && TYPES.includes(node.type) && (depth !== 1 || node.type === 'object'), UNSUPPORTED);
  need(keys(node).every(key => keywords[node.type].includes(key)), UNSUPPORTED);
  for (const [key, max] of schemaText) if (hasOwn(node, key)) text(node[key], max, totals);
  for (const flag of SCHEMA_FLAGS) if (hasOwn(node, flag)) need(bool(node[flag]));
  for (const [, , low, high, min] of BOUND_FIELDS) {
    for (const value of [node[low], node[high]]) {
      need(value === undefined || (Number.isInteger(value) && value >= min && value <= MAX_BOUND));
    }
    need((node[low] ?? min) <= (node[high] ?? MAX_BOUND));
  }
  const { examples, enum: choices, const: value, type, properties, additionalProperties, required, items } = node;
  if (examples !== undefined) {
    list(examples, LIMIT.examples);
    examples.forEach(example => literal(example, totals));
  }
  if (hasOwn(node, 'default')) literal(node.default, totals);
  if (choices !== undefined || value !== undefined) {
    need(choices === undefined || value === undefined);
    const values = choices === undefined ? [value] : choices;
    list(values, LIMIT.enum, true);
    need(values.length > 0);
    need((totals.enums += values.length) <= LIMIT.enumTotal, BOUNDS);
    const kind = type === 'integer' ? 'number' : type;
    for (const entry of values) {
      need(kind === 'null' ? entry === null : typeof entry === kind);
      if (kind === 'string') text(entry, LIMIT.literalBytes, totals);
    }
  }
  if (type === 'object') {
    need(additionalProperties === undefined || bool(additionalProperties), UNSUPPORTED);
    need(properties === undefined || plain(properties), UNSUPPORTED);
    const names = keys(properties ?? {});
    need(names.length <= LIMIT.properties, BOUNDS);
    if (required !== undefined) {
      list(required, LIMIT.properties, true);
      need(required.every(key => names.includes(key)));
    }
    for (const key of names) {
      need(publicName(key, 'property'));
      schema(properties[key], totals, work, depth + 1);
    }
  }
  if (items !== undefined) schema(items, totals, work, depth + 1);
}

function inventory(candidate, verify, work) {
  need(closed(candidate, ['servers']));
  const { servers } = candidate;
  list(servers, LIMIT.servers);
  const totals = { tools: 0, scopes: 0, schemaNodes: 0, toolNodes: 0, literals: 0, text: 0, enums: 0 };
  distinct(servers.map(server => server?.server_id));
  for (const server of servers) {
    need(closed(server, ['server_id', 'identity_sha256', 'tools']));
    const { server_id, identity_sha256, tools } = server;
    need(publicName(server_id) && digest(identity_sha256));
    list(tools, LIMIT.tools);
    need((totals.tools += tools.length) <= LIMIT.tools, BOUNDS);
    distinct(tools.map(tool => tool?.name));
    for (const tool of tools) {
      need(closed(tool, ['name', 'inputSchema'], toolFields) && publicName(tool.name));
      for (const key of ['title', 'description']) if (hasOwn(tool, key)) text(tool[key], LIMIT[key], totals);
      const { annotations, scopes, inputSchema, outputSchema } = tool;
      if (annotations !== undefined) {
        need(closed(annotations, [], ['title', ...HINTS]));
        const { title, ...hints } = annotations;
        if (title !== undefined) text(title, LIMIT.title, totals);
        need(values(hints).every(bool));
      }
      if (scopes !== undefined) {
        list(scopes, LIMIT.scopes, true);
        need((totals.scopes += scopes.length) <= LIMIT.allScopes, BOUNDS);
        need(scopes.every(scope => publicName(scope, 'scope')));
      }
      totals.toolNodes = 0;
      schema(inputSchema, totals, work);
      if (outputSchema !== undefined) schema(outputSchema, totals, work);
    }
  }
  need(verify || totals.tools > 0);
}

export function validateDocument(doc, canonicalize, work) {
  walk(doc, { nodes: 0 });
  need(closed(doc, ['mode', 'candidate'], ['baseline']) && MODES.includes(doc.mode));
  const { candidate, baseline } = doc, verify = doc.mode === 'verify';
  need(hasOwn(doc, 'baseline') === verify);
  const bounded = (value, max) => need(bytes(canonicalize(value)) <= max, BOUNDS);
  bounded(doc, LIMIT.request);
  bounded(candidate, LIMIT.candidate);
  inventory(candidate, verify, work);
  if (verify) {
    need(closed(baseline, ['manifest', 'approved_sha256']) && digest(baseline.approved_sha256), BASELINE);
    bounded(baseline.manifest, LIMIT.manifest);
  }
}
