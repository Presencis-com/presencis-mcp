import {
  BASELINE, BOUND_FIELDS, DIGEST_FIELDS, FACT_FIELDS, FINDINGS, HINTS, LIMIT, MANIFEST, MAX_BOUND, MISMATCH, PROFILE, SCHEMA_FLAGS, TYPES,
  closed, codesHold, compare, digest, need, publicName, sorted,
} from './mcp-pin-contract.mjs';

const absent = ['absent'];
const optional = (object, key, transform = value => value) =>
  Object.hasOwn(object, key) ? ['present', transform(object[key])] : absent;
const description = value => value.replace(/\r\n?/g, '\n').normalize('NFC');
const boundsOf = node => Object.fromEntries(BOUND_FIELDS.flatMap(([min, max, low, high]) =>
  [[min, node[low] ?? null], [max, node[high] ?? null]]));
const by = key => (left, right) => compare(left[key], right[key]);
const metadataKeys = ['title', 'description', 'default', 'examples', 'format', ...SCHEMA_FLAGS];
const toolFields = ['name', ...DIGEST_FIELDS, 'hints', 'scope_hashes', 'schema_facts', 'finding_codes', 'tool_sha256'];
const toolCommitment = (identity, facts, work) => work.tagged('tool', [identity, facts]);
const serverCommitment = ({ server_id, identity_sha256, tools }, work) =>
  work.tagged('server', [server_id, identity_sha256, tools.map(tool => tool.tool_sha256)]);

function schemaFacts(node, path, required, out, work) {
  const values = Object.hasOwn(node, 'const') ? [node.const] : node.enum;
  const metadata = Object.fromEntries(metadataKeys.filter(key => Object.hasOwn(node, key)).map(key => [key, node[key]]));
  out.push({
    path_sha256: work.tagged('schema_path', path),
    type: node.type,
    required,
    closed: node.additionalProperties === undefined ? null : !node.additionalProperties,
    ...boundsOf(node),
    enum_hashes: values ? values.map(value => work.tagged('enum_value', value)).sort(compare) : null,
    pattern_sha256: Object.hasOwn(node, 'pattern') ? work.tagged('pattern', node.pattern) : null,
    metadata_sha256: work.tagged('metadata', metadata),
  });
  for (const [key, child] of Object.entries(node.properties ?? {})) {
    schemaFacts(child, [...path, ['property', key]], node.required?.includes(key) ?? false, out, work);
  }
  if (node.items) schemaFacts(node.items, [...path, ['items']], null, out, work);
}

function toolRecord(tool, identity, findings, work) {
  const { name, ...shape } = tool;
  const facts = [];
  schemaFacts(tool.inputSchema, [['input']], null, facts, work);
  const inputPaths = new Set(facts.map(fact => fact.path_sha256));
  if (tool.outputSchema) schemaFacts(tool.outputSchema, [['output']], null, facts, work);
  const record = {
    name,
    ...Object.fromEntries(Object.entries({
      name, description: optional(tool, 'description', description),
      input_schema: tool.inputSchema, output_schema: optional(tool, 'outputSchema'),
      annotations: optional(tool, 'annotations'), scopes: optional(tool, 'scopes', values => [...values].sort(compare)),
      descriptor: tool, shape,
    }).map(([tag, value]) => [tag + '_sha256', work.tagged(tag, value)])),
    legacy_pin_sha256: work.wire({
      name, description: tool.description ?? null, inputSchema: tool.inputSchema, annotations: tool.annotations ?? null,
    }),
    hints: Object.fromEntries(HINTS.map(hint => [hint, tool.annotations?.[hint] ?? null])),
    scope_hashes: (tool.scopes ?? []).map(scope => work.tagged('scope', scope)).sort(compare),
    schema_facts: facts.sort(by('path_sha256')),
    finding_codes: findings,
  };
  const committed = { ...record, tool_sha256: toolCommitment(identity, record, work) };
  work.inputPaths.set(committed, inputPaths);
  return committed;
}

export function projectInventory(candidate, findingsFor, work) {
  const servers = candidate.servers.map(({ server_id, identity_sha256, tools }) => {
    const record = { server_id, identity_sha256,
      tools: tools.map(tool => toolRecord(tool, identity_sha256, findingsFor(tool), work)).sort(by('name')) };
    return { ...record, server_sha256: serverCommitment(record, work) };
  }).sort(by('server_id'));
  return { schema: MANIFEST, profile: PROFILE, servers };
}

const nullable = (value, holds) => value === null || holds(value);
const boolean = value => typeof value === 'boolean';
const rootHolds = fact => fact?.type === 'object' && fact.required === null;
const hashes = (list, max, min = 0) => Array.isArray(list) && list.length >= min && list.length <= max &&
  list.every(digest) && sorted(list);
function factHolds(fact) {
  if (!closed(fact, FACT_FIELDS) || !digest(fact.path_sha256) || !digest(fact.metadata_sha256) ||
      !TYPES.includes(fact.type) || !nullable(fact.required, boolean) ||
      !nullable(fact.closed, value => fact.type === 'object' && boolean(value)) ||
      !nullable(fact.pattern_sha256, value => fact.type === 'string' && digest(value)) ||
      !nullable(fact.enum_hashes, list => !['object', 'array'].includes(fact.type) && hashes(list, LIMIT.enum, 1))) return false;
  return BOUND_FIELDS.every(([min, max, , , low, types]) =>
    [min, max].every(key => nullable(fact[key], value =>
      types.includes(fact.type) && Number.isInteger(value) && value >= low && value <= MAX_BOUND)) &&
    (fact[min] ?? low) <= (fact[max] ?? MAX_BOUND));
}

const valid = condition => need(condition, BASELINE);
export function checkManifest(manifest, work, { clean = false } = {}) {
  valid(closed(manifest, ['schema', 'profile', 'servers']) && manifest.schema === MANIFEST && manifest.profile === PROFILE &&
    Array.isArray(manifest.servers) && manifest.servers.length <= LIMIT.servers);
  const roots = ['input', 'output'].map(kind => work.tagged('schema_path', [[kind]]));
  const absentOutput = work.tagged('output_schema', absent);
  const absentAnnotations = work.tagged('annotations', absent);
  const emptyScopes = [absent, ['present', []]].map(value => work.tagged('scopes', value));
  let tools = 0, nodes = 0, scopes = 0, enums = 0, poisoned = 0, findings = 0;
  for (const server of manifest.servers) {
    valid(closed(server, ['server_id', 'identity_sha256', 'server_sha256', 'tools']));
    const { server_id, identity_sha256, server_sha256, tools: entries } = server;
    valid(publicName(server_id) && digest(identity_sha256) && Array.isArray(entries) && (tools += entries.length) <= LIMIT.tools);
    for (const tool of entries) {
      valid(closed(tool, toolFields));
      const { name, hints, scope_hashes, schema_facts: facts, finding_codes: codes } = tool;
      valid(publicName(name) && DIGEST_FIELDS.every(key => digest(tool[key])) &&
        closed(hints, HINTS) && Object.values(hints).every(value => nullable(value, boolean)) &&
        (tool.annotations_sha256 !== absentAnnotations || HINTS.every(key => hints[key] === null)) &&
        hashes(scope_hashes, LIMIT.scopes) && (!scope_hashes.length === emptyScopes.includes(tool.scopes_sha256)) &&
        Array.isArray(facts) && facts.length <= LIMIT.toolNodes && codesHold(codes, FINDINGS) && (!clean || !codes.length));
      findings += codes.length;
      poisoned += Number(codes.length > 0);
      valid((scopes += scope_hashes.length) <= LIMIT.allScopes && (nodes += facts.length) <= LIMIT.schemaNodes);
      work.spend('baselineFacts', facts.length, LIMIT.schemaNodes);
      for (const fact of facts) {
        valid(factHolds(fact));
        valid((enums += fact.enum_hashes?.length ?? 0) <= LIMIT.enumTotal);
      }
      valid(sorted(facts, fact => fact.path_sha256));
      const [input, output] = roots.map(root => facts.find(fact => fact.path_sha256 === root));
      valid(rootHolds(input) && (tool.output_schema_sha256 === absentOutput ? !output : rootHolds(output)));
      valid(tool.name_sha256 === work.tagged('name', name));
      const { tool_sha256, ...record } = tool;
      valid(tool_sha256 === toolCommitment(identity_sha256, record, work));
    }
    valid(sorted(entries, tool => tool.name) && server_sha256 === serverCommitment(server, work));
  }
  valid(sorted(manifest.servers, server => server.server_id));
  return { servers: manifest.servers.length, tools, poisoned, findings };
}

export function checkDerivedFacts(before, after, { absentOutput, canonicalize, inputPaths }) {
  const equal = (a, b) => canonicalize(a) === canonicalize(b);
  need(before.descriptor_sha256 !== after.descriptor_sha256 || DIGEST_FIELDS.every(key => before[key] === after[key]), BASELINE);
  for (const [key, facts] of [['annotations_sha256', 'hints'], ['scopes_sha256', 'scope_hashes']]) {
    need(before[key] !== after[key] || equal(before[facts], after[facts]), BASELINE);
  }
  const input = before.input_schema_sha256 === after.input_schema_sha256;
  const output = before.output_schema_sha256 === after.output_schema_sha256;
  const prior = before.schema_facts, next = after.schema_facts;
  if (input && output) need(equal(prior, next), BASELINE);
  else if (input || output) {
    const paths = inputPaths.get(after);
    const expected = next.filter(fact => paths.has(fact.path_sha256) ? input : output);
    const known = new Set(expected.map(fact => fact.path_sha256));
    const actual = before.output_schema_sha256 === absentOutput && input ? prior :
      prior.filter(fact => known.has(fact.path_sha256));
    need(equal(actual, expected), BASELINE);
  }
}

export function approvedManifest(baseline, work) {
  if (baseline === undefined) return { servers: [] };
  const { manifest, approved_sha256 } = baseline;
  checkManifest(manifest, work, { clean: true });
  need(work.wire(manifest) === approved_sha256, MISMATCH);
  return manifest;
}

export function candidateIndex(manifest) {
  return manifest.servers.map(({ server_id, identity_sha256, tools }) =>
    ({ server_id, identity_sha256, tools: tools.map(tool => [tool.name, tool.tool_sha256]) }));
}
