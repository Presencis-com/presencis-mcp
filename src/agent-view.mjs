import { PIPELINE_TOOL } from './pipeline.mjs';
import { SUITES } from './agent-catalog.mjs';
import { budgetStateSnapshot } from './credit-budget.mjs';
import { MCP_PLUGINS } from './domains/index.mjs';
import { immutableJson } from './domains/registry.mjs';
import { isPlainObject, parseJsonStrict } from './verifier.mjs';

const CREDENTIAL_KEY = /^(?:api[_-]?key|authorization|headers|presencis[_-]api[_-]key)$/i;

const SHARED_TOOLS = new Set(['list_apis', 'api_health', 'whoami', 'verify_receipt_offline',
  'verify_tape_offline', 'verify_tfpak_offline']);
const PROMPT_OPERATIONS = new Map([
  ['integrate_bom_ci', ['verify_bom']],
  ['integrate_spend_mandate', ['mandate_open', 'mandate_reserve', 'mandate_settle', 'mandate_abort', 'mandate_refund', 'mandate_tape']],
  ['verify_release_pack', []],
  ['integrate_privacy_budget', ['privacy_create_budget', 'privacy_charge', 'privacy_tape']],
]);
const scopeNotes = new Map(MCP_PLUGINS.map(plugin => [plugin.api, plugin.release.scopeNote]));
const boundaries = new Map(MCP_PLUGINS.flatMap(plugin => (plugin.operations ?? plugin.writes)
  .map(op => [op.tool, op.release.boundary])));
const string = { type: 'string' };
const objectSchema = (properties, required) => ({
  type: 'object', properties, ...(required?.length && { required }), additionalProperties: false,
});

function scopedTool(tool, op) {
  const properties = Object.fromEntries(Object.entries(tool.inputSchema.properties ?? {}).map(([key, schema]) => [
    key, schema.type ? { type: schema.type } : {},
  ]));
  if (tool.name === 'list_apis') properties.operation = string;
  const description = op
    ? `${op.credits} credits. ${op.authRequired ? 'Key required.' : 'Key optional.'} ${op.operation.replaceAll('_', ' ')}.`
    : ({
      list_apis: '0 credits. List APIs or request one operation schema.',
      whoami: '0 credits. Read account scope with the configured key.',
      api_health: '0 credits. Check API health.',
      verify_receipt_offline: '0 credits. Verify a saved receipt.',
      verify_tape_offline: '0 credits. Verify a saved tape.',
      verify_tfpak_offline: '0 credits. Verify a saved pack.',
    })[tool.name];
  return { name: tool.name, description, annotations: tool.annotations,
    inputSchema: objectSchema(properties, tool.inputSchema.required) };
}

function priceSummary(operations) {
  const prices = new Map();
  for (const op of operations) {
    const rows = prices.get(op.api) ?? new Map();
    rows.set(op.method, op.credits);
    prices.set(op.api, rows);
  }
  const groups = new Map();
  for (const [api, rows] of prices) {
    const read = rows.get('GET'), write = rows.get('POST');
    const label = read !== undefined && write !== undefined && read !== write ? `read ${read}/write ${write}` : String(read ?? write);
    const names = groups.get(label) ?? [];
    names.push(api);
    groups.set(label, names);
  }
  return [...groups].map(([price, apis]) => `${price}: ${apis.join(', ')}`).join('; ');
}

function compactTools(operations, pipelines) {
  const annotations = (readOnlyHint, openWorldHint) => ({
    readOnlyHint, destructiveHint: !readOnlyHint, idempotentHint: readOnlyHint, openWorldHint,
  });
  return [
    { name: 'discover_apis', description: '0 credits. List operations; use an exact query for the complete input schema.',
      annotations: annotations(true, false), inputSchema: objectSchema({ query: { ...string, maxLength: 256 } }, ['query']) },
    { name: 'run_api', description: 'Run a hosted operation. JSON fields: document (POST body), params (route and cursor), idempotency_key. BOM allows raw_json. '
        + 'Tariffs vary. Keyed stateless reservations can be higher (at least 50). ' +
        (pipelines ? 'Use discover_apis for tariffs.' : priceSummary(operations)),
      annotations: annotations(false, true), inputSchema: objectSchema({
        operation: { ...string, minLength: 1, maxLength: 128 }, request_json: string,
      }, ['operation', 'request_json']) },
    { name: 'verify_receipt_offline', description: '0 credits. Verify signatures using the supplied keys. JSON requires receipt and keys_document.',
      annotations: annotations(true, false), inputSchema: objectSchema({ proof_json: string }, ['proof_json']) },
    { name: 'whoami', description: '0 credits. Read unsigned account scope and local budget.',
      annotations: annotations(true, true), inputSchema: objectSchema({}) },
  ];
}

export function createAgentView({ catalog, tools, resources = [], prompts = [], suite, mode = 'full', budget, pipelines = false }) {
  const operations = catalog.forSuite(suite);
  const byName = new Map(tools.map(tool => [tool.name, tool]));
  if (operations.some(op => !byName.has(op.operation))) throw new TypeError('unknown_operation');
  const scoped = suite !== undefined;
  const compact = mode === 'compact';
  const allowedOperations = new Set(operations.map(op => op.operation));
  const direct = scoped ? tools.filter(tool => allowedOperations.has(tool.name) || SHARED_TOOLS.has(tool.name)) : tools;
  const ordinaryTools = compact ? immutableJson(compactTools(operations, pipelines)) : scoped
    ? immutableJson(direct.map(tool => scopedTool(tool, catalog.find(tool.name, suite)))) : tools;
  const visibleTools = pipelines && !scoped ? immutableJson([...ordinaryTools, PIPELINE_TOOL]) : ordinaryTools;
  const allowedNames = new Set(visibleTools.map(tool => tool.name));
  const filteredResources = scoped ? immutableJson(resources.filter(({ uri }) =>
    uri === 'presencis://apis' || uri === 'presencis://keys' ||
    (uri.startsWith('presencis://schemas/') && catalog.allowsSchema(uri.split('/').at(-1), suite)))
    .map(resource => resource.uri === 'presencis://apis'
      ? { ...resource, description: `API catalog for ${suite}.` } : resource)) : resources;
  const filteredPrompts = compact ? Object.freeze([]) : scoped ? immutableJson(prompts.filter(prompt =>
    PROMPT_OPERATIONS.get(prompt.name)?.every(name => allowedOperations.has(name)))) : prompts;
  const instructions = scoped || compact ? [
    scoped ? `Suite: ${suite}.` : 'All suites.',
    compact ? 'Discover prices with discover_apis. Query an exact operation for its schema. Submit strict JSON with run_api.'
      : 'Use list_apis for prices and complete operation schemas.',
    'Set the server credential for key-required operations. Use whoami for account scope.',
    `Local credit cap: ${(budget && budgetStateSnapshot(budget).max_credits) ?? 'unlimited'}.`,
    'Each submission reserves credits, including retries using the same idempotency key. Billing deduplication is controlled by the upstream service.',
    'Signed results are verified locally. Read the receipt verdict for the outcome. Offline verification uses supplied keys.',
    operations.some(op => op.suites.includes('clinical-os')) ? 'Clinical results are decision support. Consult a clinician.' : '',
    pipelines && !scoped ? 'Use run_pipeline with a stable idempotency key. An identical pipeline retry shares its original reservation.' : '',
  ].filter(Boolean).join(' ') : null;

  function resolveOperation(name) {
    const found = catalog.find(name);
    if (!found) return { code: 'unknown_operation' };
    if (suite !== undefined && !found.suites.includes(suite)) return { code: 'suite_violation' };
    return { operation: found };
  }

  return Object.freeze({
    tools: visibleTools, allowedNames: name => allowedNames.has(name),
    allowedOperations: name => allowedOperations.has(name),
    instructions, resources: filteredResources, prompts: filteredPrompts,
    suite, mode, catalog, resolveOperation,
    describe(op, detail = false) {
      const tool = byName.get(op.operation);
      return {
        operation: op.operation, api: op.api, name: op.name, suites: op.suites,
        method: op.method, path: op.path, credits: op.credits,
        auth_required: op.authRequired, ledger_write: op.ledgerWrite,
        ...(detail && {
          input_schema: immutableJson(tool.inputSchema), description: tool.description, docs_url: op.docsUrl,
          receipt_kind: op.kind, receipt_schema: op.schema,
          ...(scopeNotes.has(op.api) && { scope_note: scopeNotes.get(op.api) }),
          ...(boundaries.get(op.operation) && { verification_boundary: boundaries.get(op.operation) }),
        }),
      };
    },
    tool(name) { return byName.get(name); },
  });
}

export function discoverApis(view, query, budget) {
  const found = view.catalog.find(query);
  let operations;
  if (!query || SUITES.includes(query)) {
    if (query && view.suite !== undefined && query !== view.suite) return { ok: false, code: 'suite_violation' };
    operations = view.catalog.forSuite(query || view.suite).map(op => view.describe(op));
  } else if (found) {
    const resolved = view.resolveOperation(query);
    if (resolved.code) return { ok: false, code: resolved.code };
    operations = [view.describe(found, true)];
  } else {
    if (view.catalog.operations.some(op => op.api === query)) return { ok: false, code: 'unknown_operation' };
    const term = query.toLowerCase();
    operations = view.catalog.forSuite(view.suite).filter(op =>
      [op.operation, op.api, op.name, view.tool(op.operation).description]
        .some(text => text.toLowerCase().includes(term))).slice(0, 20).map(op => view.describe(op));
  }
  return { ok: true, operation: 'discover_apis', data: { operations }, credits_accounted: 0,
    credits_remaining: budget ? budgetStateSnapshot(budget).remaining : null };
}

export function prepareApiCall(view, record, wrapper) {
  const { operation, method, path, ledger } = record;
  const invalid = () => ({ code: 'invalid_argument' });
  if (!isPlainObject(wrapper) || Object.keys(wrapper).some(key =>
    !['document', 'params', 'idempotency_key', 'raw_json'].includes(key))) return invalid();
  const params = Object.hasOwn(wrapper, 'params') ? wrapper.params : {};
  if (!isPlainObject(params)) return invalid();
  const document = wrapper.document;
  const hasDocument = Object.hasOwn(wrapper, 'document');
  if (Object.hasOwn(wrapper, 'raw_json')) {
    if (operation !== 'verify_bom' || hasDocument || typeof wrapper.raw_json !== 'string' || Object.keys(params).length) return invalid();
    let parsed;
    try {
      parsed = parseJsonStrict(wrapper.raw_json);
    } catch {
      return invalid();
    }
    if (!isPlainObject(parsed) || Object.keys(parsed).some(key => CREDENTIAL_KEY.test(key))) return invalid();
    return { args: { raw_json: wrapper.raw_json } };
  }
  if ((method === 'GET' && hasDocument) || (method === 'POST' && !isPlainObject(document))) return invalid();

  const routes = [...path.matchAll(/\{([a-z][a-z0-9_]*)\}/g)].map(([, key]) => key);
  const tape = method === 'GET' && path.endsWith('/tape');
  const permitted = tape ? [...routes, 'after', 'expected_prev_sha256', 'genesis_anchored'] : routes;
  if (Object.keys(params).some(key => !permitted.includes(key)) ||
      routes.some(key => !Object.hasOwn(params, key))) return invalid();
  const args = {};
  for (const [key, value] of Object.entries(params)) {
    const directKey = key === 'id' && record.api === 'mandates' ? 'mandate_id' : key;
    if (hasDocument && (Object.hasOwn(document, key) || Object.hasOwn(document, directKey))) return invalid();
    args[directKey] = value;
  }
  if (hasDocument) {
    if (Object.keys(document).some(key => CREDENTIAL_KEY.test(key))) return invalid();
    const flat = operation === 'verify_tfpak' || (ledger && record.api === 'mandates');
    if (flat) {
      const schema = view.tool(operation).inputSchema;
      if (Object.keys(document).some(key => Object.hasOwn(args, key) || !Object.hasOwn(schema.properties, key))) return invalid();
      Object.assign(args, document);
      if (schema.required?.some(key => !Object.hasOwn(args, key))) return invalid();
    } else args.document = document;
  }
  return { args };
}
