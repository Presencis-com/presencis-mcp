import { CLASS_B_WRITE_UNITS, CORE_COMPUTE, CORE_LEDGERS, CORE_OTHER_ROUTES } from './domains/core-identities.mjs';

export const SUITES = Object.freeze(['agent-os', 'governance-os', 'commerce-os', 'clinical-os', 'workspace-os', 'core']);
export const AGENT_FLAGS = Object.freeze(['--suite', '--mode', '--max-credits', '--idempotency-key', '--enable-pipelines']);

const compactTools = new Set(['discover_apis', 'run_api', 'verify_receipt_offline', 'whoami', 'run_pipeline']);
const clientMethods = new Set(['budget', 'suite', 'withIdempotencyKey', 'withSuite', 'runPipeline']);

export function assertAgentNamespace({ coreFlags, plugins, domainOperations, domainLedgers, catalog }) {
  const flags = [...coreFlags, ...domainLedgers.map(plugin => plugin.idFlag),
    ...domainOperations.flatMap(op => (op.cli?.flags ?? []).map(flag => flag.name))];
  const apiSlugs = new Set(catalog.operations.map(op => op.api));
  if (flags.some(flag => AGENT_FLAGS.includes(flag)) ||
      domainOperations.some(op => compactTools.has(op.tool) || clientMethods.has(op.method)) ||
      plugins.some(plugin => compactTools.has(plugin.api)) ||
      catalog.operations.some(op => compactTools.has(op.operation) || compactTools.has(op.api) ||
        (op.api !== op.operation && apiSlugs.has(op.operation)))) {
    throw new TypeError('Agent namespace collision.');
  }
}

const groups = Object.freeze([
  ['core', 'attestation bom causal compute erasure_dispersal graph_phi model_header_audit optimality_drift_monitor privacy provenance ratchet release tfpak threshold_custody tpm_quote_verify wasm_bounds_gate wire_protocol_guard'],
  ['agent-os', 'agent_shield causal_undo command_grammar_guard decision_arbiter licence_verify model_admission policy_replay token_diet'],
  ['governance-os', 'board_assurance_pack control_evidence_resolve fairness_matrix policy_drift pqc_cbom procurement_screen_stateless proof_axiom_audit reg_impact sbom_cra_rubric shadow_reconcile_diff'],
  ['commerce-os', 'commerce_margin decimal_migration kyb_resolve procurement vcg_tax'],
  ['clinical-os', 'ai_proposal_gate clinical_triage dicom_phi_gate duty_escalation ehds_access fhir_bundle_gate life_safety_redirect polypharmacy snomed_subsumption'],
  ['workspace-os', 'doc_quarantine knowledge_compiler residency_siem'],
  ['agent-os commerce-os', 'mandates'],
  ['agent-os workspace-os', 'decision_gate'],
  ['governance-os workspace-os', 'sovereignty_dial'],
  ['commerce-os workspace-os', 'payee_shield spreadsheet_audit'],
  ['clinical-os workspace-os', 'pii_scrub'],
].map(Object.freeze));

const lanes = new Map([
  ['agent-safety', 'agent-os'], ['security-pqc', 'governance-os'], ['fiscal-commerce', 'commerce-os'],
  ['clinical', 'clinical-os'], ['solvers-migration', 'workspace-os'],
]);
const domains = new Map([
  ...lanes, ['Security', 'governance-os'], ['Clinical & Healthcare Safety', 'clinical-os'],
  ['Operations planning', 'workspace-os'], ['Network operations', 'workspace-os'], ['Data migration', 'workspace-os'],
]);

// The original ledgers predate compiled per-operation descriptors. Fix their method and route identities here.
const ledgerRoutes = new Map([
  ['ratchet', 'ratchet_append:+ ratchet_head:{subject}'],
  ['mandates', 'mandate_open:+ mandate_reserve:+{id}/reserve mandate_settle:+{id}/settle mandate_abort:+{id}/abort mandate_refund:+{id}/refund mandate_tape:{id}/tape'],
  ['provenance', 'provenance_append:+{chain_id}/events provenance_head:{chain_id}/head provenance_tape:{chain_id}/tape provenance_proof:{chain_id}/proof/{seq}'],
  ['privacy', 'privacy_create_budget:+ privacy_charge:+{budget_id}/charge privacy_tape:{budget_id}/tape'],
  ['procurement', 'procurement_screen:+{ledger_id}/screen procurement_head:{ledger_id}/head procurement_tape:{ledger_id}/tape'],
  ['policy_drift', 'policy_create_baseline:+ policy_check_drift:+{baseline_id}/check policy_tape:{baseline_id}/tape'],
  ['vcg_tax', 'vcg_clear:+{clearing_id}/vcg spatial_tax_calculate:+{clearing_id}/tax commerce_tape:{clearing_id}/tape'],
  ['threshold_custody', 'custody_open_ceremony:+ custody_approve_ceremony:+{ceremony_id}/approve custody_tape:{ceremony_id}/tape'],
]);

const originalStateless = new Map([
  ['bom', 'verify_bom'], ['compute', 'attest_compute'], ['tfpak', 'verify_tfpak'],
  ['release', 'sign_release'], ['causal', 'verify_causal'], ['attestation', 'verify_attestation'],
]);
const schemaApis = new Map([
  ['ai-bom', 'bom'], ['cbom', 'pqc_cbom'], ['vsbom', 'bom'], ['bom-composition', 'bom'],
  ['living-vsbom', 'ratchet'], ['lip-compute', 'compute'], ['metered-receipt', 'mandates'],
]);
const ledgerReceipts = new Map([
  ['ratchet_append', ['vsbom_ratchet', null]], ['ratchet_head', ['vsbom_ratchet', null]],
  ...['open', 'reserve', 'settle', 'abort', 'refund'].map(action => [
    'mandate_' + action, [null, 'presencis-metered-receipt-v1'],
  ]),
  ['provenance_append', ['provenance_event', 'presencis-provenance-spine-v1']],
  ['provenance_head', ['provenance_event', 'presencis-provenance-spine-v1']],
  ['provenance_proof', ['provenance_inclusion_proof', 'presencis-provenance-proof-v1']],
  ['privacy_create_budget', ['privacy_budget_created', 'presencis-privacy-budget-v1']],
  ['privacy_charge', ['privacy_budget_charge', 'presencis-privacy-budget-v1']],
  ['procurement_screen', ['procurement_screening', 'presencis-procurement-v1']],
  ['procurement_head', ['procurement_screening', 'presencis-procurement-v1']],
  ['policy_create_baseline', ['policy_baseline_created', 'presencis-policy-drift-v1']],
  ['policy_check_drift', ['policy_drift_check', 'presencis-policy-drift-v1']],
  ['vcg_clear', ['vcg_clearing', 'presencis-commerce-clearing-v1']],
  ['spatial_tax_calculate', ['spatial_tax_calculation', 'presencis-commerce-clearing-v1']],
  ['custody_open_ceremony', ['custody_ceremony_opened', 'presencis-custody-v1']],
  ['custody_approve_ceremony', ['custody_ceremony_approval', 'presencis-custody-v1']],
]);
const commandOverrides = new Map([
  ['spatial_tax_calculate', 'spatial-tax'], ['custody_open_ceremony', 'custody-open'],
  ['custody_approve_ceremony', 'custody-approve'],
]);
const free = new Set(['list_apis', 'api_health', 'whoami', 'verify_receipt_offline', 'verify_tape_offline',
  'verify_tfpak_offline', 'discover_apis']);
const fail = (code) => { throw new TypeError(code); };
const checkSuite = (suite) => {
  if (suite !== undefined && !SUITES.includes(suite)) fail('suite_violation');
};
const positive = value => Number.isSafeInteger(value) && value > 0;
const creditText = n => `${n} Compute Credit${n === 1 ? '' : 's'}`;
const markerCount = text => (text.match(/compute[\s_-]*credits?/gi) ?? []).length;

function computeTariff(limit) {
  const match = / · ([1-9][0-9]*) Compute Credit(s?)$/.exec(limit);
  const cost = Number(match?.[1]);
  if (!match || markerCount(limit) !== 1 || !positive(cost) || match[0] !== ' · ' + creditText(cost) ||
      !limit.endsWith(match[0])) fail('pricing_unavailable');
  return cost;
}

function classifyDomain(plugin) {
  const suite = lanes.get(plugin.lane);
  const described = domains.get(plugin.catalog.domain);
  if (!suite || (described && described !== suite)) fail('suite_violation');
  if (plugin.api !== 'network_resilience') return Object.freeze([suite]);
  if (plugin.lane !== 'solvers-migration' || plugin.type !== 'stateless' || plugin.operations.length !== 1 ||
      plugin.operations[0].path !== '/v1/compute/network-resilience' ||
      plugin.operations[0].tool !== 'solve_network_resilience') fail('suite_violation');
  return Object.freeze(['core']);
}

function coreLedgerRoute(api, tool, method, path) {
  const root = CORE_LEDGERS.find(row => row[1] === api)?.[0];
  const identity = ledgerRoutes.get(api)?.split(' ').find(row => row.startsWith(tool + ':'));
  if (!root || !identity) return false;
  const suffix = identity.slice(tool.length + 1);
  const write = suffix.startsWith('+');
  const tail = write ? suffix.slice(1) : suffix;
  return method === (write ? 'POST' : 'GET') && path === (tail ? root + '/' + tail : root);
}

function routeParts(route) {
  const match = /^(GET|POST) (\/v1(?:\/(?:[a-z0-9_-]+|\{[a-z][a-z0-9_]*\}))+)(\?after=0)?$/.exec(route);
  if (!match || match[0] !== route || (match[3] && (match[1] !== 'GET' || !match[2].endsWith('/tape')))) {
    fail('pricing_unavailable');
  }
  return [match[1], match[2]];
}

export function hostedIdentities(plugins) {
  const membership = new Map(groups.flatMap(([suites, apis]) =>
    apis.split(' ').map(api => [api, suites.split(' ')])));
  const identity = (method, path, api, operation, suites = membership.get(api)) =>
    Object.freeze({ method, path, api, operation, suites: Object.freeze([...suites]) });
  return Object.freeze([
    ...CORE_OTHER_ROUTES.map(([path, api]) => identity('POST', path, api, originalStateless.get(api))),
    ...CORE_COMPUTE.map(([api, path, , , tool]) => identity('POST', path, api, tool)),
    ...CORE_LEDGERS.flatMap(([root, api]) => ledgerRoutes.get(api).split(' ').map(row => {
      const [operation, suffix] = row.split(':');
      const write = suffix.startsWith('+');
      const tail = write ? suffix.slice(1) : suffix;
      return identity(write ? 'POST' : 'GET', tail ? root + '/' + tail : root, api, operation);
    })),
    ...plugins.flatMap(plugin => {
      const suites = classifyDomain(plugin);
      return [
        ...(plugin.operations ?? plugin.writes).map(op => identity('POST', op.path, plugin.api, op.tool, suites)),
        ...(plugin.reads ?? []).map(op => identity('GET', op.path, plugin.api, op.tool, suites)),
      ];
    }),
  ].sort((a, b) => a.operation < b.operation ? -1 : Number(a.operation > b.operation)));
}

export function compileAgentCatalog({ liveApis, coreApis, computeOperations, plugins = [], domainOperations = [] }) {
  const membership = new Map();
  for (const [suites, slugs] of groups) {
    const names = Object.freeze(suites.split(' '));
    for (const slug of slugs.split(' ')) {
      if (membership.has(slug)) fail('suite_violation');
      membership.set(slug, names);
    }
  }
  if (coreApis.length !== membership.size || new Set(coreApis.map(row => row.slug)).size !== membership.size ||
      coreApis.some(row => !membership.has(row.slug))) fail('suite_violation');

  const pluginByApi = new Map(plugins.map(plugin => [plugin.api, plugin]));
  const domainByTool = new Map(domainOperations.map(op => [op.tool, op]));
  const computeByTool = new Map(computeOperations.filter(op => !op.lane).map(op => [op.tool, op]));
  const byName = new Map(), byApi = new Map(), routes = [];
  if (pluginByApi.size !== plugins.length || domainByTool.size !== domainOperations.length) fail('unknown_operation');

  for (const row of liveApis) {
    const { slug: api, limit, tier } = row;
    const plugin = pluginByApi.get(api);
    const ledger = tier === 'tier1_eu_ledger';
    if (!ledger && tier !== 'public_sandbox_or_key') fail('pricing_unavailable');
    if (byApi.has(api) || Boolean(plugin) === membership.has(api)) fail('unknown_operation');
    const suites = plugin ? classifyDomain(plugin) : membership.get(api);
    const hosted = row.mcp_tools.filter(tool => tool !== 'verify_tfpak_offline');
    if (!hosted.length || hosted.length !== row.operations.length) fail('unknown_operation');
    if (!plugin && ledger && hosted.length !== ledgerRoutes.get(api)?.split(' ').length) fail('pricing_unavailable');
    if (!plugin && originalStateless.has(api) && hosted.length !== 1) fail('pricing_unavailable');
    const records = [];
    byApi.set(api, records);
    if (plugin && (ledger !== (plugin.type === 'ledger') ||
        hosted.length !== (ledger ? plugin.writes.length + plugin.reads.length : plugin.operations.length))) {
      fail('pricing_unavailable');
    }
    for (const [index, operation] of hosted.entries()) {
      const [method, path] = routeParts(row.operations[index]);
      const ledgerWrite = ledger && method === 'POST';
      const descriptor = plugin ? domainByTool.get(operation) : computeByTool.get(operation);
      let credits, kind = descriptor?.kind ?? null, schema = descriptor?.schema ?? null;
      if (plugin) {
        const declared = ledger ? (ledgerWrite ? plugin.writes : plugin.reads) : plugin.operations;
        if (!descriptor || descriptor.api !== api || descriptor.lane !== plugin.lane || descriptor.path !== path ||
            !declared.some(op => op.tool === operation && op.path === path) ||
            (!ledger && method !== 'POST')) fail('pricing_unavailable');
        if (ledger) {
          credits = ledgerWrite ? plugin.units.write : plugin.units.read;
          if (!positive(plugin.units.read) || !positive(plugin.units.write) ||
              markerCount(limit) !== 2 ||
              !limit.endsWith(` · read: ${creditText(plugin.units.read)}, write: ${creditText(plugin.units.write)}`)) {
            fail('pricing_unavailable');
          }
        } else {
          credits = plugin.units;
          if (credits !== computeTariff(limit)) fail('pricing_unavailable');
        }
      } else if (ledger) {
        if (!coreLedgerRoute(api, operation, method, path) || markerCount(limit)) fail('pricing_unavailable');
        credits = ledgerWrite ? CLASS_B_WRITE_UNITS : 1;
        [kind, schema] = ledgerReceipts.get(operation) ?? [null, null];
      } else if (originalStateless.has(api)) {
        const route = CORE_OTHER_ROUTES.find(row => row[1] === api);
        if (method !== 'POST' || path !== route?.[0] || operation !== originalStateless.get(api) || markerCount(limit)) {
          fail('pricing_unavailable');
        }
        credits = 1;
        [, , kind, schema = null] = route;
      } else {
        if (method !== 'POST' || descriptor?.api !== api || descriptor.path !== path) fail('pricing_unavailable');
        credits = computeTariff(limit);
      }
      if (!positive(credits)) fail('pricing_unavailable');
      if (byName.has(operation) || free.has(operation)) fail('unknown_operation');
      const record = Object.freeze({
        operation, api, name: row.name, suites, method, path, credits, authRequired: ledger,
        ledger, ledgerWrite, lane: plugin?.lane ?? null, kind, schema,
        command: descriptor?.command ?? commandOverrides.get(operation) ?? operation.replaceAll('_', '-'), docsUrl: row.docs_url ?? null,
      });
      records.push(record);
      byName.set(operation, record);
      const segments = path.split('/');
      const variable = segment => segment.startsWith('{');
      const overlaps = ({ record: other, segments: parts }) => other.method === method && parts.length === segments.length &&
        parts.every((part, i) => part === segments[i] || variable(part) || variable(segments[i]));
      if (routes.some(overlaps)) fail('unknown_operation');
      routes.push({ record, segments });
    }
  }

  if (byApi.size !== membership.size + plugins.length ||
      domainOperations.some(op => byName.get(op.tool)?.api !== op.api) ||
      computeByTool.size !== [...byName.values()].filter(op => computeByTool.has(op.operation)).length) fail('unknown_operation');
  for (const [name, record] of byName) {
    if (name !== record.api && byApi.has(name)) fail('unknown_operation');
  }

  const operations = Object.freeze([...byName.values()]);
  const scopes = new Map(SUITES.map(suite => [suite, Object.freeze(operations.filter(op => op.suites.includes(suite)))]));
  return Object.freeze({
    operations,
    find(name, suite) {
      checkSuite(suite);
      const aliases = byApi.get(name);
      const record = byName.get(name) ?? (aliases?.length === 1 ? aliases[0] : undefined);
      return suite === undefined || record?.suites.includes(suite) ? record : undefined;
    },
    matchRoute(method, path) {
      if (typeof path !== 'string' || path.includes('#')) return undefined;
      const [pathname, query, extra] = path.split('?');
      const parts = pathname.split('/');
      if (extra !== undefined || (query !== undefined && !(
        method === 'GET' && pathname.endsWith('/tape') && /^after=(?:0|[1-9][0-9]*)$/.test(query) &&
        Number.isSafeInteger(Number(query.slice(6))) && !/\s/.test(query)
      ))) return undefined;
      return routes.find(({ record, segments }) => record.method === method && parts.length === segments.length &&
        segments.every((segment, i) => segment === parts[i] ||
          (segment.startsWith('{') && /^(?:[A-Za-z0-9._~!$&'()*+,;=:@-]|%[A-Fa-f0-9]{2})+$/.test(parts[i]) &&
           !/^(?:\.|%2e){1,2}$/i.test(parts[i]))))?.record;
    },
    forSuite(suite) {
      checkSuite(suite);
      return suite === undefined ? operations : scopes.get(suite);
    },
    allowsSchema(slug, suite) {
      checkSuite(suite);
      const api = schemaApis.get(slug);
      return suite === undefined || scopes.get(suite).some(op => op.api === api || (slug === 'cbom' && op.api === 'bom'));
    },
    creditsFor(tool) { return free.has(tool) ? 0 : byName.get(tool)?.credits; },
  });
}
