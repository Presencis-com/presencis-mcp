import clinical from './clinical/index.mjs';
import securityPqc from './security-pqc/index.mjs';
import agentSafety from './agent-safety/index.mjs';
import fiscalCommerce from './fiscal-commerce/index.mjs';
import solversMigration from './solvers-migration/index.mjs';
import aiSurgery from './ai-surgery/index.mjs';
import scienceSilicon from './science-silicon/index.mjs';

import { compileDomains } from './registry.mjs';

export { REGISTRY_DOMAINS } from './core-identities.mjs';
export { NATIVE_POOL_PROFILES } from './native-job.mjs';

const executableBarrels = [
  ['clinical', clinical],
  ['security-pqc', securityPqc],
  ['agent-safety', agentSafety],
  ['fiscal-commerce', fiscalCommerce],
  ['solvers-migration', solversMigration],
];
const compiled = compileDomains([
  ...executableBarrels,
  ['ai-surgery', aiSurgery],
  ['science-silicon', scienceSilicon],
]);

export const DOMAIN_NATIVE_JOBS = Object.freeze(compiled.flatMap(domain => domain.nativeJobs));
export const DOMAIN_NATIVE_JOBS_BY_LANE = Object.freeze(Object.fromEntries(
  compiled.map(({ lane, nativeJobs }) => [lane, nativeJobs])));
export const DOMAIN_PLUGINS = Object.freeze(compiled.slice(0, executableBarrels.length)
  .map(({ lane, plugins }) => Object.freeze({ lane, plugins })));

export const MCP_PLUGINS = Object.freeze(DOMAIN_PLUGINS.flatMap(domain => domain.plugins));
export const DOMAIN_LEDGERS = Object.freeze(MCP_PLUGINS.filter(plugin => plugin.type === 'ledger'));
export const DOMAIN_TAPE_LEDGERS = Object.freeze(DOMAIN_LEDGERS.filter(plugin => plugin.reads.some(op => op.action === 'tape')));
export const DOMAIN_COMPUTE_OPERATIONS = Object.freeze(MCP_PLUGINS.flatMap(plugin => plugin.operations ?? []));
export const DOMAIN_LEDGER_WRITES = Object.freeze(DOMAIN_LEDGERS.flatMap(plugin => plugin.writes));
export const DOMAIN_LEDGER_READS = Object.freeze(DOMAIN_LEDGERS.flatMap(plugin => plugin.reads));
export const DOMAIN_WRITES = Object.freeze(MCP_PLUGINS.flatMap(plugin => plugin.operations ?? plugin.writes));
export const DOMAIN_OPERATIONS = Object.freeze(MCP_PLUGINS.flatMap(plugin =>
  plugin.operations ?? [...plugin.writes, ...plugin.reads]));

const credits = units => `${units} Compute Credit${units === 1 ? '' : 's'}`;
export const DOMAIN_CATALOG = Object.freeze(MCP_PLUGINS.map(plugin => {
  const { api, catalog, units } = plugin;
  const ledger = plugin.type === 'ledger';
  const writes = ledger ? plugin.writes : plugin.operations;
  const reads = ledger ? plugin.reads : [];
  return Object.freeze({
    slug: api,
    ...catalog,
    tier: ledger ? 'tier1_eu_ledger' : 'public_sandbox_or_key',
    operations: Object.freeze([...writes.map(op => 'POST ' + op.path), ...reads.map(op => 'GET ' + op.path)]),
    limit: catalog.limit + ' · ' + (ledger ? `read: ${credits(units.read)}, write: ${credits(units.write)}` : credits(units)),
    docs_url: `https://presencis.dev/apis/${api.replaceAll('_', '-')}/`,
    mcp_tools: Object.freeze([...writes, ...reads].map(op => op.tool)),
  });
}));
