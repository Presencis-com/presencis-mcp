import { readFileSync } from 'node:fs';
import { parseJsonStrict } from './verifier.mjs';
import { AGENT_FLAGS, SUITES } from './agent-catalog.mjs';
import { getClientAgentOptions } from './client.mjs';
import { budgetStateSnapshot, isCreditBudget } from './credit-budget.mjs';
import { validateIdempotencyKey } from './submission.mjs';

export { AGENT_FLAGS, assertAgentNamespace } from './agent-catalog.mjs';
const names = Object.freeze(['suite', 'mode', 'maxCredits', 'idempotencyKey', 'pipelines']);
const invalid = () => { throw new TypeError('Invalid agent configuration.'); };

export function resolveAgentOptions(options = {}, env = process.env) {
  const {
    client,
    suite = env.PRESENCIS_MCP_SUITE,
    mode = env.PRESENCIS_MCP_MODE ?? 'full',
    maxCredits: cap = env.PRESENCIS_MAX_CREDITS,
    budget,
    pipelines = env.PRESENCIS_PIPELINES_ENABLED === 'true',
    pipelineTrust,
  } = options;
  let maxCredits = cap;
  if (typeof maxCredits === 'string') {
    if (!/^(?:0|[1-9][0-9]*)$/.test(maxCredits) || /\s/.test(maxCredits)) invalid();
    maxCredits = Number(maxCredits);
  }
  if (typeof pipelines !== 'boolean' || (suite !== undefined && !SUITES.includes(suite)) || !['full', 'compact'].includes(mode) ||
      (maxCredits !== undefined && (!Number.isSafeInteger(maxCredits) || maxCredits < 0)) ||
      (budget !== undefined && (maxCredits !== undefined || !isCreditBudget(budget)))) invalid();

  const tracked = getClientAgentOptions(client);
  if (client != null && (suite !== undefined || maxCredits !== undefined || budget !== undefined)) {
    if (!tracked) invalid();
    if (suite !== undefined && tracked.suite !== undefined && tracked.suite !== suite) invalid();
    if (maxCredits !== undefined && budgetStateSnapshot(tracked.budget).max_credits !== maxCredits) invalid();
    if (budget !== undefined && budget !== tracked.budget) invalid();
  }
  const trust = pipelines && (pipelineTrust ?? (env.PRESENCIS_PIPELINE_TRUST_FILE
    ? readPipelineTrust(env.PRESENCIS_PIPELINE_TRUST_FILE) : undefined));
  return Object.freeze({ client, suite: suite ?? tracked?.suite, mode, maxCredits, budget,
    ...(pipelines && { pipelines, ...(trust && { pipelineTrust: trust }) }) });
}

export function readPipelineTrust(file) {
  return parseJsonStrict(readFileSync(file, 'utf8'));
}

export function parseAgentFlags(argv) {
  const args = [], options = {};
  const boundary = argv.indexOf('--');
  for (let i = 0; i < argv.length; i++) {
    if (i === boundary) {
      args.push(...argv.slice(i));
      break;
    }
    const token = argv[i];
    const index = AGENT_FLAGS.indexOf(token);
    if (index === -1) {
      if (AGENT_FLAGS.some(flag => token.startsWith(flag + '='))) invalid();
      args.push(token);
      continue;
    }
    const name = names[index];
    const value = name === 'pipelines' ? true : argv[++i];
    if (Object.hasOwn(options, name) || value === undefined || (typeof value === 'string' && value.startsWith('--'))) invalid();
    options[name] = value;
  }
  if (Object.hasOwn(options, 'idempotencyKey')) validateIdempotencyKey(options.idempotencyKey);
  return { args, options };
}
