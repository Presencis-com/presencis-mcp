import { parseArgs } from 'node:util';
import { AirlockError } from './airlock-contract.mjs';
import { withAirlockFiles } from './airlock-files.mjs';
import { canonicalJson, parseAirlockJson } from './airlock-json.mjs';
import { BOUNDS, LIMIT, closed, digest, need, publicName } from './mcp-pin-contract.mjs';
import { replayMcpPin } from './mcp-pin-replay.mjs';

const USAGE = 'invalid_mcp_pin_options';
export const flags = [
  ['--offline', 'Run offline.'], ['--out', 'Private output file.'],
  ['--pin-file', 'Approved manifest.'], ['--approved-sha256', 'Approval digest.'],
  ['--server-id', 'Server ID.'], ['--identity-sha256', 'Identity commitment.'],
  ['--ci', 'Deterministic output.'],
].map(([name, description]) => ({
  name, description, type: ['--offline', '--ci'].includes(name) ? 'boolean' : 'string', ...(name === '--out' && { required: true }),
}));
const options = Object.fromEntries(flags.map(({ name, type }) => [name.slice(2), { type, multiple: true }]));
function localOptions(args, { isSecretText }) {
  need(!args.some(arg => arg === '--' || /^--[^=]+=/.test(arg)), USAGE);
  const { values, positionals: [input, ...extra] } = parseArgs({ args, options, allowPositionals: true });
  need(input && !extra.length && !input.startsWith('-') && !isSecretText(input), USAGE);
  for (const [name, [value, ...repeated]] of Object.entries(values)) {
    need(!repeated.length && (value === true || (value && !value.startsWith('-') &&
      (name.endsWith('sha256') ? digest(value) : !isSecretText(value)))), USAGE);
    values[name] = value;
  }
  const { out, 'pin-file': pin, 'approved-sha256': approved, 'server-id': server, 'identity-sha256': identity } = values;
  need(out && !!pin === !!approved && !!server === !!identity && (!server || publicName(server)), USAGE);
  return { input, out, pin, approved, server, identity };
}

const transport = 524_288;
function read(files, path) {
  // Normalize zero literals outside strings.
  const raw = files.read(path, transport).replace(
    /^\uFEFF|"(?:[^"\\]|\\[^])*"|(^|[[:, \t\r\n])-?0(?:\.0+)?(?:[eE][+-]?\d+)?(?=[,}\] \t\r\n]|$)/g,
    (token, prefix) => prefix === undefined ? token.replace(/^\uFEFF/, '') : prefix + '0',
  );
  let nodes = 0;
  const budget = { take(depth) { need(depth < LIMIT.depth && ++nodes <= LIMIT.nodes, BOUNDS); }, width() {} };
  return parseAirlockJson(raw, { budget, maxBytes: transport }).value;
}

const unsigned = { signed: false, network_egress: false, api_calls_attempted: 0 };
const summaryFields = ['mode', 'verdict', 'baseline_sha256', 'mcp_pin_manifest_sha256', 'enforcement_policy_sha256'];
export async function runMcpPin(args, ctx) {
  try {
    const { input, out, pin, approved, server, identity } = localOptions(args, ctx.helpers);
    return await withAirlockFiles(files => {
      let candidate = read(files, input);
      if (server) {
        need(closed(candidate, ['tools']));
        candidate = { servers: [{ server_id: server, identity_sha256: identity, tools: candidate.tools }] };
      }
      const doc = { mode: pin ? 'verify' : 'snapshot', candidate };
      if (pin) doc.baseline = { manifest: read(files, pin), approved_sha256: approved };
      const target = files.reserve(out);
      const { body, extra } = replayMcpPin(doc);
      const report = value => ctx.write(JSON.stringify(value) + '\n');
      if (!pin && body.poisoned_tool_count) {
        report({ ...unsigned, mode: doc.mode, verdict: body.verdict, approval_required: true });
        return 1;
      }
      const summary = { ...unsigned, ...Object.fromEntries(summaryFields.map(key => [key, body[key]])) };
      files.publish([{ target, content: canonicalJson(pin ? { ...summary, ...extra } : extra.mcp_pin_manifest) }]);
      report(pin ? summary : { ...summary, approval_required: true });
      return !pin || body.verdict === 'pinned' ? 0 : 1;
    });
  } catch (error) {
    const input = error instanceof AirlockError && ![USAGE, 'airlock_file_refused'].includes(error.code);
    ctx.writeErr(input ? 'MCP tool pin assessment refused.\n' : 'Invalid options or unsafe file operation.\n');
    return input ? 1 : 2;
  }
}
