import { AirlockError, BOUNDS, INVALID, LIMIT, digest, requireAirlock } from './airlock-contract.mjs';
import { detect } from './airlock-detect.mjs';
import { analyzeAirlock, renderAirlock } from './airlock-engine.mjs';
import { withAirlockFiles } from './airlock-files.mjs';
import { canonicalJson } from './airlock-json.mjs';
import { localPrimitives, readAirlockJson } from './airlock-local.mjs';
import { normalize } from './airlock-normalize.mjs';
import { checkIssuedOutput, rehydrateAirlockOutput } from './airlock-rehydrate.mjs';
import { airlockFlags } from './airlock-schema.mjs';

export { airlockFlags };

const USAGE = 'invalid_airlock_options';
const REFUSED = 'airlock_processing_refused';
function optionsFor(args, helpers) {
  const options = Object.create(null);
  const files = [];
  for (let i = 0; i < args.length; i++) {
    const argument = args[i];
    const rule = airlockFlags.find(entry => entry.name === argument);
    if (!rule) {
      requireAirlock(typeof argument === 'string' && argument.length > 0 && !argument.startsWith('-') &&
        !helpers.isSecretText(argument), USAGE);
      files.push(argument);
    } else {
      requireAirlock(!Object.hasOwn(options, argument), USAGE);
      if (rule.type === 'boolean') options[argument] = true;
      else {
        const value = args[++i];
        requireAirlock(typeof value === 'string' && value.length > 0 && !value.startsWith('-') &&
          (argument === '--expected-vault-sha256' ? digest(value) : !helpers.isSecretText(value)), USAGE);
        options[argument] = value;
      }
    }
  }
  const { '--offline': offline = false, '--submit-raw': online = false, '--rehydrate': restore = false,
    '--out': out, '--vault': vault, '--expected-vault-sha256': expected, '--vault-out': vaultOut,
    '--receipt-out': receiptOut } = options;
  requireAirlock(files.length === 1 && out && offline !== online, USAGE);
  requireAirlock(restore ? offline && vault && expected && !vaultOut && !receiptOut : !vault && !expected, USAGE);
  requireAirlock(!receiptOut || online, USAGE);
  return { input: files[0], online, restore, out, vault, expected, vaultOut, receiptOut };
}

const item = (target, value) => ({ target, content: canonicalJson(value) });

export function runAirlockRehydrate(options, files, ctx) {
  const read = path => readAirlockJson(files.read(path, LIMIT.artifact), { max: LIMIT.artifact, strict: true });
  const input = read(options.input), vault = read(options.vault);
  const output = files.reserve(options.out);
  const restored = rehydrateAirlockOutput(input, vault, options.expected);
  files.publish([item(output, restored)]);
  ctx.write(JSON.stringify({ status: 'restored', signing_status: 'unsigned', airlock_vault_sha256: options.expected }) + '\n');
  return 0;
}

async function remote(document, analysis, ctx) {
  const { vault_key_hex: _key, ...submission } = document;
  const { payload, custom_literals: literals = [] } = submission;
  function hasSecret(value) {
    if (typeof value === 'string') {
      return normalize(value.replaceAll('\u00ad', '')).views
        .some(({ text }) => ctx.helpers.isSecretText(text.replaceAll('\u00ad', '')));
    }
    return value !== null && typeof value === 'object' && Object.values(value).some(hasSecret);
  }
  requireAirlock(!analysis.hardSecret && !ctx.helpers.holdsCredential(submission) &&
    !hasSecret(submission), REFUSED);
  if (submission.format === 'chat_messages') {
    for (const message of payload) {
      for (const { function: { arguments: args } } of message.tool_calls ?? []) {
        requireAirlock(typeof args !== 'string' || !hasSecret(JSON.parse(args)), REFUSED);
      }
    }
  }
  for (const literal of literals) {
    try {
      for (const { text } of normalize(literal).views) {
        detect(text, '', null, category => {
          requireAirlock(!['provider_secret', 'pem_private_key', 'jwt_token'].includes(category), REFUSED);
        });
      }
    } catch { requireAirlock(false, REFUSED); }
  }
  const client = ctx.client;
  requireAirlock(client?.apiBase === 'https://api.presencis.dev', REFUSED);
  const response = await client.airlockScrubPayload(submission);
  requireAirlock(response?.ok && response.offline_verification?.ok, REFUSED);
  try {
    if (response.airlock_vault) checkIssuedOutput(response.airlock_output, response.airlock_vault);
  } catch { requireAirlock(false, REFUSED); }
  return { body: response.receipt, extra: response };
}

async function runScrub(options, files, ctx) {
  const document = readAirlockJson(files.read(options.input, LIMIT.request));
  const analysis = analyzeAirlock(document, canonicalJson, options.online);
  const out = files.reserve(options.out);
  const vault = options.vaultOut ? files.reserve(options.vaultOut) : null;
  const receipt = options.receiptOut ? files.reserve(options.receiptOut) : null;
  requireAirlock(!analysis.issue || vault, USAGE);
  const { body, extra } = options.online ? await remote(document, analysis, ctx) :
    renderAirlock(analysis, document.vault_key_hex, localPrimitives);
  const items = [];
  if (extra.airlock_vault) {
    const values = extra.airlock_vault.entries.map(entry => entry.value);
    requireAirlock(vault && !ctx.helpers.holdsCredential(values) && !values.some(ctx.helpers.isSecretText), REFUSED);
    items.push(item(vault, extra.airlock_vault));
  }
  if (receipt) items.push(item(receipt, body));
  if (Object.hasOwn(extra, 'airlock_output')) items.push(item(out, extra.airlock_output));
  files.publish(items);
  const status = Object.fromEntries(['egress_verdict', 'category_counts', 'covert_channels_removed',
    'doc_sha256', 'airlock_output_sha256', 'airlock_vault_sha256'].map(key => [key, body[key]]));
  status.signing_status = options.online ? 'verified' : 'unsigned';
  ctx.write(JSON.stringify(status) + '\n');
  return body.egress_verdict === 'egress_blocked' ? 1 : 0;
}

export async function runAirlock(args, ctx) {
  let options;
  try {
    options = optionsFor(args, ctx.helpers);
    return await withAirlockFiles(files => options.restore
      ? runAirlockRehydrate(options, files, ctx) : runScrub(options, files, ctx));
  } catch (error) {
    const code = error instanceof AirlockError ? error.code : REFUSED;
    const input = [USAGE, INVALID, BOUNDS].includes(code) ||
      (!options?.restore && code !== REFUSED && code !== 'airlock_file_refused');
    ctx.writeErr(input ? 'Invalid input.\n' : 'Airlock refused.\n');
    return input ? 2 : 1;
  }
}
