import { ARTIFACT } from './doc-airlock-schema.mjs';
import { AirlockInputError, canonicalJson, parseLocalJson } from './doc-airlock-json.mjs';
import { replayDocumentBundle } from './doc-airlock-replay.mjs';
import { localBundleHolds } from './doc-airlock-verify.mjs';

const maxRawBytes = 524288;

async function readInput(stdin) {
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  let text = '';
  let bytes = 0;
  let pendingHigh = '';
  for await (const chunk of stdin) {
    let data;
    if (typeof chunk === 'string') {
      if (chunk.length > maxRawBytes - bytes) throw new AirlockInputError();
      let joined = pendingHigh + chunk;
      pendingHigh = '';
      if (/[\ud800-\udbff]$/.test(joined)) {
        pendingHigh = joined.at(-1);
        joined = joined.slice(0, -1);
      }
      if (/[\ud800-\udfff]/u.test(joined)) throw new AirlockInputError();
      data = Buffer.from(joined);
    } else {
      if (pendingHigh || !(chunk instanceof Uint8Array)) throw new AirlockInputError();
      data = chunk;
    }
    bytes += data.length;
    if (bytes > maxRawBytes) throw new AirlockInputError();
    text += decoder.decode(data, { stream: true });
  }
  if (pendingHigh) throw new AirlockInputError();
  return text + decoder.decode();
}

export async function runDocumentDisarm(args, ctx) {
  let document;
  try {
    if (args.length !== 1 || args[0] !== '--offline') throw new AirlockInputError();
    document = parseLocalJson(await readInput(ctx.stdin));
  } catch {
    ctx.writeErr('Invalid document bundle input or invocation.\n');
    return 2;
  }
  try {
    const { assessment, [ARTIFACT]: bundle } = replayDocumentBundle(document, { local: true });
    if (!localBundleHolds(assessment, { [ARTIFACT]: bundle })) throw new Error();
    const result = { signing_status: 'unsigned', network_contacted: false, assessment, [ARTIFACT]: bundle };
    const staged = canonicalJson(result) + '\n';
    ctx.write(staged);
    return 0;
  } catch (error) {
    if (error instanceof AirlockInputError) {
      ctx.writeErr('Invalid document bundle input or invocation.\n');
      return 2;
    }
    ctx.writeErr('The complete local assessment could not be issued.\n');
    return 1;
  }
}
