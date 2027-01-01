import { API, INVALID, SCHEMA, receiptProperties } from './doc-airlock-schema.mjs';
import { AirlockInputError, canonicalJson, sha256 } from './doc-airlock-json.mjs';
import { replayDocumentBundle } from './doc-airlock-replay.mjs';

const mismatch = 'The signed result differs from the submitted document bundle.';
const keys = ['kind', 'schema', 'doc_sha256', ...Object.keys(receiptProperties)];

export function bindDocumentBundle(document, canonicalBody) {
  if (!document || !Object.hasOwn(document, 'consent_to_remote') || document.consent_to_remote !== true) {
    throw new AirlockInputError(INVALID);
  }
  let expected;
  return receipt => {
    try {
      if (receipt.kind !== API || receipt.schema !== SCHEMA || receipt.doc_sha256 !== sha256(canonicalBody)) return mismatch;
      expected ??= replayDocumentBundle(document).assessment;
      if (keys.every(key => canonicalJson(expected[key]) === canonicalJson(receipt[key]))) return null;
    } catch {
      // A malformed expected request cannot bind a signed result.
    }
    return mismatch;
  };
}
