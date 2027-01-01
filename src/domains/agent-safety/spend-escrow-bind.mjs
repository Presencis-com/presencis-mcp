import { BOUNDS, LIMIT, PLAN_DIGEST, requireSpend, size } from './spend-escrow-contract.mjs';
import { replaySpendEscrow, validateSpendEscrow } from './spend-escrow-replay.mjs';
import { documentSchema } from './spend-escrow-schema.mjs';

const refusal = 'Signed spend receipt disagrees with the submitted snapshot or expected plan.';

export function bindSpendEscrow(document, body, helpers) {
  const { canonicalize, sha256Hex } = helpers;
  if (canonicalize(document) !== body) throw new TypeError(refusal);
  // Validate the declared fields before sending. The shared binding hashes the entire body,
  // and an extra top-level field cannot belong to a valid signed spend snapshot.
  const fields = Object.entries(document);
  const declared = fields.filter(([name]) => Object.hasOwn(documentSchema.properties, name));
  if (declared.length !== fields.length) {
    requireSpend(size(body) <= LIMIT.request, BOUNDS);
    validateSpendEscrow(Object.fromEntries(declared), canonicalize);
    return () => refusal;
  }
  const { plan: { batch_id, mode, verdict }, digest } = replaySpendEscrow(document, helpers);
  const docDigest = sha256Hex(body);
  // The shared binding checks kind, schema and the request digest before invoking this hook.
  return receipt => {
    try {
      const holds = receipt.doc_sha256 === docDigest && canonicalize(receipt.spend_snapshot) === body &&
        receipt.batch_id === batch_id && receipt.mode === mode && receipt.verdict === verdict &&
        receipt[PLAN_DIGEST] === digest;
      return holds ? null : refusal;
    } catch {
      return refusal;
    }
  };
}
