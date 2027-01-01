import { readInventory } from './sbom-patch-prioritize-replay.mjs';
import { receiptReplays } from './sbom-patch-prioritize-verify.mjs';

const refusal = 'The signed assessment differs from the inventory.';

export function bindSbomPatchPrioritize(document, canonicalBody, helpers) {
  // Extra root fields still reach core's full-body binding.
  if (readInventory(document, helpers, true).canonical !== canonicalBody) throw TypeError(refusal);
  return receipt => {
    try {
      return helpers.canonicalize(receipt.replay_input) === canonicalBody && receiptReplays(receipt, helpers) ? null : refusal;
    } catch {
      return refusal;
    }
  };
}
