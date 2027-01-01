import { replayRequest } from './three-way-reconcile-replay.mjs';
import { matchesCalculation } from './three-way-reconcile-verify.mjs';

export function bindThreeWayReconcile(payload, body, helpers) {
  let expected;
  return receipt => {
    try {
      expected ??= replayRequest(payload, helpers);
      return matchesCalculation(receipt, expected, helpers.canonicalize) ? null
        : 'The reconciliation differs from the submitted document.';
    } catch {
      return 'The submitted reconciliation document is invalid.';
    }
  };
}
