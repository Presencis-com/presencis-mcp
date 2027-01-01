import { normalizeRequest } from './split-settlement-input.mjs';
import { replayCalculation } from './split-settlement-replay.mjs';
import { matchesCalculation } from './split-settlement-verify.mjs';

export function bindSplitSettlement(payload, body, helpers) {
  let expected;
  return receipt => {
    try {
      expected ??= replayCalculation(normalizeRequest(payload), helpers);
      return matchesCalculation(receipt, expected) ? null : 'The signed settlement differs from the submitted order.';
    } catch {
      return 'The submitted settlement request is invalid.';
    }
  };
}
