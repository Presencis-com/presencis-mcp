import { requestGraph } from './obligation-netting-schema.mjs';
import { replayCalculation, WashSearchLimit } from './obligation-netting-replay.mjs';
import { matchesCalculation } from './obligation-netting-verify.mjs';

export function bindObligationNetting(payload) {
  let calculated;
  return receipt => {
    // The client checks the receipt's document hash before invoking this check.
    try {
      calculated ??= replayCalculation(requestGraph(payload));
      return matchesCalculation(receipt, calculated) ? null : 'The signed netting calculation differs from the submitted obligations.';
    } catch (error) {
      if (error instanceof WashSearchLimit) return 'The submitted obligations exceed the ownership search limit.';
      if (error instanceof TypeError) return 'The submitted obligation netting request is invalid.';
      throw error;
    }
  };
}
