import { replay } from './iam-least-privilege-patch.mjs';
import { matchesCalculation } from './iam-least-privilege-verify.mjs';

export function bindIamLeastPrivilege(document, canonicalBody, helpers) {
  let expected;
  return receipt => {
    try {
      expected ??= replay(document, helpers);
      if (canonicalBody === helpers.canonicalize(receipt.replay_input) && matchesCalculation(receipt, expected, helpers)) return null;
    } catch {
      // The shared client checks the request hash before calling this checker.
    }
    return 'The signed repair differs from the submitted policy or declared work.';
  };
}
