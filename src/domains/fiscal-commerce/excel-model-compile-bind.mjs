import { replay } from './excel-model-compile-replay.mjs';
import { matchesBusiness } from './excel-model-compile-verify.mjs';

export function bindExcelModelCompile(payload, body, helpers) {
  let expected;
  return receipt => {
    try {
      expected ??= replay(payload, helpers);
      if (matchesBusiness(receipt, expected.receipt, helpers.canonicalize)) return null;
    } catch {
      return 'The submitted spreadsheet model is invalid.';
    }
    return 'The receipt differs from the submitted spreadsheet model.';
  };
}
