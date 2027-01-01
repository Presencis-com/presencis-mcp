import { reconstructComplianceEvidence } from './compliance-evidence-reconstruct.mjs';
import { matchesComplianceBody } from './compliance-evidence-verify.mjs';

export function bindComplianceEvidence(document, canonicalBody, helpers) {
  return receipt => {
    try {
      if (canonicalBody === helpers.canonicalize(receipt.replay_input)) {
        const expected = reconstructComplianceEvidence(document, receipt.observed_at, helpers);
        if (matchesComplianceBody(receipt, expected.body, helpers.canonicalize)) return null;
      }
    } catch {
      // An incomplete calculation fails request binding.
    }
    return 'The signed assessment differs from the submitted compliance evidence.';
  };
}
