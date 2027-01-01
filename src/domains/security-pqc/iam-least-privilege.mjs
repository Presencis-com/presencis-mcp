import { API, PATH, SCHEMA, INVALID, HONESTY, SUMMARY, INPUT_DESCRIPTION, documentSchema,
  patchBundleSchema, patched } from './iam-least-privilege-schema.mjs';
import { bindIamLeastPrivilege } from './iam-least-privilege-bind.mjs';
import { receiptIntegersHold, receiptReplays, matchesPatchBundle } from './iam-least-privilege-verify.mjs';

const fixedStatements = ['cloud_api_mutated', 'credentials_accessed'];
export const iamLeastPrivilege = {
  type: 'stateless', api: API, units: 5,
  catalog: {
    name: 'Reduce excess access without breaking declared work', domain: 'Security', note: SUMMARY,
    limit: 'Up to 128 identities, 512 policy entries and 128 workloads',
  },
  release: { keywords: ['iam-least-privilege'], scopeNote: HONESTY, capabilityDomain: 'Security' },
  operations: [{
    path: PATH, kind: API, schema: SCHEMA, method: 'fixIamLeastPrivilege', tool: 'fix_iam_least_privilege', command: 'fix-iam',
    label: 'Least-privilege policy repair', documentDescription: INPUT_DESCRIPTION,
    toolDescription: SUMMARY + ' ' + HONESTY, documentSchema,
    parse: { exactNumbers: true, exactIntCode: INVALID, responseExactNumbers: true },
    echoes: ['request_id'], bind: bindIamLeastPrivilege,
    verifier: {
      graded: true, alwaysFalse: fixedStatements,
      integers: [{ description: 'Every count and index is within its published range', holds: receiptIntegersHold }],
      invariants: [{ description: 'The submitted permissions reproduce the signed result', holds: receiptReplays }],
      artifacts: [{
        fields: { patch_bundle: patchBundleSchema }, digestField: 'patch_bundle_sha256',
        due: receipt => receipt.verdict === patched, matches: matchesPatchBundle, alwaysFalse: fixedStatements,
      }],
    },
    cli: { help: SUMMARY },
    release: { exampleFile: 'iam-least-privilege.json', boundary: HONESTY, fixedStatements },
  }],
};
