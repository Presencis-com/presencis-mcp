import {
  API, PATH, SCHEMA, INVALID, HONESTY, SUMMARY, INPUT_DESCRIPTION, documentSchema,
  fixedStatements, limits, patchPlanSchema, triageBundleSchema,
} from './sbom-patch-prioritize-schema.mjs';
import { bindSbomPatchPrioritize } from './sbom-patch-prioritize-bind.mjs';
import { receiptIntegersHold, receiptReplays, matchesTriageBundle, matchesPatchPlan } from './sbom-patch-prioritize-verify.mjs';

export const sbomPatchPrioritize = {
  type: 'stateless', api: API, units: 5,
  catalog: {
    name: 'Prioritize software patches', domain: 'Security', note: SUMMARY,
    limit: 'Up to 32 packages, 24 findings and 12 upgrades',
  },
  release: { keywords: ['sbom-patch-prioritize'], scopeNote: HONESTY, capabilityDomain: 'Security' },
  operations: [{
    path: PATH, kind: API, schema: SCHEMA,
    method: 'prioritizeSbomPatches', tool: 'prioritize_sbom_patches', command: 'prioritize-sbom-patches',
    label: 'Software patch prioritization', toolDescription: SUMMARY + ' ' + HONESTY,
    documentDescription: INPUT_DESCRIPTION, documentSchema,
    parse: { exactNumbers: true, exactIntCode: INVALID, responseExactNumbers: true },
    maxResponseBytes: limits.signed, echoes: ['request_id', 'evaluated_at'], bind: bindSbomPatchPrioritize,
    verifier: {
      graded: true, alwaysFalse: fixedStatements,
      integers: [{ description: 'All signed counts and scores are bounded integers', holds: receiptIntegersHold }],
      invariants: [{ description: 'The submitted inventory reproduces the assessment and optimum', holds: receiptReplays }],
      artifacts: [
        { fields: { vex_triage_bundle: triageBundleSchema }, digestField: 'vex_triage_bundle_sha256',
          due: () => true, matches: matchesTriageBundle, alwaysFalse: fixedStatements },
        { fields: { sbom_patch_plan: patchPlanSchema }, digestField: 'sbom_patch_plan_sha256',
          due: () => true, matches: matchesPatchPlan, alwaysFalse: fixedStatements },
      ],
    },
    cli: { help: SUMMARY },
    release: { exampleFile: 'sbom-patch-prioritize.json', boundary: HONESTY, fixedStatements },
  }],
};
