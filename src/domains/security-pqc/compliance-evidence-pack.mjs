import { ACTIONS, ACTIONS_DIGEST, API, documentSchema, evidencePackSchema, fixedStatements, gapActionsSchema,
  HONESTY, INPUT_DESCRIPTION, INVALID, PACK, PACK_DIGEST, PATH, SCHEMA, SUMMARY } from './compliance-evidence-schema.mjs';
import { matchesComplianceEvidencePack, matchesComplianceGapActions, validComplianceIntegers, validComplianceReplay } from './compliance-evidence-verify.mjs';
import { bindComplianceEvidence } from './compliance-evidence-bind.mjs';

export const complianceEvidencePackMcp = {
  type: 'stateless', api: API, units: 4,
  catalog: {
    name: 'Build a compliance evidence pack', domain: 'Security', note: SUMMARY,
    limit: 'Up to 4 frameworks, 2 scopes and 20 evidence snapshots',
  },
  release: { keywords: ['compliance-evidence-pack'], scopeNote: HONESTY, capabilityDomain: 'Security' },
  operations: [{
    path: PATH, kind: API, schema: SCHEMA, method: 'buildComplianceEvidencePack', tool: 'build_compliance_evidence_pack',
    command: 'build-compliance-evidence-pack', label: 'Compliance evidence pack',
    toolDescription: SUMMARY + ' ' + HONESTY, documentDescription: INPUT_DESCRIPTION, documentSchema,
    parse: { exactNumbers: true, exactIntCode: INVALID, responseExactNumbers: true },
    echoes: ['request_id', 'evaluated_at'], bind: bindComplianceEvidence,
    verifier: {
      graded: true, alwaysFalse: fixedStatements,
      integers: [{
        description: 'All signed counts, ages and coverage values are exact and bounded',
        holds: validComplianceIntegers,
      }],
      invariants: [{
        description: 'The declared evidence reproduces the signed assessment and both commitments',
        holds: validComplianceReplay,
      }],
      artifacts: [
        { fields: { [PACK]: evidencePackSchema }, digestField: PACK_DIGEST, due: () => true,
          matches: matchesComplianceEvidencePack, alwaysFalse: fixedStatements },
        { fields: { [ACTIONS]: gapActionsSchema }, digestField: ACTIONS_DIGEST, due: () => true,
          matches: matchesComplianceGapActions, alwaysFalse: fixedStatements },
      ],
    },
    cli: { help: SUMMARY },
    release: { exampleFile: 'compliance-evidence-pack.json', boundary: HONESTY, fixedStatements },
  }],
};
