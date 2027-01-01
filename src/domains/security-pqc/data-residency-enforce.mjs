import {
  API, PATH, SCHEMA, INVALID, HONESTY, SUMMARY, INPUT_DESCRIPTION, REPLAY_DESCRIPTION, documentSchema, fixedStatements, limits,
  decisionField, decisionDigest, decisionSchema, routingField, routingDigest, routingSchema,
} from './data-residency-enforce-schema.mjs';
import { bindDataResidencyRequest } from './data-residency-enforce-bind.mjs';
import {
  residencyIntegersHold, residencyReceiptReplays, matchesResidencyDecision, matchesSovereignRoutingPlan,
} from './data-residency-enforce-verify.mjs';

export const dataResidencyEnforce = {
  type: 'stateless', api: API, units: 5,
  catalog: {
    name: 'Enforce data residency', domain: 'Security', note: SUMMARY,
    limit: 'Up to 7 stages, 21 configurations and 54 links',
  },
  release: { keywords: ['data-residency-enforce'], scopeNote: HONESTY, capabilityDomain: 'Security' },
  operations: [{
    path: PATH, kind: API, schema: SCHEMA, method: 'enforceDataResidency', tool: 'enforce_data_residency',
    command: 'enforce-data-residency', label: 'Data residency enforcement',
    toolDescription: SUMMARY + ' ' + REPLAY_DESCRIPTION, documentDescription: INPUT_DESCRIPTION, documentSchema,
    parse: { exactNumbers: true, exactIntCode: INVALID, responseExactNumbers: true },
    maxResponseBytes: limits.response, bind: bindDataResidencyRequest,
    verifier: {
      graded: true, alwaysFalse: fixedStatements,
      integers: [{ description: 'All counts and references are exact and bounded', holds: residencyIntegersHold }],
      invariants: [{
        description: 'The declared transfers reproduce the decision and minimum permitted route',
        holds: residencyReceiptReplays,
      }],
      artifacts: [
        {
          fields: { [decisionField]: decisionSchema }, digestField: decisionDigest,
          due: () => true, matches: matchesResidencyDecision, alwaysFalse: fixedStatements,
        },
        {
          fields: { [routingField]: routingSchema }, digestField: routingDigest,
          due: () => true, matches: matchesSovereignRoutingPlan, alwaysFalse: fixedStatements,
        },
      ],
    },
    cli: { help: SUMMARY },
    release: { exampleFile: 'data-residency-enforce.json', boundary: HONESTY, fixedStatements },
  }],
};
