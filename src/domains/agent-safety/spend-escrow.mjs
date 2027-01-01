import { ARTIFACT, EXECUTION, FLAGS, HONESTY, INVALID, KIND, LIMIT, PATH, PLAN_DIGEST, SCHEMA } from './spend-escrow-contract.mjs';
import { caughtSample, documentSchema, planSchema, sample } from './spend-escrow-schema.mjs';
import { bindSpendEscrow } from './spend-escrow-bind.mjs';
import { integersHold, planMatches, receiptHolds } from './spend-escrow-verify.mjs';

const summary = 'Allocate proposed agent spending across shared budgets, calculate approval requirements and escrow releases, and identify actions to block or freeze.';
const documentDescription = 'Structured mandate hierarchy, currency limits, historical usage, proposed spending and release conditions. The signed receipt includes the supplied snapshot.';

export default {
  type: 'stateless', api: KIND, units: 3,
  catalog: {
    name: 'Agent Spend Mandate Escrow', domain: 'agent-safety', note: summary,
    limit: '16 actions, 24 nodes, 32 budgets, 48 usage rows',
  },
  release: { keywords: ['agent-spend', 'spend-mandate-escrow'], scopeNote: HONESTY, capabilityDomain: 'Agent safety' },
  operations: [{
    path: PATH, kind: KIND, schema: SCHEMA, method: 'planSpendMandateEscrow',
    tool: 'plan_spend_mandate_escrow', command: 'spend-mandate-escrow', label: 'Spend mandate escrow',
    parse: { exactNumbers: true, responseExactNumbers: true, exactIntCode: INVALID },
    maxResponseBytes: LIMIT.response,
    documentSchema: { ...documentSchema, examples: [sample, caughtSample] },
    documentDescription, toolDescription: summary,
    echoes: ['batch_id', 'mode'], bind: bindSpendEscrow,
    verifier: {
      graded: true, alwaysFalse: FLAGS,
      invariants: [{ description: 'carry a consistent spend plan commitment', holds: receiptHolds }],
      integers: [{ description: 'carry exact bounded decimal amounts', holds: integersHold }],
      artifacts: [{
        fields: { [ARTIFACT]: planSchema }, digestField: PLAN_DIGEST, due: () => true, matches: planMatches,
      }],
    },
    cli: { help: summary },
    release: { exampleFile: 'spend-mandate-escrow.json', boundary: HONESTY, fixedStatements: [EXECUTION] },
  }],
};
