import { INVALID } from './policy-solve-input.mjs';
import { FIXED_FLAGS, HONESTY, KIND, PATH, SCHEMA, documentSchema } from './policy-solve-schema.mjs';
import { bindPolicy, integersHold, receiptHolds } from './policy-solve-consistency.mjs';

const summary = 'Solve Boolean and bounded integer policy constraints and verify the resulting assignment or contradiction.';
export default {
  type: 'stateless',
  api: KIND,
  units: 3,
  catalog: {
    name: 'Policy Constraint Solver', domain: 'agent-safety', note: summary,
    limit: '512 Boolean variables, 16 bounded integer variables, 1,024 rules',
  },
  release: { keywords: ['policy-constraints', 'policy-solve'], scopeNote: summary, capabilityDomain: 'Agent safety' },
  operations: [{
    method: 'solvePolicyConstraints', tool: 'solve_policy_constraints', command: 'solve-policy',
    path: PATH, kind: KIND, schema: SCHEMA, label: 'Policy solve',
    parse: { exactNumbers: true, exactIntCode: INVALID, responseExactNumbers: true },
    documentSchema, toolDescription: summary,
    documentDescription: 'Closed policy problem with declarations, constraints and optional search preferences and budgets.',
    echoes: ['problem_id', 'theory'], bind: bindPolicy,
    verifier: {
      graded: true,
      invariants: [{ description: 'carry a complete and internally consistent policy witness', holds: receiptHolds }],
      integers: [{ description: 'carry bounded whole-number counts, limits, values and proof literals', holds: integersHold }],
      alwaysFalse: FIXED_FLAGS, artifacts: [],
    },
    cli: { help: summary },
    release: { exampleFile: 'policy-solve.json', boundary: HONESTY },
  }],
};
