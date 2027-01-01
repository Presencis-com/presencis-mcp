import { API, SCHEMA, PATH, PARSE, documentSchema, HONESTY, HELP, MAX_RESPONSE, EXECUTION_FLAGS } from './three-way-reconcile-schema.mjs';
import { bindThreeWayReconcile } from './three-way-reconcile-bind.mjs';
import { receiptIntegersHold, receiptReplays } from './three-way-reconcile-verify.mjs';

const label = 'Three-way invoice reconciliation';
export const threeWayReconcile = {
  type: 'stateless', api: API, units: 4,
  catalog: { name: label, domain: 'fiscal-commerce', note: HELP, limit: 'Up to 32 invoice and credit documents and 32 settlements' },
  release: { keywords: ['three-way-reconcile'], scopeNote: HONESTY, capabilityDomain: 'fiscal-commerce' },
  operations: [{
    path: PATH, kind: API, schema: SCHEMA, method: 'reconcileThreeWay', tool: 'reconcile_three_way', command: 'reconcile-three-way',
    label, parse: PARSE, maxResponseBytes: MAX_RESPONSE, documentSchema, documentDescription: documentSchema.description,
    toolDescription: HELP + ' ' + HONESTY,
    echoes: ['batch_id', 'entity_id', 'currency', 'as_of'], bind: bindThreeWayReconcile,
    verifier: {
      graded: true,
      alwaysFalse: Object.keys(EXECUTION_FLAGS),
      integers: [{ description: 'use exact integers within every declared range', holds: receiptIntegersHold }],
      invariants: [{ description: 'match the complete reconciliation and accounting entries', holds: receiptReplays }],
      artifacts: [],
    },
    cli: { help: HELP }, release: { exampleFile: 'three-way-reconcile.json', boundary: HONESTY },
  }],
};
