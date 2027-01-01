import { API, PATH, SCHEMA, PARSE, HONESTY, documentSchema } from './split-settlement-schema.mjs';
import { bindSplitSettlement } from './split-settlement-bind.mjs';
import { receiptIntegersHold, receiptReplays } from './split-settlement-verify.mjs';

const label = 'Multi-party split settlement';
const HELP = 'Calculate proposed payee amounts, tax, withholding and refund reversals. A verified blocked result remains blocked.';

export const splitSettlement = {
  type: 'stateless',
  api: API,
  units: 3,
  catalog: { name: label, domain: 'fiscal-commerce', note: HELP, limit: 'Up to 64 order lines in one currency' },
  release: { keywords: ['split-settlement'], scopeNote: HONESTY, capabilityDomain: 'fiscal-commerce' },
  operations: [{
    path: PATH,
    kind: API,
    schema: SCHEMA,
    method: 'computeSplitSettlement',
    tool: 'compute_split_settlement',
    command: 'compute-split',
    label,
    parse: PARSE,
    documentSchema,
    documentDescription: documentSchema.description,
    toolDescription: HELP + ' ' + HONESTY,
    echoes: ['order_id', 'currency', 'tax_mode'],
    bind: bindSplitSettlement,
    verifier: {
      graded: true,
      alwaysFalse: ['payment_initiated', 'funds_custodied'],
      integers: [{ description: 'use exact integers within every published range', holds: receiptIntegersHold }],
      invariants: [{ description: 'match the complete settlement and refund calculation', holds: receiptReplays }],
      artifacts: [],
    },
    cli: { help: HELP },
    release: { exampleFile: 'split-settlement.json', boundary: HONESTY },
  }],
};
