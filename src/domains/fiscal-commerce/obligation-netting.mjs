import { API, PATH, SCHEMA, UNITS, PARSE, HONESTY, documentSchema } from './obligation-netting-schema.mjs';
import { bindObligationNetting } from './obligation-netting-bind.mjs';
import { receiptIntegersHold, receiptReplays } from './obligation-netting-verify.mjs';

const label = 'Multilateral obligation netting';
const help = 'Calculate circular debt cancellation and proposed settlement transfers.';
const limit = 'Up to 64 participants and 512 obligations in one currency';
export const obligationNetting = {
  type: 'stateless', api: API, units: UNITS,
  catalog: { name: label, domain: 'fiscal-commerce', note: help, limit },
  release: { keywords: ['obligation-netting'], scopeNote: HONESTY, capabilityDomain: 'fiscal-commerce' },
  operations: [{
    path: PATH,
    kind: API,
    schema: SCHEMA,
    method: 'netMultilateralObligations',
    tool: 'net_multilateral_obligations',
    command: 'net-obligations',
    label,
    parse: PARSE,
    documentSchema,
    documentDescription: documentSchema.description,
    toolDescription: help + ' Successful receipt verification checks the calculation. A verified blocked result remains blocked. ' + HONESTY,
    echoes: ['batch_id', 'currency'],
    bind: bindObligationNetting,
    verifier: {
      graded: true,
      alwaysFalse: ['payment_initiated', 'funds_custodied'],
      invariants: [{ description: 'match the replay of the original directed flows and liquidity ceilings', holds: receiptReplays }],
      integers: [{ description: 'use exact integers in every published numeric range', holds: receiptIntegersHold }],
      artifacts: [],
    },
    cli: { help },
    release: { exampleFile: 'obligation-netting.json', boundary: HONESTY },
  }],
};
