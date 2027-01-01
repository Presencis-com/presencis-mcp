import {
  API, SCHEMA, PATH, PARSE, documentSchema, FLAGS, HELP, HONESTY, MAX_RESPONSE, reportSchema, scheduleSchema,
} from './margin-tariff-simulate-schema.mjs';
import { bindMarginTariffSimulate } from './margin-tariff-simulate-bind.mjs';
import { receiptIntegersHold, receiptReplays, reportMatches, scheduleMatches } from './margin-tariff-simulate-verify.mjs';

export const marginTariffSimulate = {
  type: 'stateless',
  api: API,
  units: 4,
  catalog: {
    name: 'Margin, FX and tariff simulator', domain: 'fiscal-commerce', note: HELP,
    limit: 'Up to 8 SKUs, 24 BOM entries and 3 shocks, subject to aggregate limits',
  },
  release: { keywords: ['margin-tariff-simulate'], scopeNote: HONESTY, capabilityDomain: 'fiscal-commerce' },
  operations: [{
    path: PATH, kind: API, schema: SCHEMA,
    method: 'simulateMarginTariff', tool: 'simulate_margin_tariff', command: 'simulate-margin-tariff',
    label: 'Margin, FX and tariff simulation', parse: PARSE, maxResponseBytes: MAX_RESPONSE,
    documentSchema, documentDescription: documentSchema.description, toolDescription: HELP + ' ' + HONESTY,
    echoes: ['quote_id', 'as_of', 'base_currency'], bind: bindMarginTariffSimulate,
    verifier: {
      graded: true,
      alwaysFalse: Object.keys(FLAGS),
      integers: [{ description: 'use exact bounded financial integers', holds: receiptIntegersHold }],
      invariants: [{ description: 'reproduce the complete simulation and minimum prices', holds: receiptReplays }],
      artifacts: [
        { fields: { margin_tariff_report: reportSchema }, digestField: 'margin_tariff_report_sha256', due: () => true, matches: reportMatches },
        { fields: { repricing_schedule: scheduleSchema }, digestField: 'repricing_schedule_sha256', due: () => true, matches: scheduleMatches,
          alwaysFalse: ['prices_changed', 'quote_issued'] },
      ],
    },
    cli: { help: HELP },
    release: { exampleFile: 'margin-tariff-simulate.json', boundary: HONESTY },
  }],
};
