import {
  API, auditSchema, compiledSchema, documentSchema, FLAGS, HELP, HONESTY, MAX_RESPONSE, PARSE, PATH, SCHEMA,
} from './excel-model-compile-schema.mjs';
import { bindExcelModelCompile } from './excel-model-compile-bind.mjs';
import { auditMatches, compiledMatches, receiptIntegersHold, receiptReplays } from './excel-model-compile-verify.mjs';

const label = 'Excel financial model compiler';
export const excelModelCompile = {
  type: 'stateless', api: API, units: 4,
  catalog: { name: label, domain: 'fiscal-commerce', note: HELP, limit: 'Up to 64 cells, 4 sheets and 4 scenarios' },
  release: { keywords: ['excel-model-compile'], scopeNote: HONESTY, capabilityDomain: 'fiscal-commerce' },
  operations: [{
    path: PATH, method: 'compileExcelModel', tool: 'compile_excel_model', command: 'compile-excel-model',
    kind: API, schema: SCHEMA, label, parse: PARSE, maxResponseBytes: MAX_RESPONSE,
    documentSchema, documentDescription: documentSchema.description, toolDescription: HELP + ' ' + HONESTY,
    echoes: ['model_id', 'currency'], bind: bindExcelModelCompile,
    verifier: {
      graded: true, alwaysFalse: Object.keys(FLAGS),
      integers: [{ description: 'use exact bounded integer fields', holds: receiptIntegersHold }],
      invariants: [{ description: 'reproduce the complete financial model', holds: receiptReplays }],
      artifacts: [
        { fields: { compiled_model: compiledSchema }, digestField: 'compiled_model_sha256', due: () => true, matches: compiledMatches },
        { fields: { model_audit: auditSchema }, digestField: 'model_audit_sha256', due: () => true, matches: auditMatches },
      ],
    },
    cli: { help: HELP },
    release: { exampleFile: 'excel-model-compile.json', boundary: HONESTY },
  }],
};
