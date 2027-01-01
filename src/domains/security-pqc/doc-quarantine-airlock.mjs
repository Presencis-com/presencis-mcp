import {
  API, ARTIFACT, COMMITMENT, HONESTY, INPUT_DESCRIPTION, INVALID, SCHEMA, SUMMARY,
  artifactSchema, documentSchema, fixedStatements, limits,
} from './doc-airlock-schema.mjs';
import { bindDocumentBundle } from './doc-airlock-bind.mjs';
import { runDocumentDisarm } from './doc-airlock-cli.mjs';
import { bundleMatches, integersHold, receiptHolds } from './doc-airlock-verify.mjs';

export const docQuarantineAirlock = {
  type: 'stateless', api: API, units: 5,
  catalog: {
    name: 'Document disarm and reconstruction', domain: 'Security', note: SUMMARY,
    limit: 'Up to 8 documents, 8192 UTF-8 bytes combined',
  },
  release: { keywords: ['doc-quarantine-airlock'], scopeNote: HONESTY, capabilityDomain: 'Security' },
  operations: [{
    path: '/v1/security/doc-quarantine-airlock', kind: API, schema: SCHEMA,
    method: 'disarmDocumentBundle', tool: 'disarm_document_bundle', command: 'doc-quarantine-airlock', label: 'Document disarm',
    toolDescription: SUMMARY + ' ' + HONESTY, documentDescription: INPUT_DESCRIPTION, documentSchema,
    parse: { exactNumbers: true, exactIntCode: INVALID, responseExactNumbers: true },
    maxResponseBytes: limits.signed, bind: bindDocumentBundle,
    verifier: {
      graded: true, alwaysFalse: fixedStatements,
      integers: [{ description: 'All counts and byte offsets are exact and bounded', holds: integersHold }],
      invariants: [{ description: 'The document decisions and ledgers agree', holds: receiptHolds }],
      artifacts: [{ fields: { [ARTIFACT]: artifactSchema }, digestField: COMMITMENT, due: () => true, matches: bundleMatches }],
    },
    cli: {
      help: 'Reconstruct documents locally from standard input.',
      usage: '--offline',
      flags: [{ name: '--offline', type: 'boolean', required: true, description: 'Process locally without network access.' }],
      run: runDocumentDisarm,
    },
    release: { exampleFile: 'doc-quarantine-airlock.json', boundary: HONESTY, fixedStatements },
  }],
};
