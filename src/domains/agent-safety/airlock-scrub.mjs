import { EXACT, HONESTY_BASE, KIND, LIMIT, PATH, SCHEMA } from './airlock-contract.mjs';
import { airlockFlags, runAirlock } from './airlock-cli.mjs';
import { documentSchema, outputSchema, vaultSchema } from './airlock-schema.mjs';
import {
  artifactRequested, bindAirlock, integersHold, outputDue, outputMatches, receiptHolds, vaultDue, vaultMatches,
} from './airlock-verify.mjs';

const note = 'Scrub structured data before sending it to a model.';
export default {
  type: 'stateless', api: KIND, units: 3,
  catalog: { name: 'Safe-AI Data Airlock', domain: 'agent-safety', note,
    limit: '24,576 UTF-8 bytes per canonical request, 16,384 per payload' },
  release: {
    keywords: ['airlock-scrub', 'data-redaction', 'reversible-tokenization'], scopeNote: HONESTY_BASE,
    capabilityDomain: 'Agent safety',
  },
  operations: [{
    path: PATH, kind: KIND, schema: SCHEMA, method: 'airlockScrubPayload', tool: 'airlock_scrub_payload',
    command: 'airlock-scrub', label: 'Airlock scrub',
    parse: { exactNumbers: true, exactIntCode: EXACT, responseExactNumbers: true },
    maxResponseBytes: LIMIT.response, documentSchema, echoes: ['policy_profile'], bind: bindAirlock, artifactRequested,
    toolDescription: 'Submit raw content for remote scrubbing with explicit consent. Only trusted callers should request a ' +
      'restoration vault. Keep that sensitive artifact outside model context.',
    documentDescription: 'Structured payload, detection profile, explicit consent and optional private restoration settings.',
    verifier: {
      graded: true, alwaysFalse: ['raw_pii_in_receipt', 'secrets_custodied'],
      invariants: [{ description: 'carry a consistent airlock policy result', holds: receiptHolds }],
      integers: [{ description: 'carry exact bounded detection counts', holds: integersHold }],
      artifacts: [
        { fields: { airlock_output: outputSchema }, digestField: 'airlock_output_sha256', due: outputDue, matches: outputMatches },
        { fields: { airlock_vault: vaultSchema }, digestField: 'airlock_vault_sha256', optional: true, due: vaultDue, matches: vaultMatches },
      ],
    },
    cli: {
      help: note, flags: airlockFlags, run: runAirlock,
      usage: '<file> (--offline | --submit-raw) --out <file> [--vault-out <file>] [--receipt-out <file>] ' +
        'or <file> --offline --rehydrate --vault <file> --expected-vault-sha256 <digest> --out <file>',
    },
    release: { exampleFile: 'airlock-scrub.json', boundary: HONESTY_BASE },
  }],
};
