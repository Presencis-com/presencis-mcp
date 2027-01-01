import { bytes, requireValid } from './margin-tariff-simulate-input.mjs';
import { replayRequest } from './margin-tariff-simulate-replay.mjs';
import { documentSchema, MAX_EVIDENCE } from './margin-tariff-simulate-schema.mjs';
import { calculationHolds } from './margin-tariff-simulate-verify.mjs';

export function bindMarginTariffSimulate(payload, body, helpers) {
  requireValid(bytes(body) <= MAX_EVIDENCE);
  const entries = Object.entries(payload);
  const known = entries.filter(([key]) => Object.hasOwn(documentSchema.properties, key));
  const extra = known.length !== entries.length;
  const expected = replayRequest(extra ? Object.fromEntries(known) : payload, helpers);
  return receipt => extra || !calculationHolds(receipt, expected, helpers.canonicalize)
    ? 'The simulation differs from the submitted quote.' : null;
}
