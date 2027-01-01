// Keep this standalone contract in parity with the API publication.
export const CURRENCY_EXPONENTS = Object.freeze({
  AED: 2, AUD: 2, BHD: 3, BRL: 2, CAD: 2, CHF: 2, CLP: 0, CZK: 2, DKK: 2, EUR: 2, GBP: 2, HKD: 2, HUF: 2, ILS: 2, INR: 2,
  ISK: 0, JPY: 0, KRW: 0, KWD: 3, MXN: 2, MYR: 2, NOK: 2, NZD: 2, OMR: 3, PLN: 2, RON: 2, SAR: 2, SEK: 2, SGD: 2, TRY: 2,
  USD: 2, VND: 0, ZAR: 2,
});
export const SUPPORTED_CURRENCIES = Object.freeze(Object.keys(CURRENCY_EXPONENTS));

export const IDENTIFIER_PATTERN = '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$';
export const API = 'obligation_netting';
export const PATH = '/v1/finance/obligation-netting';
export const SCHEMA = 'presencis-obligation-netting-v1';
export const UNITS = 3;
export const INVALID = 'invalid_obligation_netting_request';
export const WASH_LIMIT_ERROR = 'obligation_netting_wash_check_limit';
export const PARSE = Object.freeze({ exactNumbers: true, exactIntCode: INVALID, responseExactNumbers: true });
export const MAX_PARTICIPANTS = 64;
export const MAX_OBLIGATIONS = 512;
export const MAX_AMOUNT = 10_000_000_000_000;
export const MAX_MINOR = 900_000_000_000_000;
export const WASH_EDGE_LIMIT = 4_194_304;
export const NOVATED = 'multilateral_novated';
export const MODES = Object.freeze([NOVATED, 'bilateral_cycle_preserving']);
export const VERDICTS = Object.freeze([
  'wash_flow_blocked', 'liquidity_ceiling_breached', 'zero_net_settled', 'cleared_for_settlement',
]);
export const FINDINGS = Object.freeze([
  'shared_owner_circular_flow', 'pre_netting_ceiling_breach', 'post_netting_ceiling_breach', 'gridlock_resolved',
]);
export const HONESTY = 'This calculation uses the obligations, ownership details and liquidity limits you supplied. It does not confirm ownership, balances or legal enforceability. Savings describe a reduction in proposed transfer volume. No debt is legally discharged, no payment is initiated and no funds are held. A blocked result must not be used for settlement.';
export const compareId = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const integer = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const array = (items, minItems, maxItems) => ({ type: 'array', items, minItems, maxItems });
const record = (properties, required = Object.keys(properties)) => ({
  type: 'object', properties, required, additionalProperties: false,
});
const id = { type: 'string', pattern: IDENTIFIER_PATTERN, minLength: 1, maxLength: 128 };
const currency = { type: 'string', enum: SUPPORTED_CURRENCIES };
const mode = { type: 'string', enum: MODES };
const participant = record({
  participant_id: id,
  beneficial_owner_id: id,
  liquidity_ceiling_minor: integer(0, MAX_MINOR),
}, ['participant_id']);
const obligation = record({
  obligation_id: id,
  from_participant_id: id,
  to_participant_id: id,
  amount_minor: integer(1, MAX_AMOUNT),
  currency,
}, ['obligation_id', 'from_participant_id', 'to_participant_id', 'amount_minor']);
const input = {
  ...record({
    batch_id: id,
    currency,
    settlement_mode: { ...mode, default: NOVATED },
    participants: array(participant, 2, MAX_PARTICIPANTS),
    obligations: array(obligation, 1, MAX_OBLIGATIONS),
  }, ['batch_id', 'currency', 'participants', 'obligations']),
  description: 'Use unique participant and obligation IDs. Each obligation connects two distinct declared participants in the batch currency. Aggregate amount must be at most 900,000,000,000,000 minor units. A missing owner ID provides no common ownership evidence. A missing ceiling leaves outflow unrestricted.',
};

const sample = {
  batch_id: 'batch-001',
  currency: 'USD',
  participants: [
    { participant_id: 'A', liquidity_ceiling_minor: 50 },
    { participant_id: 'B', liquidity_ceiling_minor: 0 },
    { participant_id: 'C' },
  ],
  obligations: [
    { obligation_id: 'o1', from_participant_id: 'A', to_participant_id: 'B', amount_minor: 100 },
    { obligation_id: 'o2', from_participant_id: 'B', to_participant_id: 'A', amount_minor: 20 },
    { obligation_id: 'o3', from_participant_id: 'B', to_participant_id: 'C', amount_minor: 80 },
    { obligation_id: 'o4', from_participant_id: 'C', to_participant_id: 'A', amount_minor: 30 },
  ],
};

const caughtSample = {
  ...sample,
  batch_id: 'batch-002',
  participants: sample.participants.map(entry =>
    entry.participant_id === 'B' ? entry : { ...entry, beneficial_owner_id: 'owner-1' }),
};

export const documentSchema = { ...input, examples: [sample, caughtSample] };

const idPattern = new RegExp(IDENTIFIER_PATTERN, 'u');
export const isId = value => typeof value === 'string' && idPattern.exec(value)?.[0] === value;
export const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
export const boundedInteger = (value, low, high) => Number.isSafeInteger(value) && value >= low && value <= high;
export const boundedArray = (value, low, high) => Array.isArray(value) && value.length >= low && value.length <= high;
export const isCurrency = value => SUPPORTED_CURRENCIES.includes(value);

function closed(value, schema) {
  return isObject(value) && schema.required.every(key => Object.hasOwn(value, key)) &&
    Object.keys(value).every(key => Object.hasOwn(schema.properties, key));
}

export function requestGraph(doc) {
  if (!closed(doc, input) || !isId(doc.batch_id) || !isCurrency(doc.currency) ||
      (Object.hasOwn(doc, 'settlement_mode') && !MODES.includes(doc.settlement_mode)) ||
      !boundedArray(doc.participants, 2, MAX_PARTICIPANTS) || !boundedArray(doc.obligations, 1, MAX_OBLIGATIONS)) {
    throw new TypeError('Invalid obligation netting request.');
  }
  const participants = [...doc.participants];
  for (const entry of participants) {
    if (!closed(entry, participant) || !isId(entry.participant_id) ||
        (Object.hasOwn(entry, 'beneficial_owner_id') && !isId(entry.beneficial_owner_id)) ||
        (Object.hasOwn(entry, 'liquidity_ceiling_minor') && !boundedInteger(entry.liquidity_ceiling_minor, 0, MAX_MINOR))) {
      throw new TypeError('Invalid obligation netting participant.');
    }
  }
  participants.sort((a, b) => compareId(a.participant_id, b.participant_id));
  const indices = new Map(participants.map(({ participant_id }, index) => [participant_id, index]));
  if (indices.size !== participants.length) throw new TypeError('Duplicate participant ID.');
  const owners = new Map();
  const positions = participants.map(({ participant_id, beneficial_owner_id, liquidity_ceiling_minor }, index) => {
    if (beneficial_owner_id !== undefined && !owners.has(beneficial_owner_id)) owners.set(beneficial_owner_id, index);
    return {
      participant_id,
      owner_group_index: owners.get(beneficial_owner_id) ?? null,
      liquidity_ceiling_minor: liquidity_ceiling_minor ?? null,
    };
  });

  const obligations = new Set();
  const aggregated = new Map();
  let gross = 0n;
  for (const entry of doc.obligations) {
    if (!closed(entry, obligation) || !isId(entry.obligation_id) || obligations.has(entry.obligation_id) ||
        !indices.has(entry.from_participant_id) || !indices.has(entry.to_participant_id) ||
        entry.from_participant_id === entry.to_participant_id || !boundedInteger(entry.amount_minor, 1, MAX_AMOUNT) ||
        (Object.hasOwn(entry, 'currency') && entry.currency !== doc.currency)) {
      throw new TypeError('Invalid obligation netting obligation.');
    }
    obligations.add(entry.obligation_id);
    const from = indices.get(entry.from_participant_id);
    const to = indices.get(entry.to_participant_id);
    const key = from * MAX_PARTICIPANTS + to;
    const edge = aggregated.get(key) ?? { from_index: from, to_index: to, obligation_count: 0, amount: 0n };
    edge.obligation_count++;
    edge.amount += BigInt(entry.amount_minor);
    gross += BigInt(entry.amount_minor);
    aggregated.set(key, edge);
  }
  if (gross > BigInt(MAX_MINOR)) throw new TypeError('Aggregate amount exceeds the batch limit.');
  const gross_flows = [...aggregated.keys()].sort((a, b) => a - b).map(key => {
    const { amount, ...edge } = aggregated.get(key);
    return { ...edge, amount_minor: Number(amount) };
  });
  return { batch_id: doc.batch_id, currency: doc.currency, settlement_mode: doc.settlement_mode ?? NOVATED, positions, gross_flows };
}
