import {
  API, SCHEMA, MAX_PARTICIPANTS, MAX_OBLIGATIONS, MAX_AMOUNT, MAX_MINOR, MODES, FINDINGS,
  boundedInteger, boundedArray, compareId, isId, isCurrency, isObject,
} from './obligation-netting-schema.mjs';
import { replayCalculation } from './obligation-netting-replay.mjs';

const envelope = [
  'kind', 'schema', 'doc_sha256', 'observed_at', 'tenant_id', 'attestation_tier',
  'production_audit_eligible', 'key_id', 'receipt_sha256', 'signatures',
];

const minor = value => boundedInteger(value, 0, MAX_MINOR);
const positive = value => boundedInteger(value, 1, MAX_MINOR);
const nullable = (value, check) => value === null || check(value);
const list = (value, low, high, check) => boundedArray(value, low, high) && value.every(check);

export function receiptIntegersHold(receipt) {
  const { participant_count: size, liquidity } = receipt;
  const index = value => boundedInteger(value, 0, size - 1);
  const indices = value => list(value, 2, size, index);
  const count = value => boundedInteger(value, 1, MAX_OBLIGATIONS);
  const breaches = value => list(value, 0, size, item =>
    isObject(item) && positive(item.required_minor) && positive(item.shortfall_minor));

  return boundedInteger(size, 2, MAX_PARTICIPANTS) && count(receipt.obligation_count) &&
    boundedInteger(receipt.minor_unit_exponent, 0, 3) && positive(receipt.gross_volume_minor) &&
    minor(receipt.cycle_cancelled_minor) && boundedInteger(receipt.transfer_count, 0, MAX_OBLIGATIONS) &&
    nullable(receipt.net_transfer_volume_minor, minor) && nullable(receipt.liquidity_saved_minor, minor) &&
    nullable(receipt.liquidity_saved_bps, value => boundedInteger(value, 0, 10_000)) &&
    list(receipt.positions, size, size, item => isObject(item) && nullable(item.owner_group_index, index) &&
      nullable(item.liquidity_ceiling_minor, minor) && minor(item.gross_inflow_minor) && minor(item.gross_outflow_minor) &&
      boundedInteger(item.net_position_minor, -MAX_MINOR, MAX_MINOR) &&
      nullable(item.net_inflow_minor, minor) && nullable(item.net_outflow_minor, minor)) &&
    list(receipt.gross_flows, 1, MAX_OBLIGATIONS, item => isObject(item) && index(item.from_index) &&
      index(item.to_index) && count(item.obligation_count) && positive(item.amount_minor)) &&
    list(receipt.eliminated_cycles, 0, MAX_OBLIGATIONS, item =>
      isObject(item) && indices(item.participant_indices) && positive(item.delta_minor)) &&
    nullable(receipt.wash_flow_witness, item =>
      isObject(item) && indices(item.participant_indices) && index(item.repeated_owner_group_index)) &&
    list(receipt.net_transfers, 0, MAX_OBLIGATIONS, item => isObject(item) && positive(item.amount_minor)) &&
    isObject(liquidity) && breaches(liquidity.pre_netting) && nullable(liquidity.post_netting, breaches);
}

function sameValue(actual, expected) {
  if (Array.isArray(expected)) {
    return Array.isArray(actual) && actual.length === expected.length &&
      expected.every((value, index) => Object.hasOwn(actual, index) && sameValue(actual[index], value));
  }
  if (isObject(expected)) {
    return isObject(actual) && Object.keys(actual).length === Object.keys(expected).length &&
      Object.entries(expected).every(([key, value]) => Object.hasOwn(actual, key) && sameValue(actual[key], value));
  }
  return actual === expected;
}

export function matchesCalculation(receipt, calculation) {
  return Object.keys(receipt).every(key => envelope.includes(key) || Object.hasOwn(calculation, key)) &&
    Object.entries(calculation).every(([key, value]) => Object.hasOwn(receipt, key) && sameValue(receipt[key], value));
}

function canonicalGraph(receipt) {
  const { positions, gross_flows } = receipt;
  for (const [index, position] of positions.entries()) {
    const { participant_id, owner_group_index: group } = position;
    if (!isId(participant_id) || (index > 0 && compareId(positions[index - 1].participant_id, participant_id) >= 0) ||
        (group !== null && (group > index || positions[group].owner_group_index !== group))) return false;
  }
  let previous = -1;
  let count = 0;
  let gross = 0n;
  for (const edge of gross_flows) {
    const { from_index: from, to_index: to, obligation_count, amount_minor } = edge;
    const order = from * MAX_PARTICIPANTS + to;
    const amount = BigInt(amount_minor);
    if (order <= previous || from === to || amount < BigInt(obligation_count) ||
        amount > BigInt(obligation_count) * BigInt(MAX_AMOUNT)) return false;
    previous = order;
    count += obligation_count;
    gross += amount;
  }
  return count === receipt.obligation_count && gross === BigInt(receipt.gross_volume_minor);
}

export function receiptReplays(receipt) {
  if (receipt.kind !== API || receipt.schema !== SCHEMA ||
      typeof receipt.doc_sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(receipt.doc_sha256) ||
      !Object.hasOwn(receipt, 'key_id') || typeof receipt.key_id !== 'string' || !/^[a-f0-9]{64}$/.test(receipt.key_id) ||
      !isId(receipt.batch_id) || !isCurrency(receipt.currency) || !MODES.includes(receipt.settlement_mode) ||
      (Object.hasOwn(receipt, 'tenant_id') &&
        (typeof receipt.tenant_id !== 'string' || receipt.tenant_id.length === 0 || [...receipt.tenant_id].length > 256)) ||
      !boundedArray(receipt.finding_codes, 0, FINDINGS.length) ||
      !nullable(receipt.liquidity?.resolved_participant_ids, ids => boundedArray(ids, 0, MAX_PARTICIPANTS)) ||
      !receiptIntegersHold(receipt) || !canonicalGraph(receipt)) return false;
  try {
    return matchesCalculation(receipt, replayCalculation(receipt));
  } catch {
    return false;
  }
}
