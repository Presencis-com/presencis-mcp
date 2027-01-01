import { HONESTY, FLAGS, PLAN_SCHEMA, PLAN_DIGEST, closed, pattern } from './spend-escrow-contract.mjs';

const object = properties => ({
  type: 'object',
  properties,
  required: Object.keys(properties),
  additionalProperties: false,
});

const array = (items, minItems, maxItems) => ({
  type: 'array', items, minItems, maxItems,
});

const set = (items, min, max) => ({
  ...array(items, min, max),
  uniqueItems: true,
});

const string = expression => ({
  type: 'string',
  pattern: `^(?:${expression})(?![\\s\\S])`,
});

const choice = (...values) => ({
  type: 'string', enum: values,
});

const nullable = value => ({
  anyOf: [value, { type: 'null' }],
});

const fixed = value => ({ const: value });

const flag = { type: 'boolean' };

const id = string('[0-9a-f]{16}');
const digest = string('[0-9a-f]{64}');
const mcc = string('[0-9]{4}');

const amount = string('0|[1-9][0-9]{0,17}');
const positive = string('[1-9][0-9]{0,17}');
const derived = string('0|[1-9][0-9]{0,19}');
const balance = string('0|-?[1-9][0-9]{0,19}');

const instant = string('[1-9][0-9]{9}');
const priority = string('0|[1-9][0-9]{0,2}');
const count = string('0|[1-9][0-9]{0,5}');
const positiveCount = string('[1-9][0-9]{0,5}');
const quorum = choice('1','2','3','4','5');

const bps = string('0|[1-9][0-9]{0,3}|10000');
const positiveBps = string('[1-9][0-9]{0,3}|10000');

const mode = choice('partial', 'atomic');

const currency = choice(
  'AED','AUD','BHD','BRL','CAD','CHF','CLP',
  'CZK','DKK','EUR','GBP','HKD','HUF','ILS',
  'INR','ISK','JPY','KRW','KWD','MXN','MYR',
  'NOK','NZD','OMR','PLN','RON','SAR','SEK',
  'SGD','TRY','USD','VND','ZAR'
);

const windowSeconds = choice(
  '60','3600','86400','604800','2592000'
);

const restriction = item => object({
  allow: nullable(set(item, 0, 8)),
  deny: set(item, 0, 8),
});

const approval = object({
  basis: choice('action', 'cumulative', 'rolling'),
  from_minor: positive,
  quorum,
  eligible_ids: set(id, 1, 5),
});

const budget = object({
  currency,
  action_cap_minor: amount,
  cumulative_cap_minor: amount,
  rolling_cap_minor: amount,
  window_s: windowSeconds,
  velocity_cap: count,
  approval: nullable(approval),
  freeze_from_minor: nullable(positive),
  freeze_from_count: nullable(positiveCount),
});

const node = object({
  node_id: id,
  scope: choice('org','team','agent','vendor','category'),
  parent_id: nullable(id),
  subject_id: nullable(id),
  vendors: restriction(id),
  merchant_codes: restriction(mcc),
  currencies: restriction(currency),
  locked: flag,
  freeze_on_deny: flag,
  hold_bps: bps,
  budgets: array(budget, 1, 3),
});

const routing = {
  agent_id: id,
  vendor_id: id,
  category_id: id,
  currency,
};

const historyRow = object({
  event_id: id,
  ...routing,
  at_s: nullable(instant),
  amount_minor: positive,
});

const spendAction = object({
  action_id: id,
  intent_sha256: digest,
  ...routing,
  mcc,
  priority,
  amount_minor: positive,
  minimum_minor: positive,
});

const condition = choice(
  'delivery_confirmed',
  'inspection_passed',
  'acceptance_signed',
  'dispute_window_elapsed'
);

const milestone = object({
  milestone_id: id,
  condition,
  requirement_sha256: digest,
  share_bps: positiveBps,
});

export const documentSchema = object({
  batch_id: id,
  as_of_s: instant,
  valid_until_s: instant,
  mode,
  nodes: array(node, 3, 24),
  history: array(historyRow, 0, 48),
  actions: array(spendAction, 1, 16),
  milestones: array(milestone, 0, 4),
});

const verdict = choice(
  'approved',
  'approval_required',
  'mixed',
  'blocked'
);

const actionStatus = choice(
  'ready',
  'held',
  'denied',
  'frozen',
  'atomic_blocked'
);

export const nodeReason = choice(
  'frozen_node',
  'vendor_denied',
  'vendor_not_allowed',
  'mcc_denied',
  'mcc_not_allowed',
  'currency_denied',
  'currency_not_allowed',
  'currency_unfunded',
  'action_cap_exceeded',
  'cumulative_cap_exceeded',
  'rolling_cap_exceeded',
  'velocity_cap_exceeded',
  'approval_required',
  'escrow_required'
);

export const actionReason = choice(
  'vendor_unbudgeted',
  'category_unbudgeted',
  'below_minimum',
  'partial_allocation',
  'atomic_failure',
  'atomic_approval'
);

export const freezeReason = choice(
  'manual_lock',
  'deny_trigger',
  'historical_cumulative_breach',
  'historical_rolling_breach',
  'historical_velocity_breach',
  'attempt_amount_trigger',
  'attempt_count_trigger'
);

const nodeCheck = object({
  node_id: id,
  reasons: set(nodeReason, 0, 14),
});

const releaseLeg = object({
  milestone_id: id,
  condition,
  requirement_sha256: digest,
  amount_minor: derived,
});

const instruction = object({
  operation: choice('split', 'await_approval'),
  pay_now_minor: derived,
  pay_after_approval_minor: derived,
  hold_minor: derived,
  hold_bps: bps,
  releases: array(releaseLeg, 0, 4),
});

const allocation = object({
  action_id: id,
  intent_sha256: digest,
  ...routing,
  mcc,
  priority,
  requested_minor: positive,
  allocated_minor: derived,
  unallocated_minor: derived,
  status: actionStatus,
  reasons: set(actionReason, 0, 6),
  checks: array(nodeCheck, 3, 9),
  instruction: nullable(instruction),
});

const ticket = object({
  action_id: id,
  node_id: id,
  currency,
  basis: choice('action', 'cumulative', 'rolling'),
  from_minor: positive,
  assessed_minor: derived,
  quorum,
  eligible_ids: set(id, 1, 5),
});

const headroom = object({
  node_id: id,
  currency,
  cumulative_before_minor: derived,
  rolling_before_minor: derived,
  velocity_before: count,
  attempted_minor: derived,
  attempted_count: count,
  allocated_minor: derived,
  allocated_count: count,
  pending_approval_minor: derived,
  cumulative_left_minor: balance,
  rolling_left_minor: balance,
  velocity_left: balance,
  frozen: flag,
});

const freeze = object({
  node_id: id,
  currency: nullable(currency),
  triggers: set(freezeReason, 1, 7),
});

const totals = object({
  currency,
  requested_minor: derived,
  allocated_minor: derived,
  unallocated_minor: derived,
  pending_approval_minor: derived,
  pay_now_minor: derived,
  pay_after_approval_minor: derived,
  hold_minor: derived,
});

export const planSchema = object({
  schema: fixed(
    PLAN_SCHEMA
  ),
  batch_id: id,
  as_of_s: instant,
  valid_until_s: instant,
  mode,
  snapshot_sha256: digest,
  verdict,
  allocations: array(allocation, 1, 16),
  approval_tickets: array(ticket, 0, 144),
  headroom: array(headroom, 3, 32),
  freeze_recommendations: array(freeze, 0, 56),
  currency_totals: array(totals, 1, 16),
});

export const receiptProperties = {
  batch_id: id,
  mode,
  verdict,
  spend_snapshot: documentSchema,
  [PLAN_DIGEST]: digest,
  ...Object.fromEntries(FLAGS.map(field => [field, fixed(false)])),
  honesty_boundary: fixed(HONESTY),
};

export const sealProperties = {
  key_id: digest,
  receipt_sha256: digest,
  signatures: object({
    ed25519: string('[0-9a-f]{128}'),
    ml_dsa_65: string('[0-9a-f]{6618}'),
  }),
};
export const digestSchema = digest;

// This matcher handles only the closed, inline contracts above.
export function matchesSchema(value, schema) {
  if (schema.anyOf) return schema.anyOf.some(branch => matchesSchema(value, branch));
  if (Object.hasOwn(schema, 'const')) return value === schema.const;
  switch (schema.type) {
    case 'null': return value === null;
    case 'boolean': return typeof value === 'boolean';
    case 'string':
      return typeof value === 'string' && (schema.enum ? schema.enum.includes(value) : pattern(schema.pattern).test(value));
    case 'array':
      if (!Array.isArray(value) || value.length < schema.minItems || value.length > schema.maxItems ||
          Object.keys(value).length !== value.length) return false;
      for (let i = 0; i < value.length; i++) {
        if (!Object.hasOwn(value, i) || !matchesSchema(value[i], schema.items)) return false;
      }
      return !schema.uniqueItems || new Set(value).size === value.length;
    case 'object':
      return closed(value, schema.required) &&
        schema.required.every(key => matchesSchema(value[key], schema.properties[key]));
    default: return false;
  }
}

const hexId = n => n.toString(16).padStart(16, '0');
const limit = {
  currency: 'USD', action_cap_minor: '4000', cumulative_cap_minor: '4000', rolling_cap_minor: '4000',
  window_s: '3600', velocity_cap: '10', approval: null, freeze_from_minor: null, freeze_from_count: null,
};
const emptyRestriction = () => ({ allow: null, deny: [] });
const sampleNode = (n, scope, parent, subject = null) => ({
  node_id: hexId(n), scope, parent_id: parent === null ? null : hexId(parent), subject_id: subject === null ? null : hexId(subject),
  vendors: emptyRestriction(), merchant_codes: emptyRestriction(), currencies: emptyRestriction(), locked: false, freeze_on_deny: false,
  hold_bps: '0', budgets: [{ ...limit }],
});
export const sample = {
  batch_id: hexId(20), as_of_s: '1800000000', valid_until_s: '1800000900', mode: 'partial',
  nodes: [sampleNode(1, 'org', null), sampleNode(2, 'team', 1), sampleNode(3, 'agent', 2), sampleNode(4, 'vendor', 1, 6),
    sampleNode(5, 'category', 2, 7)],
  history: [],
  actions: [{
    action_id: hexId(21), intent_sha256: '1'.repeat(64), agent_id: hexId(3), vendor_id: hexId(6), category_id: hexId(7),
    currency: 'USD', mcc: '5045', priority: '1', amount_minor: '1001', minimum_minor: '800',
  }],
  milestones: [],
};

export const caughtSample = {
  ...sample,
  nodes: sample.nodes.map(item => item.scope === 'org' ? {
    ...item, hold_bps: '2500',
    budgets: [{ ...limit, approval: { basis: 'action', from_minor: '1000', quorum: '2', eligible_ids: [hexId(11), hexId(12), hexId(13)] } }],
  } : item),
  milestones: [{
    milestone_id: hexId(8), condition: 'delivery_confirmed', requirement_sha256: '2'.repeat(64), share_bps: '10000',
  }],
};
