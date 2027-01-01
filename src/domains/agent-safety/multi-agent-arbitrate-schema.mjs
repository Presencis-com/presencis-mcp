import {
  ACTION_NUMBERS, DISPOSITIONS, FIXED_FLAGS, GRAPH_SCHEMA, HEX_PATTERN, HONESTY, ID_PATTERN,
  LICENSED, LIMIT, MANAGED, PLAN_SCHEMA, PROHIBITED_PUBLIC_TEXT, PROJECTIONS, RECOVERY_REASONS, RESOURCE_FIELDS,
  RESOURCE_PATTERN, ROOT_NUMBERS, SET_LIMITS, TIERS, UNKNOWN_EFFECT_POLICY, VERDICTS,
} from './multi-agent-arbitrate-contract.mjs';

const integer = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const array = (items, maxItems, minItems = 0) => ({ type: 'array', items, minItems, maxItems });
const unique = (items, maxItems, minItems = 0) => ({ ...array(items, maxItems, minItems), uniqueItems: true });
const record = properties => ({ type: 'object', properties, required: Object.keys(properties), additionalProperties: false });
const integers = caps => Object.fromEntries(Object.entries(caps).map(([key, max]) => [key, integer(1, max)]));
const nullable = shape => ({ oneOf: [shape, { type: 'null' }] });
const boolean = { type: 'boolean' };
const id = { type: 'string', minLength: 1, maxLength: 24, pattern: ID_PATTERN };
const resource = { type: 'string', minLength: 1, maxLength: 32, pattern: RESOURCE_PATTERN };
const hex = { type: 'string', minLength: 64, maxLength: 64, pattern: HEX_PATTERN };

function exampleAction(action_id, agent_id, fields = {}) {
  return {
    action_id, agent_id, reads: [], writes: [], locks: [], held_locks: [], requires: [], excludes: [],
    priority: 1, duration_ticks: 2, steps: 4, deadline_ticks: 8, idempotent: true, compensable: true,
    disposition: 'required', deferral_cost: 10, ...fields,
  };
}

export const sample = {
  batch_id: 'release-a', step_budget: 12, deadline_ticks: 8, parallel_limit: 2,
  actions: [
    exampleAction('a', 'editor', { writes: ['repo.main'] }),
    exampleAction('b', 'reviewer', { reads: ['repo.main'], priority: 3, duration_ticks: 1,
      steps: 2, disposition: 'deferrable', deferral_cost: 5 }),
    exampleAction('c', 'publisher', { writes: ['ticket.release'] }),
  ],
};
export const caughtSample = {
  batch_id: 'lock-cycle', step_budget: 12, deadline_ticks: 8, parallel_limit: 2,
  actions: [
    exampleAction('a', 'editor', { locks: ['resource.y'], held_locks: ['resource.x'] }),
    exampleAction('b', 'reviewer', { locks: ['resource.x'], held_locks: ['resource.y'] }),
  ],
};

export const inputDescription = 'Declare opaque action, agent and resource identifiers. The receipt includes the entire request. Keep confidential values out. The canonical request limit is 6,144 UTF-8 bytes.';
export const summary = 'Find a minimum-cost feasible schedule and recovery plan for up to eight declared actions. Verify both artifacts offline with a dual-signed receipt.';
const action = {
  ...record({
    action_id: id, agent_id: id,
    ...Object.fromEntries(Object.entries(SET_LIMITS).map(([key, max]) =>
      [key, unique(RESOURCE_FIELDS.includes(key) ? resource : id, max)])),
    ...integers(ACTION_NUMBERS), idempotent: boolean, compensable: boolean, disposition: { enum: DISPOSITIONS },
  }),
  oneOf: [
    { type: 'object', properties: { disposition: { const: 'required' } }, required: ['disposition'] },
    { type: 'object', properties: { disposition: { const: 'deferrable' }, held_locks: unique(resource, 0) },
      required: ['disposition', 'held_locks'] },
    { type: 'object', properties: { disposition: { const: 'preemptible' }, held_locks: unique(resource, 2, 1),
      idempotent: { const: true }, compensable: { const: true } },
      required: ['disposition', 'held_locks', 'idempotent', 'compensable'] },
  ],
};
export const documentSchema = {
  ...record({ batch_id: id, ...integers(ROOT_NUMBERS), actions: array(action, LIMIT.actions, 1) }),
  description: inputDescription, examples: [sample, caughtSample],
};

const index = integer(0, LIMIT.actions - 1);
const members = (min = 0, max = LIMIT.actions) => unique(index, max, min);
const keys = (min = 0, max = LIMIT.resources) => unique(integer(0, LIMIT.resources - 1), max, min);
const nonnegative = max => integer(0, max);
const mask = nonnegative(LIMIT.mask);
const verdict = { enum: VERDICTS };
const objective = record({
  deferral_cost: nonnegative(LIMIT.deferral), deferred_count: nonnegative(LIMIT.actions),
  lost_priority: nonnegative(LIMIT.lostPriority), makespan_ticks: nonnegative(ROOT_NUMBERS.deadline_ticks),
  weighted_completion: nonnegative(LIMIT.weighted), scheduled_steps: nonnegative(ROOT_NUMBERS.step_budget),
});
const cycle = members(2);
const conflict = members(1);
export const graphSchema = record({
  schema: { const: GRAPH_SCHEMA }, model_sha256: hex, action_ids: unique(id, LIMIT.actions, 1),
  resource_keys: unique(resource, LIMIT.resources),
  pairs: array(record({
    left: index, right: index, write_write: keys(0, 4), write_read: keys(0, 4), read_write: keys(0, 4),
    exclusive: keys(0, 8), same_agent: boolean, excluded: boolean,
  }), LIMIT.pairs),
  waits: array(record({ waiter: index, blocker: index, prerequisite: boolean, held_keys: keys(0, 2), phase: boolean }), LIMIT.waits),
  cycles: array(record({ projection: { enum: PROJECTIONS }, members: members(2), cycle }), 16),
  exclusion_pairs: array(members(2, 2), LIMIT.pairs),
  minimal_conflict: nullable(conflict),
});
const edge = record({
  from: index, to: index, reasons: unique({ enum: RECOVERY_REASONS }, RECOVERY_REASONS.length, 1),
});
const recovery = record({
  forward_edges: array(edge, LIMIT.pairs), undo_edges: array(edge, LIMIT.pairs), irreversible: members(),
  outcomes: array(record({ wave_index: index, committed_mask: mask, retained_mask: mask, undo: members() }), LIMIT.rows),
  unknown_effect_policy: { const: UNKNOWN_EFFECT_POLICY },
});
export const planSchema = record({
  schema: { const: PLAN_SCHEMA }, model_sha256: hex, graph_sha256: hex, action_ids: unique(id, LIMIT.actions, 1),
  verdict, retained: members(), deferred: members(),
  preemptions: array(record({ action: index, release_keys: keys(1, 2) }), LIMIT.actions),
  waves: array(record({
    index, start_tick: nonnegative(ROOT_NUMBERS.deadline_ticks - 1), end_tick: integer(1, ROOT_NUMBERS.deadline_ticks),
    actions: members(1),
  }), LIMIT.actions),
  objective: nullable(objective), recovery: nullable(recovery),
});

export const receiptProperties = {
  batch_id: id, arbitration_input: documentSchema, arbitration_model_sha256: hex, verdict,
  action_count: integer(1, LIMIT.actions), interference_count: nonnegative(LIMIT.pairs),
  wait_count: nonnegative(LIMIT.waits), deadlock_detected: boolean, minimal_cycle: nullable(cycle),
  minimal_conflict: nullable(conflict), retained_count: nonnegative(LIMIT.actions),
  deferred_count: nonnegative(LIMIT.actions), preemption_count: nonnegative(LIMIT.actions),
  irreversible_count: nonnegative(LIMIT.actions), wave_count: nonnegative(LIMIT.actions),
  objective: nullable(objective), arbitration_graph_sha256: hex, arbitration_plan_sha256: hex,
  ...Object.fromEntries(FIXED_FLAGS.map(field => [field, { const: false }])), honesty_boundary: { const: HONESTY },
};

const when = (field, value, then) => ({
  if: { type: 'object', properties: { [field]: { const: value } }, required: [field] }, then: { type: 'object', ...then },
});
const zeros = (...fields) => Object.fromEntries(fields.map(field => [field, { const: 0 }]));
const noExecution = zeros('retained_count', 'irreversible_count', 'wave_count');
const deferralObjective = count => ({
  deferral_cost: integer(1, ACTION_NUMBERS.deferral_cost * count), deferred_count: integer(1, count),
  lost_priority: integer(1, ACTION_NUMBERS.priority * count),
});
const executionObjective = count => ({
  makespan_ticks: integer(1, Math.min(ROOT_NUMBERS.deadline_ticks, ACTION_NUMBERS.duration_ticks * count)),
  weighted_completion: integer(1, ACTION_NUMBERS.priority * ROOT_NUMBERS.deadline_ticks * count),
  scheduled_steps: integer(1, ACTION_NUMBERS.steps * count),
});
const objectiveFor = properties => ({ ...objective, properties });
export const receiptAllOf = [
  ...TIERS.map(tier => when('attestation_tier', tier, {
    properties: {
      production_audit_eligible: { const: tier === 'licensed_tier1' },
      ...(tier === 'public_sandbox' ? {} : {
        tenant_id: { type: 'string', pattern: tier === 'licensed_tier1' ? LICENSED : MANAGED,
          not: { pattern: PROHIBITED_PUBLIC_TEXT } },
      }),
    },
    ...(tier === 'public_sandbox' ? { not: { type: 'object', required: ['tenant_id'] } } : { required: ['tenant_id'] }),
  })),
  when('deadlock_detected', true, { properties: { minimal_cycle: cycle, wait_count: integer(2, LIMIT.waits) } }),
  when('deadlock_detected', false, { properties: { minimal_cycle: { type: 'null' } } }),
  when('verdict', 'blocked', {
    properties: { ...noExecution, ...zeros('deferred_count', 'preemption_count'), objective: { type: 'null' },
      minimal_conflict: conflict },
  }),
  when('verdict', 'defer_all', {
    properties: { ...noExecution, deferred_count: integer(1, LIMIT.actions), minimal_conflict: conflict,
      objective: objectiveFor({ ...deferralObjective(LIMIT.actions),
        ...zeros('makespan_ticks', 'weighted_completion', 'scheduled_steps') }) },
  }),
  when('verdict', 'scheduled', {
    properties: { ...zeros('deferred_count', 'preemption_count'), minimal_conflict: { type: 'null' },
      retained_count: integer(1, LIMIT.actions), wave_count: integer(1, LIMIT.actions),
      objective: objectiveFor({ ...zeros('deferral_cost', 'deferred_count', 'lost_priority'),
        ...executionObjective(LIMIT.actions) }) },
  }),
  when('verdict', 'partial', {
    properties: { retained_count: integer(1, LIMIT.actions - 1), deferred_count: integer(1, LIMIT.actions - 1),
      wave_count: integer(1, LIMIT.actions - 1), minimal_conflict: conflict,
      objective: objectiveFor({ ...deferralObjective(LIMIT.actions - 1), ...executionObjective(LIMIT.actions - 1) }) },
  }),
];
