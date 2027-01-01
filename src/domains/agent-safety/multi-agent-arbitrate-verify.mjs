import {
  FIXED_FLAGS, HEX_PATTERN, HONESTY, INVALID, KIND, LIMIT, MODEL_DOMAIN, SCHEMA, TIERS, tenantHolds,
} from './multi-agent-arbitrate-contract.mjs';
import { reconstructGraph } from './multi-agent-arbitrate-graph.mjs';
import { boundedInteger, byteLength, exactObject, listWithin, normalizeArbitration, validatedModel }
  from './multi-agent-arbitrate-input.mjs';
import { computeOptimum } from './multi-agent-arbitrate-optimum.mjs';
import { reconstructPlan } from './multi-agent-arbitrate-recovery.mjs';

const DIGEST = new RegExp(HEX_PATTERN);
const SIGNED_FIELDS = [
  'observed_at', 'attestation_tier', 'production_audit_eligible', 'key_id', 'receipt_sha256', 'signatures',
];
const BODY_FIELDS = [
  'kind', 'schema', 'doc_sha256', 'batch_id', 'arbitration_input', 'arbitration_model_sha256', 'verdict',
  'action_count', 'interference_count', 'wait_count', 'deadlock_detected', 'minimal_cycle', 'minimal_conflict',
  'retained_count', 'deferred_count', 'preemption_count', 'irreversible_count', 'wave_count', 'objective',
  'arbitration_graph_sha256', 'arbitration_plan_sha256', ...FIXED_FLAGS, 'honesty_boundary',
];
const OBJECTIVE_FIELDS = ['deferral_cost', 'deferred_count', 'lost_priority', 'makespan_ticks', 'weighted_completion', 'scheduled_steps'];
const digestHolds = value => typeof value === 'string' && DIGEST.test(value);

function observationHolds(time) {
  if (typeof time !== 'string') return false;
  const match = /^(\d{4}-\d\d-\d\d)[Tt]([01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:[Zz]|[+-](?:[01]\d|2[0-3]):[0-5]\d)(?![\s\S])/.exec(time);
  if (!match || !Number.isFinite(Date.parse(time))) return false;
  const day = new Date(match[1]);
  return Number.isFinite(day.valueOf()) && day.toISOString().slice(0, 10) === match[1];
}

function gradeHolds(receipt) {
  const tier = receipt.attestation_tier;
  if (!TIERS.includes(tier) || receipt.production_audit_eligible !== (tier === 'licensed_tier1')) return false;
  return tier === 'public_sandbox' ? !Object.hasOwn(receipt, 'tenant_id') : tenantHolds(tier, receipt.tenant_id);
}

function countsHold(receipt, model) {
  const n = model.actions.length;
  const bounded = (field, maximum, minimum = 0) => boundedInteger(receipt[field], minimum, maximum);
  const witness = (order, minimum, sorted = false) => order === null ||
    (listWithin(order, minimum, n) && new Set(order).size === order.length &&
      order.every((i, position) => boundedInteger(i, 0, n - 1) && (!sorted || position === 0 || i > order[position - 1])));
  if (!bounded('action_count', n, n) || !bounded('interference_count', n * (n - 1) / 2) ||
      !bounded('wait_count', n * (n - 1)) || !bounded('retained_count', n) ||
      !bounded('deferred_count', n) || !bounded('preemption_count', receipt.deferred_count) ||
      !bounded('irreversible_count', receipt.retained_count) || !bounded('wave_count', receipt.retained_count) ||
      !witness(receipt.minimal_cycle, 2) || !witness(receipt.minimal_conflict, 1, true)) return false;

  const objective = receipt.objective;
  if (receipt.verdict === 'blocked') {
    return objective === null && receipt.retained_count === 0 && receipt.deferred_count === 0;
  }
  if (!exactObject(objective, OBJECTIVE_FIELDS) ||
      receipt.retained_count + receipt.deferred_count !== n ||
      (receipt.retained_count === 0) !== (receipt.wave_count === 0)) return false;
  const limits = [
    10000 * receipt.deferred_count, receipt.deferred_count, 1000 * receipt.deferred_count,
    Math.min(model.deadline_ticks, 8 * receipt.wave_count), 1000 * model.deadline_ticks * receipt.retained_count,
    Math.min(model.step_budget, 1000 * receipt.retained_count),
  ];
  const minimums = [
    receipt.deferred_count, receipt.deferred_count, receipt.deferred_count, receipt.wave_count,
    receipt.retained_count, receipt.retained_count,
  ];
  return OBJECTIVE_FIELDS.every((key, i) => boundedInteger(objective[key], minimums[i], limits[i]));
}

export function integersHold(receipt) {
  try {
    const model = validatedModel(receipt.arbitration_input);
    return model !== null && countsHold(receipt, model);
  } catch {
    return false;
  }
}

function reconstruct(input, { canonicalize, sha256Hex }) {
  const admission = normalizeArbitration(input, canonicalize);
  if (!admission) return null;
  const { model, originalWire } = admission;
  const modelHash = sha256Hex(MODEL_DOMAIN + canonicalize(model));
  const analysis = reconstructGraph(model.actions, modelHash);
  const optimum = computeOptimum(model, analysis);
  const graph = analysis.graph;
  graph.minimal_conflict = optimum.minimalConflict;
  const graphWire = canonicalize(graph);
  if (byteLength(graphWire) > LIMIT.graph) return null;
  const graphHash = sha256Hex(graphWire);
  const plan = reconstructPlan(model, graph, graphHash, optimum);
  const planWire = canonicalize(plan);
  if (byteLength(planWire) > LIMIT.plan) return null;
  const body = {
    kind: KIND, schema: SCHEMA, doc_sha256: sha256Hex(originalWire), batch_id: model.batch_id,
    arbitration_input: input, arbitration_model_sha256: modelHash, verdict: plan.verdict,
    action_count: model.actions.length, interference_count: analysis.interferenceCount, wait_count: analysis.waitCount,
    deadlock_detected: analysis.minimalCycle !== null, minimal_cycle: analysis.minimalCycle,
    minimal_conflict: optimum.minimalConflict, retained_count: plan.retained.length, deferred_count: plan.deferred.length,
    preemption_count: plan.preemptions.length, irreversible_count: plan.recovery?.irreversible.length ?? 0,
    wave_count: plan.waves.length, objective: plan.objective,
    arbitration_graph_sha256: graphHash, arbitration_plan_sha256: sha256Hex(planWire),
    ...Object.fromEntries(FIXED_FLAGS.map(name => [name, false])), honesty_boundary: HONESTY,
  };
  return { body, graph, plan };
}

function equals(receipt, expected, canonicalize) {
  return BODY_FIELDS.every(key => Object.hasOwn(receipt, key) && canonicalize(receipt[key]) === canonicalize(expected[key]));
}

export function receiptHolds(receipt, helpers) {
  try {
    const fields = [...BODY_FIELDS, ...SIGNED_FIELDS];
    if (Object.hasOwn(receipt, 'tenant_id')) fields.push('tenant_id');
    if (!exactObject(receipt, fields) || !gradeHolds(receipt) || !observationHolds(receipt.observed_at) ||
        !digestHolds(receipt.key_id) || !digestHolds(receipt.receipt_sha256) ||
        !exactObject(receipt.signatures, ['ed25519', 'ml_dsa_65']) ||
        !helpers.isLowerHex(receipt.signatures.ed25519, 128) || !helpers.isLowerHex(receipt.signatures.ml_dsa_65, 6618) ||
        !integersHold(receipt)) return false;
    const expected = reconstruct(receipt.arbitration_input, helpers);
    return expected !== null && equals(receipt, expected.body, helpers.canonicalize);
  } catch {
    return false;
  }
}

export const graphDue = () => true;
export const planDue = () => true;

function sameArtifact(value, expected) {
  if (expected === null || typeof expected !== 'object') return Object.is(value, expected);
  if (Array.isArray(expected)) {
    return listWithin(value, expected.length, expected.length) &&
      expected.every((item, index) => sameArtifact(value[index], item));
  }
  const keys = Object.keys(expected);
  return exactObject(value, keys) && keys.every(key => sameArtifact(value[key], expected[key]));
}

function artifactMatches(receipt, supplied, helpers, field, digestField, artifact, limit) {
  try {
    if (!Object.hasOwn(supplied, field)) return false;
    const wire = helpers.canonicalize(supplied[field]);
    if (byteLength(wire) > limit || helpers.sha256Hex(wire) !== receipt[digestField]) return false;
    const expected = reconstruct(receipt.arbitration_input, helpers);
    return expected !== null && sameArtifact(supplied[field], expected[artifact]);
  } catch {
    return false;
  }
}

export function graphMatches(receipt, supplied, helpers) {
  return artifactMatches(receipt, supplied, helpers, 'arbitration_graph', 'arbitration_graph_sha256', 'graph', LIMIT.graph);
}

export function planMatches(receipt, supplied, helpers) {
  return artifactMatches(receipt, supplied, helpers, 'arbitration_plan', 'arbitration_plan_sha256', 'plan', LIMIT.plan);
}

const mismatch = 'The signed arbitration result disagrees with the submitted document.';

export function bindMultiAgentArbitrate(_document, body, helpers) {
  if (typeof body !== 'string' || byteLength(body) > LIMIT.request) throw new TypeError(INVALID);
  const input = helpers.parseJsonStrict(body);
  // CORE binds the full document, so extra members must reach its digest and replay checks.
  if (!validatedModel(input, { allowExtra: true })) throw new TypeError(INVALID);
  return receipt => {
    try {
      if (receipt.doc_sha256 !== helpers.sha256Hex(body) || helpers.canonicalize(receipt.arbitration_input) !== body) return mismatch;
      const expected = reconstruct(input, helpers);
      return expected !== null && equals(receipt, expected.body, helpers.canonicalize) ? null : mismatch;
    } catch {
      return mismatch;
    }
  };
}
