import {
  ACTION_COUNTS, ACTIONS, ACTORS, ANNEX_I, ANNEX_POINTS, ANNEX_SLOTS, ART5, COMPUTE, CONTROLS,
  CONTROL_COUNTS, DECISIONS, DISCLOSURE_CODES, DISCLOSURE_FINDINGS, EVIDENCE, EVIDENCE_REASONS,
  EVIDENCE_SCHEMA, EVENT_KINDS, FACT_FLAGS, GPAI_ROLES, GPAI_STATUS, HEX, LIMIT, NONZERO_HEX, OVERSIGHT_FINDINGS,
  PROFILE, PURPOSES, REMEDIATION_SCHEMA, RISKS, SCOPES, SCOPE_REASONS, SCORE_FIELDS, TAPE_REASONS,
  TEST_SLOTS, UPSTREAM, UPSTREAM_KINDS, UTC, VERDICTS, ZERO, honestyBoundary,
} from './eu-ai-act-pack-contract.mjs';

const record = properties => ({
  type: 'object', properties, required: Object.keys(properties), additionalProperties: false,
});
const constant = value => ({ const: value });
const choices = values => ({ type: 'string', enum: values });
const integer = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const bool = { type: 'boolean' };
const text = pattern => ({ type: 'string', pattern });
const nullable = schema => ({ oneOf: [schema, { type: 'null' }] });
const array = (items, maxItems, minItems = 0) => ({ type: 'array', items, minItems, maxItems });
const fixedArray = (items, size) => array(items, size, size);
const set = (items, maxItems, minItems = 0) => ({ ...array(items, maxItems, minItems), uniqueItems: true });
const choiceSet = values => set(choices(values), values.length);
const fields = (keys, schema) => Object.fromEntries(keys.map(key => [key, schema]));
const digest = text(NONZERO_HEX);
const chainHash = text(HEX);
const at = text(UTC);
const seq = integer(1, LIMIT.events);
const sequences = set(seq, LIMIT.events);
const testCases = integer(1, LIMIT.cases);
const slots = Object.keys(EVIDENCE);
const upstreamSlots = Object.keys(UPSTREAM);
const practices = Object.keys(ART5);
const risk = choices(RISKS);
const common = {
  profile: constant(PROFILE), system_sha256: digest, evaluated_at: at,
};
const reference = { at, subject_sha256: digest };
const outcome = {
  verdict: choices(VERDICTS), deployment_blocked: bool, conformity_pack_ready: bool,
};

const event = record({
  seq, at, kind: choices(EVENT_KINDS), action_sha256: digest, high_impact: bool, executed: bool,
  exposures: choiceSet(DISCLOSURE_CODES),
  reviews: array(record({
    reviewer_sha256: digest, at, decision: choices(DECISIONS), target_sha256: digest, proof_sha256: digest,
  }), LIMIT.reviewsPerEvent),
  prev_sha256: chainHash, entry_sha256: chainHash,
});
const uses = set({ oneOf: Object.entries(PURPOSES).map(([domain, purposes]) =>
  record({ domain: constant(domain), purpose: choices(Object.keys(purposes)) })) }, LIMIT.uses, 1);
const inventory = record(Object.fromEntries(slots.map(slot => {
  const [days, ...checks] = EVIDENCE[slot];
  return [slot, {
    ...nullable(record({
      ...reference, digest_sha256: digest, checks: choiceSet(checks),
      ...(TEST_SLOTS.includes(slot) ? { cases: testCases } : {}),
    })),
    description: 'Fresh for ' + days + ' days, inclusive. Supply check codes in ascending ASCII order.',
  }];
})));
const receipts = record(Object.fromEntries(upstreamSlots.map(slot => [slot, nullable(record({
  ...reference, kind: constant(UPSTREAM_KINDS[slot]), receipt_sha256: digest, outcome: choices(UPSTREAM[slot].outcomes),
}))])));
const inputShape = record({
  ...common, scope: choices(SCOPES), actor: choices(ACTORS), claimed_risk: risk, uses,
  art5: record(Object.fromEntries(Object.entries(ART5).map(([code, description]) => [code, { ...bool, description }]))),
  facts: record({ ...fields(FACT_FLAGS, bool), annex_i: choices(ANNEX_I) }),
  gpai: nullable(record({
    role: choices(GPAI_ROLES), training_flops: nullable(text(COMPUTE)),
    high_impact_capabilities: bool, commission_designated: bool,
  })),
  evidence: inventory, receipts,
  tape: nullable(record({
    session_sha256: digest, entry_count: seq, head_sha256: chainHash, entries: array(event, LIMIT.events, 1),
  })),
});

const exampleAt = '2026-12-24T12:00:00.000Z';
const exampleSystem = '1'.repeat(64);
const exampleHead = '0499719a21a4d3bbc9b499d8141a83b826fecc98a1819e6ecba59b2d17849fbc';
export const sample = {
  profile: PROFILE, system_sha256: exampleSystem, scope: 'eu_deployment', actor: 'deployer',
  evaluated_at: '2026-12-25T00:00:00.000Z', claimed_risk: 'minimal_risk',
  uses: [{ domain: 'general', purpose: 'internal_assist' }],
  art5: fields(practices, false), facts: { ...fields(FACT_FLAGS, false), annex_i: 'outside' }, gpai: null,
  evidence: {
    ...fields(slots, null),
    logging: { at: exampleAt, subject_sha256: exampleSystem, digest_sha256: '4'.repeat(64), checks: ['automatic', 'traceable'] },
    oversight: { at: exampleAt, subject_sha256: exampleSystem, digest_sha256: '5'.repeat(64), checks: ['competence', 'override', 'stop'] },
  },
  receipts: fields(upstreamSlots, null),
  tape: {
    session_sha256: '2'.repeat(64), entry_count: 1, head_sha256: exampleHead,
    entries: [{
      seq: 1, at: exampleAt, kind: 'decision', action_sha256: '3'.repeat(64), high_impact: false,
      executed: true, exposures: [], reviews: [], prev_sha256: ZERO, entry_sha256: exampleHead,
    }],
  },
};
export const caughtSample = {
  ...sample, uses: [{ domain: 'employment', purpose: 'recruitment' }], art5: { ...sample.art5, c: true },
};
export const documentSchema = { ...inputShape, examples: [sample, caughtSample] };

const art5Hits = choiceSet(practices);
const annexHits = choiceSet(ANNEX_POINTS);
const transparency = choiceSet(DISCLOSURE_CODES);
const claimAssessment = {
  risk_tier: risk, claimed_risk: risk, underclassified: bool, overclassified: bool,
  art5_hits: art5Hits, annex_iii_hits: annexHits, transparency_triggers: transparency,
};
const score = integer(0, 10000);
const scores = {
  ...fields(CONTROL_COUNTS, integer(0, CONTROLS.length)),
  ...fields(SCORE_FIELDS, score), transparency_bps: nullable(score),
};
const actionCounts = fields(ACTION_COUNTS, integer(0, LIMIT.actions));
const artifactCommon = { ...common, doc_sha256: chainHash, honesty_boundary: constant(honestyBoundary) };
const optionalControl = choices(['pass', 'gap', 'not_applicable']);
const applicability = choices(['mandatory', 'advisory', 'not_applicable']);
const findingCodes = [...OVERSIGHT_FINDINGS, ...DISCLOSURE_FINDINGS];
const allSlots = [...slots, ...upstreamSlots];
const reasons = [
  ...EVIDENCE_REASONS, ...SCOPE_REASONS, ...TAPE_REASONS, ...findingCodes,
  'assessment_incomplete', 'underclassified', 'overclassified', 'prohibited_practice',
];
const checkCodes = [...new Set(Object.values(EVIDENCE).flatMap(([, ...checks]) => checks))].sort();
const reasonList = choiceSet(reasons);
const slotList = choiceSet(allSlots);
const issueFields = { evidence_slots: slotList, event_sequences: sequences, reasons: reasonList };
const controlRow = record({
  code: choices(CONTROLS), applicability, status: optionalControl, ...issueFields,
});
const referenceResult = {
  at: nullable(at), age_ms: nullable(integer(-3155760000000, 3155760000000)),
  status: choices(['pass', 'gap']), reasons: choiceSet(EVIDENCE_REASONS),
};
const evidenceRow = (slot) => record({
  slot: constant(slot), ...referenceResult, digest_sha256: nullable(digest),
  reasons: set(choices([...EVIDENCE_REASONS, 'late_disclosure']), EVIDENCE_REASONS.length + 1),
  missing_checks: set(choices(checkCodes), EVIDENCE[slot].length - 1),
  ...(TEST_SLOTS.includes(slot) ? { cases: nullable(testCases) } : {}),
});
const receiptRow = record({
  slot: choices(upstreamSlots), ...referenceResult, receipt_sha256: nullable(digest),
  missing_checks: array(false, 0), outcome: nullable(choices(Object.values(UPSTREAM).flatMap(spec => spec.outcomes))),
});

export const evidenceSchema = record({
  schema: constant(EVIDENCE_SCHEMA), ...artifactCommon, scope: choices(SCOPES), actor: choices(ACTORS),
  classification: record({
    ...claimAssessment, scope_reasons: choiceSet(SCOPE_REASONS),
    tools: bool, egress: bool, enhanced_oversight: bool,
  }),
  gpai_assessment: record({
    status: choices(GPAI_STATUS), role: nullable(choices(GPAI_ROLES)), training_flops: nullable(text(COMPUTE)),
    compute_known: bool, compute_above_threshold: bool, high_impact_capabilities: bool,
    commission_designated: bool, systemic_risk_signal: bool,
  }),
  control_rows: fixedArray(controlRow, CONTROLS.length),
  evidence_results: fixedArray({ oneOf: slots.map(evidenceRow) }, slots.length),
  receipt_results: fixedArray(receiptRow, upstreamSlots.length),
  annex_iv_results: fixedArray({ oneOf: ANNEX_SLOTS.map(evidenceRow) }, ANNEX_SLOTS.length),
  tape_assessment: record({
    present: bool, entry_count: integer(0, LIMIT.events), count_match: bool, chain_valid: bool,
    head_match: bool, chronology_valid: bool, fresh: bool,
    broken_sequences: sequences, stale_sequences: sequences, future_sequences: sequences,
    findings: record(fields(findingCodes, sequences)),
  }),
  scores: record(scores), ...outcome,
});
const actionCodes = [...practices.map(code => 'ART5_' + code), ...CONTROLS];
export const remediationSchema = record({
  schema: constant(REMEDIATION_SCHEMA), ...artifactCommon, risk_tier: risk, verdict: outcome.verdict,
  ...actionCounts, actions: array(record({
    rank: integer(1, LIMIT.actions), priority: integer(0, 4), code: choices(actionCodes),
    control: choices(actionCodes), mandatory: bool,
    action: choices(['stop_deployment', ...new Set(Object.values(ACTIONS))]), ...issueFields,
  }), LIMIT.actions),
});
