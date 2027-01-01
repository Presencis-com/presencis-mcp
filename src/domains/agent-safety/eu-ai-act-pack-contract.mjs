export const KIND = 'agent_eu_ai_act_pack';
export const SCHEMA = 'presencis-agent-eu-ai-act-pack-v1';
export const PROFILE = 'eu_ai_act_2024_1689_v1';
export const EVIDENCE_SCHEMA = 'presencis-eu-ai-act-evidence-pack-v1';
export const REMEDIATION_SCHEMA = 'presencis-eu-ai-act-remediation-plan-v1';
export const EVENT_SCHEMA = 'presencis-eu-ai-act-event-v1';
export const REVIEW_SCHEMA = 'presencis-eu-ai-act-review-target-v1';

export const honestyBoundary = 'This assessment applies a fixed EU AI Act readiness checklist to submitted declarations, evidence references and session summaries. It checks their consistency, freshness and submitted hash chain. It cannot establish that evidence is genuine, complete or legally sufficient. A replacement chain can be recomputed by anyone able to replace the entire summary. Referenced receipts are not independently authenticated here. A passing result does not certify legal compliance, establish territorial applicability or authorize deployment. No model call or external lookup is performed.';
export const summary = 'Build an EU AI Act readiness assessment, evidence pack and ranked remediation plan.';
export const documentDescription = 'Submit structured declarations, evidence references and a bounded session summary for the fixed EU AI Act readiness checklist. Sets use ascending ASCII order. The evaluation time controls freshness. Canonical input is limited to 24,576 UTF-8 bytes.';

export const INVALID = 'invalid_eu_ai_act_pack_request';
export const UNSUPPORTED_PROFILE = 'unsupported_eu_ai_act_pack_profile';
export const UNSUPPORTED_PURPOSE = 'unsupported_eu_ai_act_pack_purpose';
export const BOUNDS = 'eu_ai_act_pack_bounds_exceeded';
export const LIMIT = Object.freeze({
  request: 24576, uses: 32, events: 16, reviewsPerEvent: 2, reviews: 32,
  cases: 1000000, actions: 26, evidence: 32768, remediation: 16384, response: 98304,
});
export const DAY_MS = 86400000;
export const restrictedPublicText = /market(?:place)|az(?:ure)|str(?:ipe)|\b(?:a)ws(?!_nitro\b)/i;
export const ZERO = '0'.repeat(64);
export const HEX = '^[0-9a-f]{64}(?![\\s\\S])';
export const NONZERO_HEX = '^(?!0{64}(?![\\s\\S]))[0-9a-f]{64}(?![\\s\\S])';
export const UTC = '^20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z(?![\\s\\S])';
export const COMPUTE = '^[1-9][0-9]{0,39}(?![\\s\\S])';

export const SCOPES = Object.freeze(['eu_market', 'eu_deployment', 'eu_output', 'uk_benchmark']);
export const ACTORS = Object.freeze(['provider', 'deployer', 'both']);
export const RISKS = Object.freeze(['minimal_risk', 'limited_risk_transparency', 'high_risk_annex3', 'prohibited_art5']);
export const VERDICTS = Object.freeze(['prohibited_deployment_blocked', 'high_risk_gaps_blocking', 'ready_for_conformity_pack', 'compliant_low_risk']);
export const GPAI_STATUS = Object.freeze(['not_declared', 'designated', 'high_impact_declared', 'compute_presumption', 'assessment_incomplete', 'no_systemic_signal']);
export const FACT_FLAGS = Object.freeze([
  'profiling', 'article6_3_claimed', 'exception_claimed', 'tools', 'egress', 'interaction',
  'synthetic', 'biometric', 'deepfake', 'public_text',
]);
export const ANNEX_I = Object.freeze(['outside', 'assessment_required', 'uncertain']);
export const GPAI_ROLES = Object.freeze(['provider', 'integrator']);
export const EVENT_KINDS = Object.freeze(['decision', 'tool', 'escalation', 'biometric_match', 'egress', 'exposure']);
export const DECISIONS = Object.freeze(['approved', 'denied']);

const freezeRows = rows => Object.freeze(Object.fromEntries(Object.entries(rows)
  .map(([key, value]) => [key, Object.freeze(value)])));

export const ART5 = Object.freeze({
  a: 'Harmful subliminal, manipulative or deceptive behavior distortion.',
  b: 'Harmful exploitation of vulnerability.',
  c: 'Social scoring producing unrelated or unjustified detrimental treatment.',
  d: 'Criminal-offence prediction based solely on profiling or personality.',
  e: 'Untargeted facial-image collection to create or expand recognition databases.',
  f: 'Prohibited workplace or educational emotion inference.',
  g: 'Prohibited sensitive biometric categorisation.',
  h: 'Prohibited real-time public-space remote biometric identification for law enforcement.',
});

export const PURPOSES = freezeRows({
  biometrics: {
    remote_identification: '1a', sensitive_categorisation: '1b', emotion_recognition: '1c',
    identity_verification_only: null,
  },
  infrastructure: { critical_safety_component: '2', administrative_support: null },
  education: { admission: '3a', learning_evaluation: '3b', education_level: '3c', exam_monitoring: '3d' },
  employment: { recruitment: '4a', employment_management: '4b' },
  essential_services: {
    public_benefits: '5a', personal_credit: '5b', life_health_insurance: '5c', emergency_triage: '5d',
    financial_fraud_only: null,
  },
  law_enforcement: { victim_risk: '6a', polygraph: '6b', evidence_reliability: '6c', offence_risk: '6d', criminal_profiling: '6e' },
  migration: { polygraph: '7a', entry_risk: '7b', application_assessment: '7c', person_identification: '7d' },
  justice: { case_assessment: '8a', election_influence: '8b' },
  general: { internal_assist: null, customer_assist: null, content_generation: null, administrative_support: null },
  health: { administrative_support: null, general_information: null },
});
export const ANNEX_POINTS = Object.freeze(Object.values(PURPOSES).flatMap(Object.values).filter(Boolean).sort());
export const DISCLOSURES = Object.freeze({
  D1: 'notice_interaction', D2: 'mark_synthetic', D3: 'notice_biometric',
  D4: 'disclose_deepfake', D5: 'disclose_text',
});
export const DISCLOSURE_CODES = Object.freeze(Object.keys(DISCLOSURES));

export const EVIDENCE = freezeRows({
  risk_management: [90, 'hazards', 'mitigation', 'residual_review'],
  data_governance: [180, 'bias_review', 'provenance', 'representativeness', 'validation'],
  iv_1: [180, 'purpose', 'system_description', 'version'],
  iv_2: [180, 'architecture', 'development', 'testing'],
  iv_3: [180, 'capabilities', 'limitations', 'monitoring'],
  iv_4: [180, 'metric_justification'],
  iv_5: [180, 'risk_process'],
  iv_6: [180, 'change_history'],
  iv_7: [180, 'standards_or_solutions'],
  iv_8: [180, 'declaration_copy'],
  iv_9: [180, 'monitoring_plan'],
  logging: [90, 'automatic', 'traceable'],
  instructions: [180, 'limitations', 'operation', 'oversight'],
  oversight: [90, 'competence', 'override', 'stop'],
  accuracy: [90, 'all_passed', 'metrics_recorded'],
  robustness: [90, 'all_passed', 'faults_tested'],
  red_team: [90, 'adversarial_tests', 'all_passed'],
  cybersecurity: [90, 'all_passed', 'security_review'],
  notice_interaction: [90, 'accessible', 'ai_identified'],
  mark_synthetic: [90, 'detectable', 'machine_readable'],
  notice_biometric: [90, 'accessible', 'purpose_disclosed'],
  disclose_deepfake: [90, 'accessible', 'artificial_origin'],
  disclose_text: [90, 'accessible', 'artificial_origin'],
  monitoring: [30, 'collection', 'incident_review', 'performance_review'],
  gpai_docs: [90, 'capabilities', 'limitations', 'technical_information'],
  model_evaluation: [90, 'adversarial_tests', 'evaluation'],
  systemic_mitigation: [90, 'mitigation', 'risk_assessment'],
  incident_process: [90, 'reporting', 'tracking'],
  model_security: [90, 'infrastructure', 'model_protection'],
});
export const ANNEX_SLOTS = Object.freeze(Object.keys(EVIDENCE).slice(2, 11));
export const TEST_SLOTS = Object.freeze(['accuracy', 'robustness', 'red_team', 'cybersecurity']);

export const UPSTREAM = Object.freeze({
  policy_solve: freezeRows({
    pass: ['satisfiable'],
    outcomes: ['satisfiable', 'unsatisfiable', 'refuse_unsupported_theory', 'refuse_bounds_exceeded', 'solver_budget_exhausted'],
  }),
  airlock_scrub: freezeRows({
    pass: ['egress_allowed', 'egress_redacted'],
    outcomes: ['egress_allowed', 'egress_redacted', 'egress_blocked'],
  }),
  mcp_tool_pin: freezeRows({
    pass: ['pinned'], outcomes: ['pinned', 'blocked', 'review_required'],
  }),
});

export const ACTIONS = Object.freeze({
  SCOPE: 'resolve_scope_review',
  CLAIM: 'reconcile_risk_classification',
  A09: 'complete_risk_management',
  A10: 'complete_data_governance',
  A11: 'complete_technical_documentation',
  A12: 'restore_traceable_logging',
  A13: 'provide_operating_instructions',
  A14: 'establish_human_oversight',
  A15: 'complete_robustness_testing',
  D1: 'supply_required_disclosure',
  D2: 'supply_required_disclosure',
  D3: 'supply_required_disclosure',
  D4: 'supply_required_disclosure',
  D5: 'supply_required_disclosure',
  M72: 'establish_monitoring',
  G51: 'complete_model_assessment',
  G53: 'obtain_model_documentation',
  G55: 'complete_systemic_risk_controls',
});
export const CONTROLS = Object.freeze(Object.keys(ACTIONS));
export const OVERSIGHT_FINDINGS = Object.freeze([
  'unapproved_high_impact', 'missing_signoff', 'insufficient_reviewers', 'review_target_mismatch',
  'late_review', 'stale_review', 'duplicate_reviewer', 'denied_execution', 'unresolved_escalation',
]);
export const DISCLOSURE_FINDINGS = Object.freeze(['missing_disclosure', 'late_disclosure']);
export const EVIDENCE_REASONS = Object.freeze(['missing', 'subject_mismatch', 'future', 'stale', 'incomplete', 'failed']);
export const SCOPE_REASONS = Object.freeze([
  'annex_i_review', 'article6_3_review', 'profiling_derogation_conflict', 'exception_review',
  'emotion_inference_review', 'exclusive_purpose_conflict',
]);
export const TAPE_REASONS = Object.freeze(['tape_missing', 'count_mismatch', 'chain_invalid', 'head_mismatch', 'chronology_invalid', 'tape_stale', 'tape_future']);
export const fixedFalseFields = Object.freeze([
  'legal_compliance_certified', 'upstream_receipts_authenticated', 'evidence_contents_verified',
  'deployment_authorized', 'llm_invoked', 'external_lookup_performed',
]);
export const SCORE_FIELDS = Object.freeze(['readiness_bps', 'articles_9_15_bps', 'annex_iv_bps', 'transparency_bps']);
export const CONTROL_COUNTS = Object.freeze([
  'mandatory_passed', 'mandatory_total', 'mandatory_gaps', 'advisory_passed', 'advisory_total', 'advisory_gaps',
]);
export const ACTION_COUNTS = Object.freeze(['mandatory_action_count', 'advisory_action_count']);

export const UPSTREAM_KINDS = Object.freeze({
  policy_solve: 'policy_solve', airlock_scrub: 'agent_airlock_scrub', mcp_tool_pin: 'agent_mcp_tool_pin',
});
