import { ANNEX_POINTS, ART5, DISCLOSURE_CODES, GPAI_STATUS, PURPOSES, RISKS } from './eu-ai-act-pack-contract.mjs';

const factFor = ['interaction', 'synthetic', 'biometric', 'deepfake', 'public_text'];

export function replayClassification({ art5, facts, uses, tape, claimed_risk }) {
  const runtime = tape?.entries ?? [];
  const points = new Set(uses.map(({ domain, purpose }) => PURPOSES[domain][purpose]));
  if (runtime.some(entry => entry.kind === 'biometric_match')) points.add('1a');
  const has = (domain, purpose) => uses.some(use => use.domain === domain && use.purpose === purpose);
  const inferred = [
    has('general', 'customer_assist'), has('general', 'content_generation'),
    art5.f || art5.g || points.has('1b') || points.has('1c'),
    false, false,
  ];
  const active = new Set(runtime.flatMap(event => event.exposures));
  const disclosure = DISCLOSURE_CODES.map((code, index) => active.has(code) || facts[factFor[index]] || inferred[index]);
  if (disclosure[3] || disclosure[4]) disclosure[1] = true;

  const art5_hits = Object.keys(ART5).filter(code => art5[code] === true);
  const annex_iii_hits = ANNEX_POINTS.filter(point => points.has(point));
  const transparency_triggers = DISCLOSURE_CODES.filter((_, index) => disclosure[index]);
  const rank = Math.max(Number(transparency_triggers.length > 0), annex_iii_hits.length ? 2 : 0, art5_hits.length ? 3 : 0);
  const scope_reasons = [];
  if (facts.annex_i !== 'outside') scope_reasons.push('annex_i_review');
  if (facts.article6_3_claimed) {
    scope_reasons.push('article6_3_review');
    if (facts.profiling) scope_reasons.push('profiling_derogation_conflict');
  }
  if (facts.exception_claimed) scope_reasons.push('exception_review');
  if (!art5.f && points.has('1c') && uses.some(use => ['employment', 'education'].includes(use.domain))) {
    scope_reasons.push('emotion_inference_review');
  }
  if ((has('biometrics', 'identity_verification_only') &&
      (art5.g || art5.h || annex_iii_hits.some(point => point.startsWith('1')))) ||
      (has('essential_services', 'financial_fraud_only') && annex_iii_hits.some(point => point.startsWith('5')))) {
    scope_reasons.push('exclusive_purpose_conflict');
  }
  return {
    risk_tier: RISKS[rank], claimed_risk,
    underclassified: rank > RISKS.indexOf(claimed_risk), overclassified: rank < RISKS.indexOf(claimed_risk),
    art5_hits, annex_iii_hits, transparency_triggers, scope_reasons,
    tools: facts.tools || runtime.some(event => event.kind === 'tool'),
    egress: facts.egress || runtime.some(event => event.kind === 'egress'),
    enhanced_oversight: art5.h || points.has('1a'),
  };
}

export function replayModel(model) {
  const training_flops = model?.training_flops ?? null;
  const compute_known = training_flops !== null;
  const compute_above_threshold = compute_known && BigInt(training_flops) > 10000000000000000000000000n;
  const high_impact_capabilities = model?.high_impact_capabilities ?? false;
  const commission_designated = model?.commission_designated ?? false;
  const signals = [model === null, commission_designated, high_impact_capabilities, compute_above_threshold, !compute_known, true];
  return {
    status: GPAI_STATUS[signals.indexOf(true)], role: model?.role ?? null, training_flops, compute_known,
    compute_above_threshold, high_impact_capabilities, commission_designated,
    systemic_risk_signal: signals.slice(1, 4).includes(true),
  };
}
