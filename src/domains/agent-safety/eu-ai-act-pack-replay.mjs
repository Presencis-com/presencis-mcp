import {
  ACTIONS, DISCLOSURE_CODES, EVIDENCE_SCHEMA, KIND, LIMIT, REMEDIATION_SCHEMA, SCHEMA, VERDICTS,
  fixedFalseFields, honestyBoundary,
} from './eu-ai-act-pack-contract.mjs';
import { replayChain } from './eu-ai-act-pack-chain.mjs';
import { replayClassification, replayModel } from './eu-ai-act-pack-classify.mjs';
import { replayControls } from './eu-ai-act-pack-evaluate.mjs';
import { byteLength, verifiedInput } from './eu-ai-act-pack-input.mjs';

function ratio(rows) {
  if (rows.length === 0) return null;
  const passed = rows.reduce((count, row) => count + BigInt(row.status === 'pass'), 0n);
  return Number((passed * 10000n) / BigInt(rows.length));
}

function summarize(rows, annex, prohibited, high) {
  const mandatory = rows.filter(row => row.applicability === 'mandatory');
  const advisory = rows.filter(row => row.applicability === 'advisory');
  const countGaps = collection => collection.filter(row => row.status === 'gap').length;
  const gaps = countGaps(mandatory);
  const advisoryGaps = countGaps(advisory);
  const scores = {
    mandatory_passed: mandatory.length - gaps, mandatory_total: mandatory.length, mandatory_gaps: gaps,
    advisory_passed: advisory.length - advisoryGaps, advisory_total: advisory.length, advisory_gaps: advisoryGaps,
    readiness_bps: prohibited ? 0 : ratio(mandatory),
    articles_9_15_bps: ratio(rows.filter(row => row.code.startsWith('A'))),
    annex_iv_bps: ratio(annex),
    transparency_bps: ratio(mandatory.filter(row => DISCLOSURE_CODES.includes(row.code))),
  };
  const verdictIndex = [prohibited, gaps !== 0, high, true].indexOf(true);
  return {
    scores, outcome: {
      verdict: VERDICTS[verdictIndex], deployment_blocked: verdictIndex < 2, conformity_pack_ready: verdictIndex === 2,
    },
  };
}

function replayActions(classification, { rows, failedSlots }) {
  const byPriority = [
    classification.art5_hits.map(letter => {
      const control = 'ART5_' + letter;
      return {
        priority: 0, code: control, control, mandatory: true, action: 'stop_deployment',
        evidence_slots: [], event_sequences: [], reasons: ['prohibited_practice'],
      };
    }),
    [], [], [], [],
  ];
  for (const row of rows) {
    if (row.status !== 'gap') continue;
    const { code } = row;
    const mandatory = row.applicability === 'mandatory';
    const priority = mandatory ? DISCLOSURE_CODES.includes(code) ? 2 : code === 'M72' ? 3 : 1 : 4;
    byPriority[priority].push({
      priority, code, control: code, mandatory, action: ACTIONS[code], evidence_slots: failedSlots.get(code),
      event_sequences: row.event_sequences, reasons: row.reasons,
    });
  }
  const actions = byPriority.flat().map((action, index) => ({ ...action, rank: index + 1 }));
  return {
    actions, mandatory_action_count: actions.length - byPriority[4].length, advisory_action_count: byPriority[4].length,
  };
}

export function reconstruct(document, helpers) {
  const encoded = verifiedInput(document, helpers);
  const { canonicalize, sha256Hex } = helpers;
  const hash = value => sha256Hex(canonicalize(value));
  const { profile, system_sha256, evaluated_at, scope, actor } = document;
  const fields = { profile, system_sha256, evaluated_at, doc_sha256: sha256Hex(encoded), honesty_boundary: honestyBoundary };
  const classified = replayClassification(document);
  const model = replayModel(document.gpai);
  const chain = replayChain(document, hash);
  const technical = replayControls(document, classified, model, chain);
  const { scores, outcome } = summarize(technical.rows, technical.annex,
    classified.art5_hits.length !== 0, classified.annex_iii_hits.length !== 0);
  const plan = replayActions(classified, technical);
  const evidence = {
    ...fields, schema: EVIDENCE_SCHEMA, scope, actor, classification: classified, gpai_assessment: model,
    control_rows: technical.rows, evidence_results: technical.evidence, receipt_results: technical.receipts,
    annex_iv_results: technical.annex, tape_assessment: chain.report, scores, ...outcome,
  };
  const remediation = {
    ...fields, schema: REMEDIATION_SCHEMA, risk_tier: classified.risk_tier, verdict: outcome.verdict, ...plan,
  };

  const evidenceText = canonicalize(evidence);
  const remediationText = canonicalize(remediation);
  if (byteLength(evidenceText) > LIMIT.evidence || byteLength(remediationText) > LIMIT.remediation ||
      plan.actions.length > LIMIT.actions) throw new RangeError('Assessment artifacts exceed their bounds.');

  const { scope_reasons, tools, egress, enhanced_oversight, ...risk } = classified;
  const receipt = {
    ...fields, kind: KIND, schema: SCHEMA, replay_input: document, ...risk, gpai_status: model.status,
    tape_present: chain.report.present, tape_chain_valid: chain.report.chain_valid,
    oversight_gap_count: technical.rows.find(row => row.code === 'A14').event_sequences.length, ...scores, ...outcome,
    mandatory_action_count: plan.mandatory_action_count, advisory_action_count: plan.advisory_action_count,
    eu_ai_act_evidence_pack_sha256: sha256Hex(evidenceText), eu_ai_act_remediation_plan_sha256: sha256Hex(remediationText),
  };
  for (const field of fixedFalseFields) receipt[field] = false;
  return {
    encoded, receipt, artifacts: { eu_ai_act_evidence_pack: evidence, eu_ai_act_remediation_plan: remediation },
  };
}
