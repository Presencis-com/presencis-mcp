import {
  ANNEX_SLOTS, CONTROLS, DAY_MS, DISCLOSURES, EVIDENCE, EVIDENCE_REASONS, OVERSIGHT_FINDINGS, TEST_SLOTS, UPSTREAM,
} from './eu-ai-act-pack-contract.mjs';
import { orderedSequences } from './eu-ai-act-pack-chain.mjs';
import { parseTime } from './eu-ai-act-pack-input.mjs';

function relationship(value, system, age, window) {
  if (value === null) return ['missing'];
  const reasons = [];
  if (value.subject_sha256 !== system) reasons.push('subject_mismatch');
  if (age < 0) reasons.push('future');
  if (age > window * DAY_MS) reasons.push('stale');
  return reasons;
}

function references(doc, definitions, values, upstream) {
  const now = parseTime(doc.evaluated_at);
  return Object.entries(definitions).map(([slot, definition]) => {
    const item = values[slot];
    const required = upstream ? [] : definition.slice(1);
    const missing_checks = required.filter(code => !item?.checks.includes(code));
    const date = item?.at ?? null;
    const age = date === null ? null : now - parseTime(date);
    const reasons = relationship(item, doc.system_sha256, age, upstream ? 30 : definition[0]);
    if (item !== null) {
      if (missing_checks.length > 0) reasons.push('incomplete');
      if (upstream && !definition.pass.includes(item.outcome)) reasons.push('failed');
    }
    const ref = {
      slot, at: date, age_ms: age, reasons, missing_checks, status: reasons.length === 0 ? 'pass' : 'gap',
    };
    if (upstream) return { ...ref, receipt_sha256: item?.receipt_sha256 ?? null, outcome: item?.outcome ?? null };
    if (TEST_SLOTS.includes(slot)) ref.cases = item?.cases ?? null;
    return { ...ref, digest_sha256: item?.digest_sha256 ?? null };
  });
}

function tapeGaps({ report }) {
  if (!report.present) return ['tape_missing'];
  const gaps = [];
  if (!report.count_match) gaps.push('count_mismatch');
  if (!report.chain_valid) gaps.push('chain_invalid');
  if (!report.head_match) gaps.push('head_mismatch');
  if (!report.chronology_valid) gaps.push('chronology_invalid');
  if (report.stale_sequences.length) gaps.push('tape_stale');
  if (report.future_sequences.length) gaps.push('tape_future');
  return gaps;
}

const baseEvidence = Object.freeze({
  SCOPE: [], CLAIM: [], A09: ['risk_management'], A10: ['data_governance'], A11: ANNEX_SLOTS,
  A12: ['logging'], A13: ['instructions'], A14: ['oversight'], A15: TEST_SLOTS,
  M72: ['monitoring'], G51: [], G53: ['gpai_docs'],
  G55: ['incident_process', 'model_evaluation', 'model_security', 'systemic_mitigation'],
});

export function replayControls(doc, classification, gpai, chain) {
  const evidence = references(doc, EVIDENCE, doc.evidence, false);
  const receipts = references(doc, UPSTREAM, doc.receipts, true);
  const bySlot = new Map([...evidence, ...receipts].map(row => [row.slot, row]));
  const high = classification.annex_iii_hits.length > 0;
  const needsPolicy = high || classification.tools;
  const mandatory = new Set(['SCOPE', 'CLAIM', 'A12', 'A14', ...classification.transparency_triggers]);
  if (high) for (const code of ['A09', 'A10', 'A11', 'A13', 'A15', 'M72']) mandatory.add(code);
  if (needsPolicy) mandatory.add('A09');
  if (classification.tools || classification.egress) mandatory.add('A15');
  if (doc.gpai !== null) {
    mandatory.add('G51');
    mandatory.add('G53');
  }
  if (gpai.systemic_risk_signal) mandatory.add('G55');

  const { report, chronology, oversight, exposures, lastSequence } = chain;
  const invalidTape = tapeGaps(chain);
  const chainIssues = orderedSequences([
    ...report.broken_sequences, ...report.stale_sequences, ...report.future_sequences, ...chronology,
    ...(!report.head_match && lastSequence !== undefined ? [lastSequence] : []),
  ]);
  const findings = {
    SCOPE: classification.scope_reasons,
    CLAIM: [classification.underclassified ? 'underclassified' : classification.overclassified ? 'overclassified' : null].filter(Boolean),
    A12: invalidTape,
    A14: [...invalidTape, ...OVERSIGHT_FINDINGS.filter(code => report.findings[code].length > 0)],
    G51: gpai.compute_known ? [] : ['assessment_incomplete'],
  };
  const eventsFor = (kinds, ...slots) => slots.some(slot => bySlot.get(slot).status === 'gap')
    ? (doc.tape?.entries ?? []).filter(event => kinds.includes(event.kind)).map(event => event.seq) : [];
  const affected = {
    A09: eventsFor(['tool', 'biometric_match'], 'risk_management', 'policy_solve'),
    A12: chainIssues, A14: [...chainIssues, ...oversight],
    A15: [...eventsFor(['tool'], 'mcp_tool_pin', ...TEST_SLOTS), ...eventsFor(['egress'], 'airlock_scrub', ...TEST_SLOTS)],
  };
  const failedSlots = new Map();

  const rows = CONTROLS.map(code => {
    const disclosure = Object.hasOwn(DISCLOSURES, code);
    const isMandatory = mandatory.has(code);
    if (!isMandatory && (disclosure || code.startsWith('G'))) {
      return { code, applicability: 'not_applicable', status: 'not_applicable', evidence_slots: [], reasons: [], event_sequences: [] };
    }
    const slots = disclosure ? [DISCLOSURES[code]] : [...baseEvidence[code]];
    if (code === 'A09' && needsPolicy) slots.push('policy_solve');
    if (code === 'A15' && classification.tools) slots.push('mcp_tool_pin');
    if (code === 'A15' && classification.egress) slots.push('airlock_scrub');
    slots.sort();
    const failing = slots.filter(slot => bySlot.get(slot).status === 'gap');
    const reasons = EVIDENCE_REASONS.filter(reason => failing.some(slot => bySlot.get(slot).reasons.includes(reason)));
    reasons.push(...(findings[code] ?? []));
    let event_sequences = affected[code] ?? [];

    if (disclosure && exposures[code].length > 0) {
      const notice = bySlot.get(slots[0]);
      const absent = notice.status === 'gap' ? exposures[code] : [];
      const late = notice.at === null ? [] : exposures[code].filter(event => event.at < parseTime(notice.at));
      for (const [issue, events] of [['missing_disclosure', absent], ['late_disclosure', late]]) {
        if (!events.length) continue;
        reasons.push(issue);
        report.findings[issue].push(...events.map(event => event.seq));
      }
      if (late.length) {
        if (notice.status === 'pass') failing.push(slots[0]);
        notice.status = 'gap';
        notice.reasons.push('late_disclosure');
      }
      event_sequences = [...absent, ...late].map(event => event.seq);
    }
    failedSlots.set(code, failing);
    return {
      code, applicability: isMandatory ? 'mandatory' : 'advisory', status: reasons.length ? 'gap' : 'pass',
      evidence_slots: slots, reasons, event_sequences: orderedSequences(event_sequences),
    };
  });
  for (const code of ['missing_disclosure', 'late_disclosure']) {
    report.findings[code] = orderedSequences(report.findings[code]);
  }
  return { rows, evidence, receipts, annex: ANNEX_SLOTS.map(slot => bySlot.get(slot)), failedSlots };
}
