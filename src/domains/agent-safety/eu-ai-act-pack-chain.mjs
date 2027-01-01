import {
  DAY_MS, DISCLOSURE_CODES, DISCLOSURE_FINDINGS, EVENT_SCHEMA, OVERSIGHT_FINDINGS, REVIEW_SCHEMA, ZERO,
} from './eu-ai-act-pack-contract.mjs';
import { parseTime } from './eu-ai-act-pack-input.mjs';

export const orderedSequences = values => Array.from(new Set(values)).sort((left, right) => left - right);

function inspect(event, eventTime, target) {
  const reviews = event.reviews.map(review => ({
    ...review, age: eventTime - parseTime(review.at), bound: review.target_sha256 === target,
  }));
  const applicable = reviews.filter(review => review.bound && review.age >= 0 && review.age <= DAY_MS);
  const approved = applicable.filter(review => review.decision === 'approved');
  const only = approved[0];
  const independent = approved.length === 2 && approved[1].reviewer_sha256 !== only.reviewer_sha256 &&
    approved[1].proof_sha256 !== only.proof_sha256;
  const duplicate = reviews.length === 2 && (reviews[0].reviewer_sha256 === reviews[1].reviewer_sha256 ||
    reviews[0].proof_sha256 === reviews[1].proof_sha256);
  const dual = event.executed && event.kind === 'biometric_match';
  const required = event.executed && (dual || event.high_impact || event.kind === 'escalation');
  return {
    unapproved_high_impact: event.executed && event.high_impact && !only,
    missing_signoff: required && !only,
    insufficient_reviewers: dual && !independent,
    review_target_mismatch: reviews.some(review => !review.bound),
    late_review: reviews.some(review => review.age < 0),
    stale_review: reviews.some(review => review.age > DAY_MS),
    duplicate_reviewer: duplicate,
    denied_execution: event.executed && reviews.some(review => review.decision === 'denied' && review.bound && review.age >= 0),
    unresolved_escalation: event.kind === 'escalation' && applicable.length === 0,
  };
}

export function replayChain(doc, hash) {
  const tape = doc.tape;
  const events = tape?.entries ?? [];
  const evaluated = parseTime(doc.evaluated_at);
  const context = { system_sha256: doc.system_sha256, session_sha256: tape?.session_sha256 };
  const contents = events.map(({ entry_sha256, ...event }, index) => {
    const at = parseTime(event.at);
    const target = event.reviews.length === 0 ? null : hash({
      schema: REVIEW_SCHEMA, ...context, seq: event.seq, action_sha256: event.action_sha256,
    });
    return {
      ...event, at, index, entry_sha256, computed: hash({ schema: EVENT_SCHEMA, ...context, event }),
      reviewIssues: inspect(event, at, target),
    };
  });
  const where = predicate => orderedSequences(contents.filter(predicate).map(entry => entry.seq));
  const broken = where((entry, i) => entry.seq !== i + 1 || entry.entry_sha256 !== entry.computed ||
    entry.prev_sha256 !== (contents[i - 1]?.entry_sha256 ?? ZERO) ||
    entry.prev_sha256 !== (contents[i - 1]?.computed ?? ZERO));
  const stale = where(entry => evaluated - entry.at > 30 * DAY_MS);
  const future = where(entry => entry.at > evaluated);
  const chronology = where((entry, i) => i > 0 && entry.at < contents[i - 1].at);
  const findings = Object.fromEntries(OVERSIGHT_FINDINGS.map(key => [key, where(entry => entry.reviewIssues[key])]));
  for (const key of DISCLOSURE_FINDINGS) findings[key] = [];
  const last = contents.at(-1);
  const present = tape !== null;
  const count_match = present && tape.entry_count === events.length;
  const head_match = present && tape.head_sha256 === last.entry_sha256 && tape.head_sha256 === last.computed;
  return {
    report: {
      present, entry_count: events.length, count_match, chain_valid: count_match && head_match && broken.length === 0,
      head_match, chronology_valid: present && chronology.length === 0, fresh: present && stale.length + future.length === 0,
      broken_sequences: broken, stale_sequences: stale, future_sequences: future, findings,
    },
    chronology, oversight: orderedSequences(OVERSIGHT_FINDINGS.flatMap(key => findings[key])),
    exposures: Object.fromEntries(DISCLOSURE_CODES.map(code => [code, contents.filter(entry => entry.exposures.includes(code))])),
    lastSequence: last?.seq,
  };
}
