import {
  ARTIFACT, COMMITMENT, artifactSchema, assessmentSchema, bytes, conforms, exactInt,
  limits, object, removable, signedReceipt,
} from './doc-airlock-schema.mjs';
import { canonicalJson, jsonHash, sha256 } from './doc-airlock-json.mjs';
import { coordinates } from './doc-airlock-read.mjs';
import { reconstructedTextHolds } from './doc-airlock-inspect.mjs';
import { auditRecord, byFinding, covered } from './doc-airlock-replay.mjs';

const bounded = (low, high, ...values) => values.every(value => exactInt(value) && value >= low && value <= high);
const listOf = (items, low, high, test) =>
  Array.isArray(items) && bounded(low, high, items.length) && [...items].every(test);
const sourceOffsets = span => bounded(0, limits.document - 1, span.byte_start) && bounded(1, limits.document, span.byte_end);

export function integersHold(receipt) {
  try {
    const { policy, counts, reports, input_bytes, output_bytes, finding_count } = receipt;
    return bounded(1, limits.document, policy.max_document_bytes) &&
      bounded(0, 8, counts.allow, counts.strip, counts.quarantine) &&
      bounded(1, limits.content, input_bytes) && bounded(0, limits.totalText, output_bytes) &&
      bounded(0, limits.totalFindings, finding_count) && listOf(reports, 1, 8, report =>
        bounded(0, 7, report.index) && bounded(1, limits.document, report.input_bytes) &&
        bounded(0, limits.text, report.output_bytes) && listOf(report.findings, 0, limits.findings, sourceOffsets) &&
        listOf(report.ledger, 1, limits.ledger, span =>
          sourceOffsets(span) && bounded(0, limits.text, span.out_start, span.out_end)));
  } catch {
    return false;
  }
}

const overlaps = (a, b) => a.byte_start < b.byte_end && b.byte_start < a.byte_end;
function reportHolds(report, policy) {
  const { decision, ledger, findings, input_bytes: size, output_bytes: length } = report;
  let previous;
  for (const finding of findings) {
    if (finding.byte_start >= finding.byte_end || finding.byte_end > size ||
        (previous && byFinding(previous, finding) >= 0)) return false;
    if (['policy_format', 'policy_size', 'empty_projection', 'residual'].includes(finding.code) &&
        (finding.byte_start !== 0 || finding.byte_end !== size)) return false;
    previous = finding;
  }
  const has = code => findings.some(finding => finding.code === code);
  if (has('policy_format') !== !policy.allowed_formats.includes(report.format) ||
      has('policy_size') !== (size > policy.max_document_bytes)) return false;

  const withhold = findings.some(finding => !removable.includes(finding.code)) ||
    (findings.length > 0 && policy.on_repair === 'quarantine');
  if (decision === 'quarantine') return withhold && ledger[0].byte_end === size;
  if (withhold || (report.input_sha256 !== report.output_sha256 && ledger.every(unit => unit.op === 'copy'))) return false;

  let source = 0;
  let output = 0;
  let priorOp;
  const removed = [];
  for (const unit of ledger) {
    const { op } = unit;
    if (unit.byte_start !== source || unit.out_start !== output || unit.byte_end <= source || unit.out_end < output ||
        unit.byte_end > size || unit.out_end > length) return false;
    const emitted = unit.out_end - output;
    if ((op === 'copy' && emitted !== unit.byte_end - source) || (op === 'rewrite' && !emitted) ||
        (op === 'syntax' && (emitted || priorOp === op)) || op === 'withhold') return false;
    if (op === 'remove') {
      if (emitted || !findings.some(finding => overlaps(unit, finding))) return false;
      removed.push(unit);
    }
    source = unit.byte_end;
    output = unit.out_end;
    priorOp = op;
  }
  return source === size && output === length && findings.every(finding => covered(finding, removed));
}

function metadataHolds(assessment) {
  const { policy, policy_sha256, reports, counts, verdict } = assessment;
  if (policy.allowed_formats.some((format, i, formats) => i > 0 && formats[i - 1] >= format) ||
      policy_sha256 !== jsonHash(policy)) return false;
  const tally = { allow: 0, strip: 0, quarantine: 0 };
  let source = 0;
  let output = 0;
  let findings = 0;
  let ledger = 0;
  for (const [index, report] of reports.entries()) {
    if (report.index !== index || !reportHolds(report, policy)) return false;
    tally[report.decision]++;
    source += report.input_bytes;
    output += report.output_bytes;
    findings += report.findings.length;
    ledger += report.ledger.length;
  }
  const expectedVerdict = tally.quarantine === 0 ? 'released' : tally.quarantine === reports.length ? 'withheld' : 'partial';
  return Object.keys(tally).every(key => tally[key] === counts[key]) && verdict === expectedVerdict &&
    source === assessment.input_bytes && output === assessment.output_bytes && findings === assessment.finding_count &&
    ledger <= limits.ledger && assessment.audit_sha256 === jsonHash(auditRecord(assessment));
}

function observedTime(value) {
  const match = /^(\d{4}-\d\d-\d\d)[tT]([01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:[zZ]|[+-](?:[01]\d|2[0-3]):[0-5]\d)(?![\s\S])/.exec(value);
  if (!match || !Number.isFinite(Date.parse(value))) return false;
  const day = new Date(match[1] + 'T00:00:00Z');
  return Number.isFinite(+day) && day.toISOString().slice(0, 10) === match[1];
}

function unsigned(receipt) {
  const { key_id: _key, receipt_sha256: _digest, signatures: _signatures, ...body } = receipt;
  return body;
}

export function receiptHolds(receipt) {
  try {
    return conforms(receipt, signedReceipt) && observedTime(receipt.observed_at) &&
      !/marke[t]place|azur[e]|stri[p]e|\baw[s](?!_nitro\b)/iu.test(receipt.tenant_id ?? '') &&
      metadataHolds(receipt) && bytes(canonicalJson(unsigned(receipt))) <= limits.unsigned;
  } catch {
    return false;
  }
}

function artifactHolds(body, artifacts) {
  if (!object(artifacts) || Object.keys(artifacts).length !== 1 || !Object.hasOwn(artifacts, ARTIFACT)) return false;
  const bundle = artifacts[ARTIFACT];
  if (!conforms(bundle, artifactSchema) || bytes(canonicalJson(bundle)) > limits.artifact ||
      bundle.doc_sha256 !== body.doc_sha256 || bundle.policy_sha256 !== body.policy_sha256 ||
      jsonHash(bundle) !== body[COMMITMENT]) return false;
  const released = body.reports.filter(report => report.decision !== 'quarantine');
  if (bundle.documents.length !== released.length || (bundle.documents.length === 0) !== (body.verdict === 'withheld')) return false;
  let output = 0;
  for (const [index, recovered] of bundle.documents.entries()) {
    const report = released[index];
    const length = bytes(recovered.text);
    if (recovered.index !== report.index || recovered.format !== report.format || recovered.decision !== report.decision ||
        recovered.input_sha256 !== report.input_sha256 || recovered.output_sha256 !== report.output_sha256 ||
        recovered.output_sha256 !== sha256(recovered.text) || length !== report.output_bytes ||
        !reconstructedTextHolds(recovered.text)) return false;
    const boundaries = new Set(coordinates(recovered.text).values());
    if (report.ledger.some(span => !boundaries.has(span.out_start) || !boundaries.has(span.out_end))) return false;
    output += length;
  }
  return output === body.output_bytes;
}

export function bundleMatches(receipt, artifacts) {
  try {
    return receiptHolds(receipt) && artifactHolds(receipt, artifacts) &&
      bytes(canonicalJson({ receipt: unsigned(receipt), ...artifacts })) <= limits.unsigned &&
      bytes(canonicalJson({ receipt, ...artifacts })) <= limits.signed;
  } catch {
    return false;
  }
}

export function localBundleHolds(assessment, artifacts) {
  try {
    return conforms(assessment, assessmentSchema) && metadataHolds(assessment) &&
      artifactHolds(assessment, artifacts) &&
      bytes(canonicalJson({ receipt: assessment, ...artifacts })) <= limits.unsigned;
  } catch {
    return false;
  }
}

export function completeEnvelopeHolds(envelope) {
  return object(envelope) && Object.keys(envelope).length === 2 &&
    Object.hasOwn(envelope, 'receipt') && Object.hasOwn(envelope, ARTIFACT) &&
    bundleMatches(envelope.receipt, { [ARTIFACT]: envelope[ARTIFACT] });
}
