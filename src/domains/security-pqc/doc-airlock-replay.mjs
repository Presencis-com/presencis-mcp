import {
  API, ARTIFACT, BUNDLE, COMMITMENT, HONESTY, LIMIT, MEDIA, OUTPUT, RULES, SCHEMA, bytes, conforms,
  documentSchema, fixedStatements, hazardCodes, limits, object, policySchema, removable,
} from './doc-airlock-schema.mjs';
import { AirlockInputError, canonicalJson, GrammarError, jsonHash, sha256 } from './doc-airlock-json.mjs';
import { atoms, coordinates, read, textOf } from './doc-airlock-read.mjs';
import { inspectDocument, legalProjection, normalizeProjection, reconstructedTextHolds } from './doc-airlock-inspect.mjs';

const invalid = () => { throw new AirlockInputError(); };
const limit = () => { throw new AirlockInputError(LIMIT); };
export const byFinding = (a, b) => a.byte_start - b.byte_start || a.byte_end - b.byte_end ||
  hazardCodes.indexOf(a.code) - hazardCodes.indexOf(b.code);

export function covered({ byte_start: start, byte_end: end }, removed) {
  for (const span of removed) if (span.byte_start <= start && start < span.byte_end) start = span.byte_end;
  return start >= end;
}

function validateDocument(document, local) {
  if (!object(document) || !Object.hasOwn(document, 'policy') || !Object.hasOwn(document, 'documents') ||
      Object.keys(document).some(key => !documentSchema.required.includes(key)) ||
      (!local && document.consent_to_remote !== true) ||
      (local && Object.hasOwn(document, 'consent_to_remote') && typeof document.consent_to_remote !== 'boolean')) invalid();
  const { documents, policy } = document;
  if (!conforms(policy, policySchema) || !Array.isArray(documents) || documents.length < 1 || documents.length > 8 ||
      policy.allowed_formats.some((format, i, order) => i > 0 && order[i - 1] >= format)) invalid();
  const shape = documentSchema.properties.documents.items;
  let total = 0;
  for (const entry of documents) {
    if (object(entry) && typeof entry.content === 'string' && entry.content.length > limits.document) limit();
    if (!conforms(entry, shape)) invalid();
    const length = bytes(entry.content);
    total += length;
    if (length > limits.document || total > limits.content) limit();
  }
  if (bytes(canonicalJson(document)) > limits.request) limit();
}

const visible = new Set(['text', 'key', 'value', 'cell']);
const mandatory = findings => findings.some(finding => !removable.includes(finding.code));
function entry(op, start, end, begin, finish) {
  return { op, byte_start: start, byte_end: end, out_start: begin, out_end: finish };
}

function evaluate(source, format, policy, budget) {
  const locations = coordinates(source);
  const input = locations.get(source.length);
  const byByte = new Map(Array.from(locations, ([index, byte]) => [byte, index]));
  const evidence = new Set();
  const findings = [];
  const units = [];

  function note(code, position = 0, boundary = source.length) {
    let start = Math.max(0, Math.min(source.length - 1, position));
    let end = Math.max(start + 1, Math.min(source.length, boundary));
    if (!locations.has(start)) start--;
    if (!locations.has(end)) end++;
    const byte_start = locations.get(start);
    const byte_end = locations.get(end);
    const id = code + ':' + byte_start + ':' + byte_end;
    if (evidence.has(id)) return;
    if (findings.length === limits.findings || budget.findings === limits.totalFindings) limit();
    evidence.add(id);
    findings.push({ code, byte_start, byte_end });
    budget.findings++;
  }

  let tokens = 0;
  function count() {
    if (++tokens > limits.tokens || ++budget.tokens > limits.totalTokens) limit();
  }
  function unit(start, end, kind, view, metadata, charge = true) {
    if (charge) count();
    if (start < end) units.push({ start, end, kind, view: view ?? atoms(source, start, end), ...metadata });
  }

  if (!policy.allowed_formats.includes(format)) note('policy_format');
  if (input > policy.max_document_bytes) note('policy_size');
  try {
    read(source, format, { unit, count, limit, note });
  } catch (error) {
    if (!(error instanceof GrammarError)) throw error;
    note(error.message, error.start, error.end);
  }
  inspectDocument(source, format, units, note);
  const refuse = () => ({
    decision: 'quarantine', findings: findings.sort(byFinding), ledger: [entry('withhold', 0, input, 0, 0)], text: '',
  });
  if (mandatory(findings) || (findings.length && policy.on_repair === 'quarantine')) return refuse();

  const initial = findings.slice();
  const removed = [];
  const ledger = [];
  const fragments = [];
  let inOffset = 0;
  let outOffset = 0;
  function passive(end) {
    if (end === inOffset) return;
    const last = ledger.at(-1);
    if (last?.op === 'syntax') last.byte_end = end;
    else ledger.push(entry('syntax', inOffset, end, outOffset, outOffset));
    inOffset = end;
  }

  for (const unit of units) {
    const start = locations.get(unit.start);
    const end = locations.get(unit.end);
    if (start < inOffset) {
      note('polyglot');
      return refuse();
    }
    if (initial.some(finding => start < finding.byte_end && finding.byte_start < end)) {
      passive(start);
      const span = entry('remove', start, end, outOffset, outOffset);
      ledger.push(span);
      removed.push(span);
      inOffset = end;
      continue;
    }
    const recovered = visible.has(unit.kind) ? normalizeProjection(textOf(unit.view)) : '';
    if (!recovered) {
      passive(end);
      continue;
    }
    if (!legalProjection(recovered)) {
      note('unsupported', unit.start, unit.end);
      continue;
    }
    passive(start);
    const emitted = (fragments.length ? '\n' : '') + recovered;
    const next = outOffset + bytes(emitted);
    if (next > limits.text) throw new Error(OUTPUT);
    const op = emitted === source.slice(unit.start, unit.end) ? 'copy' : 'rewrite';
    ledger.push(entry(op, start, end, outOffset, next));
    fragments.push(emitted);
    inOffset = end;
    outOffset = next;
  }
  passive(input);
  if (mandatory(findings)) return refuse();
  for (const finding of initial) {
    if (!covered(finding, removed)) note('unsupported', byByte.get(finding.byte_start), byByte.get(finding.byte_end));
  }
  if (mandatory(findings)) return refuse();
  if (budget.ledger + ledger.length > limits.ledger) limit();
  const text = fragments.join('');
  if (!text) note('empty_projection');
  else if (!reconstructedTextHolds(text)) note('residual');
  if (mandatory(findings)) return refuse();
  return { decision: findings.length ? 'strip' : 'allow', findings: findings.sort(byFinding), ledger, text };
}

export function auditRecord(assessment) {
  const fields = ['kind', 'schema', 'doc_sha256', 'policy', 'policy_sha256', 'verdict', 'counts',
    'input_bytes', 'output_bytes', 'finding_count', 'reports', COMMITMENT, ...fixedStatements, 'honesty_boundary'];
  return { domain: RULES, ...Object.fromEntries(fields.map(key => [key, assessment[key]])) };
}

export function replayDocumentBundle(document, { local = false } = {}) {
  validateDocument(document, local);
  const doc_sha256 = jsonHash(document);
  const policy = {
    allowed_formats: [...document.policy.allowed_formats],
    on_repair: document.policy.on_repair,
    max_document_bytes: document.policy.max_document_bytes,
  };
  const policy_sha256 = jsonHash(policy);
  const documents = [];
  const reports = [];
  const counts = { allow: 0, strip: 0, quarantine: 0 };
  const budget = { tokens: 0, findings: 0, ledger: 0 };
  let input_bytes = 0;
  let output_bytes = 0;
  for (let index = 0; index < document.documents.length; index++) {
    const { format, content } = document.documents[index];
    const result = evaluate(content, format, policy, budget);
    const length = bytes(content);
    const size = bytes(result.text);
    const input_sha256 = sha256(content);
    const output_sha256 = size === 0 ? null : sha256(result.text);
    counts[result.decision]++;
    input_bytes += length;
    output_bytes += size;
    if ((budget.ledger += result.ledger.length) > limits.ledger) limit();
    if (output_bytes > limits.totalText) throw new Error(OUTPUT);
    reports.push({
      index, format, input_bytes: length, input_sha256, decision: result.decision, output_bytes: size,
      output_sha256, findings: result.findings, ledger: result.ledger,
    });
    if (result.decision !== 'quarantine') {
      documents.push({ index, format, decision: result.decision, input_sha256, output_sha256, text: result.text });
    }
  }
  const bundle = { schema: BUNDLE, doc_sha256, policy_sha256, media_type: MEDIA, documents };
  if (bytes(canonicalJson(bundle)) > limits.artifact) throw new Error(OUTPUT);
  const assessment = {
    kind: API, schema: SCHEMA, doc_sha256, rules_version: RULES, policy, policy_sha256,
    verdict: counts.quarantine ? (documents.length ? 'partial' : 'withheld') : 'released',
    counts, input_bytes, output_bytes, finding_count: budget.findings, reports,
    [COMMITMENT]: jsonHash(bundle), ...Object.fromEntries(fixedStatements.map(key => [key, false])), honesty_boundary: HONESTY,
  };
  assessment.audit_sha256 = jsonHash(auditRecord(assessment));
  if (bytes(canonicalJson({ receipt: assessment, [ARTIFACT]: bundle })) > limits.unsigned) throw new Error(OUTPUT);
  return { assessment, [ARTIFACT]: bundle };
}
