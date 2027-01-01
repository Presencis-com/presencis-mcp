import { familyOrder, limits, requestSchema } from './compliance-evidence-schema.mjs';

export const dayMs = 86400000n;
export const compare = (a, b) => (a < b ? -1 : Number(a > b));
const encoder = new TextEncoder();
export const bytes = text => encoder.encode(text).length;
export const digest = (value, helpers) => helpers.sha256Hex(helpers.canonicalize(value));
const plain = value => value !== null && typeof value === 'object' &&
  (Object.getPrototypeOf(value) === null || Object.getPrototypeOf(value) === Object.prototype);
const own = Object.hasOwn;
const regex = new Map();

export function matchesSchema(value, spec, canonicalize) {
  if (own(spec, 'const')) return Object.is(value, spec.const);
  if (spec.enum) return spec.enum.includes(value);
  if (spec.oneOf) {
    if (!plain(value)) return false;
    const index = familyOrder.indexOf(value.kind);
    return index >= 0 && matchesSchema(value, spec.oneOf[index], canonicalize);
  }
  if (spec.anyOf) return spec.anyOf.some(branch => matchesSchema(value, branch, canonicalize));
  switch (spec.type) {
    case 'object':
      return plain(value) && spec.required.every(key => own(value, key)) &&
        Object.entries(value).every(([key, child]) => own(spec.properties, key) && matchesSchema(child, spec.properties[key], canonicalize));
    case 'array': {
      if (!Array.isArray(value) || value.length < spec.minItems || value.length > spec.maxItems ||
          Object.keys(value).length !== value.length) return false;
      for (let index = 0; index < value.length; index++) {
        if (!own(value, index) || !matchesSchema(value[index], spec.items, canonicalize)) return false;
      }
      return !spec.uniqueItems || new Set(value.map(item => canonicalize(item))).size === value.length;
    }
    case 'integer':
      return Number.isSafeInteger(value) && !Object.is(value, -0) && spec.minimum <= value && value <= spec.maximum;
    case 'string': {
      if (typeof value !== 'string' || value.length < spec.minLength || value.length > spec.maxLength) return false;
      if (!spec.pattern) return true;
      if (!regex.has(spec.pattern)) regex.set(spec.pattern, new RegExp(spec.pattern, 'u'));
      return regex.get(spec.pattern).test(value);
    }
    case 'boolean': return typeof value === 'boolean';
    case 'null': return value === null;
    default: return false;
  }
}
export function requireReplay(condition) {
  if (!condition) throw new Error('Invalid compliance evidence replay');
}

export function time(value) {
  requireReplay(typeof value === 'string' && /^20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z(?![\s\S])/u.test(value));
  const ms = Date.parse(value);
  requireReplay(Number.isSafeInteger(ms) && new Date(ms).toISOString() === value);
  return BigInt(ms);
}

export function validateComplianceRequest(doc, observedAt, { canonicalize, sha256Hex }) {
  requireReplay(matchesSchema(doc, requestSchema, canonicalize));
  const canonical = canonicalize(doc);
  requireReplay(bytes(canonical) <= limits.request);

  const scopes = new Set(doc.scope_ids);
  const byEvidence = new Map();
  const sources = new Map();
  for (const snapshot of doc.snapshots) {
    const { scope_id, evidence_id, source_id, kind, facts } = snapshot;
    requireReplay(scopes.has(scope_id) && !byEvidence.has(evidence_id));
    byEvidence.set(evidence_id, snapshot);
    const key = scope_id + ':' + kind;
    const family = sources.get(key) ?? new Set();
    requireReplay(family.size < 2 && !family.has(source_id));
    family.add(source_id);
    sources.set(key, family);
    if (kind === 'software') {
      requireReplay(new Set(facts.critical_findings.map(row => row.finding_id)).size === facts.critical_findings.length);
    }
  }
  const prior = doc.prior_receipts ?? [];
  requireReplay(prior.every(row => byEvidence.has(row.evidence_id)));
  const evaluated = time(doc.evaluated_at);
  requireReplay(evaluated <= time(observedAt));
  for (const row of byEvidence.values()) {
    const collected = time(row.collected_at);
    requireReplay(collected <= evaluated);
    if (row.kind === 'resilience') {
      requireReplay(Object.values(row.facts).every(event => event === null || time(event.performed_at) <= collected));
    }
    if (row.kind === 'software') for (const finding of row.facts.critical_findings) {
      const detected = time(finding.detected_at);
      requireReplay(detected <= collected);
      if (finding.mitigated_at !== null) {
        const mitigated = time(finding.mitigated_at);
        requireReplay(detected <= mitigated && mitigated <= collected);
      }
    }
  }
  return { evaluated, docHash: sha256Hex(canonical) };
}
