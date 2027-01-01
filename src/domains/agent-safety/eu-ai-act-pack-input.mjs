import {
  ACTORS, ANNEX_I, ART5, COMPUTE, DECISIONS, DISCLOSURE_CODES, EVIDENCE, EVENT_KINDS, FACT_FLAGS,
  GPAI_ROLES, HEX, LIMIT, NONZERO_HEX, PROFILE, PURPOSES, RISKS, SCOPES, TEST_SLOTS, UPSTREAM,
  UPSTREAM_KINDS, UTC,
} from './eu-ai-act-pack-contract.mjs';

const encoder = new TextEncoder();
export const byteLength = text => encoder.encode(text).length;
const instant = new RegExp(UTC);
const hex = new RegExp(HEX);
const reference = new RegExp(NONZERO_HEX);
const decimal = new RegExp(COMPUTE);
const member = options => actual => options.includes(actual);
const literal = wanted => actual => actual === wanted;
const flag = actual => typeof actual === 'boolean';
const matching = pattern => actual => typeof actual === 'string' && pattern.test(actual);
const hash = matching(reference);
const chainHash = matching(hex);
const maybe = check => actual => actual === null || check(actual);
const positive = max => actual => Number.isSafeInteger(actual) && 1 <= actual && actual <= max;

export function parseTime(value) {
  if (typeof value !== 'string' || !instant.test(value)) return NaN;
  const ms = Date.parse(value);
  return Number.isSafeInteger(ms) && new Date(ms).toISOString() === value ? ms : NaN;
}
const time = value => Number.isFinite(parseTime(value));

// Inspect descriptors before reading plain or null-prototype records.
export function membersOf(value, isPlainObject) {
  if (!isPlainObject(value) || ![Object.prototype, null].includes(Object.getPrototypeOf(value))) return null;
  const members = Object.getOwnPropertyDescriptors(value);
  return Reflect.ownKeys(members).every(name => typeof name === 'string' &&
    !['__proto__', 'prototype', 'constructor'].includes(name) && members[name].enumerable &&
    Object.hasOwn(members[name], 'value')) ? members : null;
}

function object(fields) {
  const rules = Object.entries(fields);
  return (actual, plain) => {
    const own = membersOf(actual, plain);
    return own !== null && Object.keys(own).length === rules.length &&
      rules.every(([name, check]) => Object.hasOwn(own, name) && check(own[name].value, plain));
  };
}
function nullable(check) {
  return (actual, plain) => actual === null || check(actual, plain);
}
function array(check, low, high, order = null) {
  return (actual, plain) => {
    if (!Array.isArray(actual) || Object.getPrototypeOf(actual) !== Array.prototype ||
        actual.length < low || actual.length > high) return false;
    const own = Object.getOwnPropertyDescriptors(actual);
    if (Reflect.ownKeys(own).length !== actual.length + 1) return false;
    let previous;
    for (let i = 0; i < actual.length; i++) {
      const item = own[i];
      if (!item?.enumerable || !Object.hasOwn(item, 'value') || !check(item.value, plain)) return false;
      if (order !== null) {
        const key = order(item.value);
        if (i && previous >= key) return false;
        previous = key;
      }
    }
    return true;
  };
}

const sorted = allowed => array(member(allowed), 0, allowed.length, value => value);
const properties = (keys, predicate) => Object.fromEntries(keys.map(key => [key, predicate]));
const referenceFields = { at: time, subject_sha256: hash };
const seq = positive(LIMIT.events);
const review = object({
  reviewer_sha256: hash, at: time, decision: member(DECISIONS), target_sha256: hash, proof_sha256: hash,
});
const entry = object({
  seq, at: time, kind: member(EVENT_KINDS), action_sha256: hash, high_impact: flag, executed: flag,
  exposures: sorted(DISCLOSURE_CODES), reviews: array(review, 0, LIMIT.reviewsPerEvent),
  prev_sha256: chainHash, entry_sha256: chainHash,
});
const useShape = object({ domain: member(Object.keys(PURPOSES)), purpose: value => typeof value === 'string' });
const allowedUse = (actual, plain) => useShape(actual, plain) && Object.hasOwn(PURPOSES[actual.domain], actual.purpose);

const inventory = Object.fromEntries(Object.entries(EVIDENCE).map(([slot, [, ...checks]]) => [slot, nullable(object({
  ...referenceFields, digest_sha256: hash, checks: sorted(checks),
  ...(TEST_SLOTS.includes(slot) ? { cases: positive(LIMIT.cases) } : {}),
}))]));
const upstream = Object.fromEntries(Object.entries(UPSTREAM).map(([slot, rule]) => [slot, nullable(object({
  ...referenceFields, kind: literal(UPSTREAM_KINDS[slot]), receipt_sha256: hash, outcome: member(rule.outcomes),
}))]));

const requestFields = {
  profile: literal(PROFILE), system_sha256: hash, scope: member(SCOPES), actor: member(ACTORS),
  evaluated_at: time, claimed_risk: member(RISKS),
  uses: array(allowedUse, 1, LIMIT.uses, use => use.domain + '/' + use.purpose),
  art5: object(properties(Object.keys(ART5), flag)),
  facts: object({ ...properties(FACT_FLAGS, flag), annex_i: member(ANNEX_I) }),
  gpai: nullable(object({
    role: member(GPAI_ROLES), training_flops: maybe(matching(decimal)),
    high_impact_capabilities: flag, commission_designated: flag,
  })),
  evidence: object(inventory), receipts: object(upstream),
  tape: nullable(object({
    session_sha256: hash, entry_count: seq, head_sha256: chainHash, entries: array(entry, 1, LIMIT.events),
  })),
};
const requestShape = object(requestFields);

export function verifiedInput(document, helpers) {
  if (!requestShape(document, helpers.isPlainObject)) throw new TypeError('Invalid assessment document.');
  const encoded = helpers.canonicalize(document);
  if (byteLength(encoded) > LIMIT.request) throw new RangeError('Assessment document exceeds its byte limit.');
  const references = Object.values(document.receipts).flatMap(receipt => receipt ? [receipt.receipt_sha256] : []);
  const reviewCount = document.tape?.entries.reduce((total, event) => total + event.reviews.length, 0) ?? 0;
  if (new Set(references).size !== references.length || reviewCount > LIMIT.reviews) {
    throw new TypeError('Invalid assessment references.');
  }
  return encoded;
}
