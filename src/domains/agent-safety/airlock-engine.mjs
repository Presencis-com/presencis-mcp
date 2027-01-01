import {
  ABSENT, BOUNDS, CATEGORIES, FORMATS, INVALID, ISSUED, KIND, LIMIT, PROFILES, SCHEMA, VAULT_SCHEMA,
  closed, digest, disposition, requireAirlock, size, totalsFor, unicode, verdictFor,
} from './airlock-contract.mjs';
import { detect, literalTrie } from './airlock-detect.mjs';
import { stripRanges, walkFormat } from './airlock-formats.mjs';
import { checkedMarkers, customLiterals, hasReserved, normalize } from './airlock-normalize.mjs';

const rank = { B: 3, M: 2, T: 1 };
const priority = new Map(CATEGORIES.map((category, index) => [category, index]));
const hard = ['jwt_token', 'pem_private_key', 'provider_secret'];
const irreversible = new Set(['payment_card', 'cvv', ...hard]);
const optional = ['include_vault', 'vault_key_hex', 'custom_literals', 'consent_to_remote'];
const tokenDomain = 'presencis/agent-airlock/token/v1';
const authScheme = /(?:Bearer|Basic)[ \t]+/iy;
const placeholder = (category, index) => '[[AIRLOCK:' + category.toUpperCase() + ':' + index.toString(16).padStart(32, '0') + ']]';

function prefer(left, right) {
  return rank[right.mode] - rank[left.mode] || priority.get(left.category) - priority.get(right.category) ||
    (right.end - right.start) - (left.end - left.start) || left.start - right.start;
}

function components(buckets) {
  const result = [];
  let current;
  for (let i = 0; i < buckets.length; i++) {
    const candidates = buckets[i];
    if (!candidates) continue;
    for (const entry of candidates) {
      if (!current || entry.start >= current.end) {
        current = { start: entry.start, end: entry.end, winner: entry };
        result.push(current);
      } else {
        current.end = Math.max(current.end, entry.end);
        if (prefer(entry, current.winner) < 0) current.winner = entry;
      }
    }
  }
  return result;
}

export function analyzeAirlock(doc, canonicalize, remote = false) {
  requireAirlock(closed(doc, ['format', 'payload', 'policy_profile'], optional));
  const { format, payload, policy_profile: profile } = doc;
  requireAirlock(FORMATS.includes(format) && PROFILES.includes(profile));
  if (remote) requireAirlock(doc.consent_to_remote === true, 'airlock_consent_required');
  else requireAirlock(!Object.hasOwn(doc, 'consent_to_remote') || typeof doc.consent_to_remote === 'boolean');
  requireAirlock(!Object.hasOwn(doc, 'include_vault') || typeof doc.include_vault === 'boolean');
  requireAirlock(!Object.hasOwn(doc, 'vault_key_hex') || digest(doc.vault_key_hex), 'invalid_airlock_key');
  const trie = literalTrie(Object.hasOwn(doc, 'custom_literals') ? customLiterals(doc.custom_literals) : []);
  const counts = Object.fromEntries(CATEGORIES.map(c => [c, 0]));
  const pending = [];
  const protectedValues = new Set();
  let candidates = 0, spans = 0, bytes = 0, covertCount = 0, hardSecret = false;
  const staged = walkFormat(format, payload, (source, context, kind) => {
    requireAirlock(unicode(source));
    requireAirlock(source.length <= LIMIT.payload && (bytes += size(source)) <= LIMIT.payload, BOUNDS);
    const { views, removed } = normalize(source);
    requireAirlock((covertCount += removed.length) <= LIMIT.covert, BOUNDS);
    if (kind === 'structural') requireAirlock(!removed.length, 'sensitive_structural_identifier');
    const cuts = new Uint8Array(source.length + 1);
    for (const { starts, ends } of views.slice(1)) {
      for (let i = 0; i < starts.length; i++) cuts.fill(1, starts[i] + 1, ends[i]);
    }
    const buckets = new Array(source.length);
    const unique = new Set();
    for (const { text, starts, ends } of views) {
      requireAirlock(!hasReserved(text), 'reserved_airlock_marker');
      const protectedEnds = new Map();
      const credentialStarts = new Map();
      detect(text, context, trie, (category, first, last, password) => {
        if (kind) requireAirlock(false, kind === 'structural' ? 'sensitive_structural_identifier' : 'sensitive_nonstring_value');
        const start = starts[first], end = ends[last - 1];
        requireAirlock(!cuts[start] && !cuts[end], 'ambiguous_airlock_encoding');
        const mode = disposition(profile, category);
        if (category === 'provider_secret') {
          if (password !== undefined) {
            protectedValues.add(text.slice(first, last));
            for (const view of normalize(text.slice(password, last)).views) {
              if (view.text) protectedValues.add(view.text);
            }
          }
          authScheme.lastIndex = first;
          const credential = authScheme.exec(text) && authScheme.lastIndex < last ? authScheme.lastIndex : first;
          // Any embedding of a longer credential also contains its protected suffix.
          protectedEnds.set(last, Math.max(credential, protectedEnds.get(last) ?? 0));
        } else if (irreversible.has(category) || mode === 'M' || mode === 'B') {
          protectedValues.add(text.slice(first, last));
        }
        if (hard.includes(category)) {
          hardSecret = true;
          if (start < (credentialStarts.get(end) ?? end)) {
            requireAirlock(size(source.slice(start, end)) <= LIMIT.credential, BOUNDS);
            credentialStarts.set(end, start);
          }
        }
        const key = category + ':' + start + ':' + end;
        if (unique.has(key)) return;
        unique.add(key);
        requireAirlock(++candidates <= LIMIT.candidates, BOUNDS);
        (buckets[start] ??= []).push({ start, end, category, mode });
      });
      for (const [end, start] of protectedEnds) protectedValues.add(text.slice(start, end));
    }
    const edits = [];
    let removedAt = 0;
    for (const { start, end, winner: { category, mode } } of components(buckets)) {
      requireAirlock(++spans <= LIMIT.spans, BOUNDS);
      counts[category]++;
      while (removedAt < removed.length && removed[removedAt].end <= start) edits.push(removed[removedAt++]);
      const first = removedAt;
      while (removedAt < removed.length && removed[removedAt].start < end) removedAt++;
      requireAirlock(first === removedAt || (removed[first].start >= start && removed[removedAt - 1].end <= end), 'ambiguous_airlock_encoding');
      let value = '[[AIRLOCK_MASK:' + category.toUpperCase() + ']]';
      if (mode === 'T') {
        value = placeholder(category, pending.length);
        pending.push({ category, value: stripRanges(source, start, end, removed.slice(first, removedAt)) });
      }
      edits.push({ start, end, value });
    }
    edits.push(...removed.slice(removedAt));
    return edits;
  });

  requireAirlock(size(canonicalize(payload)) <= LIMIT.payload, BOUNDS);
  const document = canonicalize(doc);
  requireAirlock(size(document) <= LIMIT.request, BOUNDS);
  const totals = totalsFor(profile, counts);
  const verdict = verdictFor(totals, covertCount);
  const issue = doc.include_vault === true && verdict === 'egress_redacted' && totals.T > 0;
  if (issue) {
    const protectedTrie = literalTrie(protectedValues);
    for (const entry of pending) {
      for (const { text } of normalize(entry.value).views) {
        detect(text, '', protectedTrie, category => {
          requireAirlock(category !== 'custom_literal' && !irreversible.has(category), 'airlock_vault_conflict');
        });
      }
    }
  }
  return { document, profile, format, counts, covertCount, verdict, issue, hardSecret, pending, staged };
}

export function renderAirlock(analysis, keyHex, primitives) {
  const { canonicalize, hash, hmac, random, decodeHex } = primitives;
  const { document, profile, format, counts, covertCount, verdict, issue, pending, staged } = analysis;
  const docDigest = hash(document);
  const body = {
    kind: KIND, schema: SCHEMA, doc_sha256: docDigest, policy_profile: profile, egress_verdict: verdict,
    category_counts: counts, covert_channels_removed: covertCount, raw_pii_in_receipt: false, secrets_custodied: false,
    airlock_output_sha256: null, honesty_boundary: issue ? ISSUED : ABSENT,
  };
  const extra = {};
  if (verdict === 'egress_blocked') return { body, extra };

  let serialized = canonicalize(staged);
  let entries = [];
  if (pending.length) {
    const key = keyHex === undefined ? random(32) : decodeHex(keyHex);
    try {
      const used = new Set();
      entries = pending.map(({ category, value }, index) => {
        const id = hmac(key, canonicalize([tokenDomain, docDigest, profile, format, index, category, value])).slice(0, 32);
        requireAirlock(/^[0-9a-f]{32}$/.test(id) && !used.has(id), 'airlock_token_collision');
        used.add(id);
        const token = '[[AIRLOCK:' + category.toUpperCase() + ':' + id + ']]';
        return { index, category, token, value };
      });
      serialized = serialized.replace(/\[\[AIRLOCK:[A-Z_0-9]+:([0-9a-f]{32})\]\]/g,
        (_, index) => entries[Number.parseInt(index, 16)].token);
    } finally {
      key.fill(0);
    }
  }
  requireAirlock(size(serialized) <= LIMIT.artifact, BOUNDS);
  const output = JSON.parse(serialized);
  walkFormat(format, output, (text, _context, mode) => {
    if (mode !== 'numeric') checkedMarkers(text);
    return [];
  });
  extra.airlock_output = output;
  body.airlock_output_sha256 = hash(serialized);
  if (issue) {
    extra.airlock_vault = {
      schema: VAULT_SCHEMA, doc_sha256: docDigest, airlock_output_sha256: body.airlock_output_sha256,
      policy_profile: profile, format, entries,
    };
    const vault = canonicalize(extra.airlock_vault);
    requireAirlock(size(vault) <= LIMIT.artifact, BOUNDS);
    body.airlock_vault_sha256 = hash(vault);
  }
  requireAirlock(size(canonicalize({ receipt: body, ...extra })) <= LIMIT.response - 8192, BOUNDS);
  return { body, extra };
}
