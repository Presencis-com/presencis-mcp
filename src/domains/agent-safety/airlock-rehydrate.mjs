import {
  CATEGORIES, FORMATS, LIMIT, PROFILES, VAULT_SCHEMA, closed, count, digest, disposition,
  requireAirlock, size, unicode,
} from './airlock-contract.mjs';
import { canonicalJson } from './airlock-json.mjs';
import { detect, literalTrie } from './airlock-detect.mjs';
import { walkFormat } from './airlock-formats.mjs';
import { boundArtifact, sha256 } from './airlock-local.mjs';
import { checkedMarkers, hasReserved, markerSequence, normalize } from './airlock-normalize.mjs';

const INVALID_VAULT = 'invalid_airlock_vault';
const RESTORE_BOUNDS = 'airlock_restore_bounds_exceeded';
const forbidden = new Set(['payment_card', 'cvv', 'provider_secret', 'pem_private_key', 'jwt_token']);
const empty = literalTrie([]);

function safeVaultValue(value, policy) {
  const { views, removed } = normalize(value, { bounds: RESTORE_BOUNDS, encoding: INVALID_VAULT });
  requireAirlock(!removed.length, INVALID_VAULT);
  for (const { text } of views) {
    requireAirlock(!hasReserved(text), INVALID_VAULT);
    detect(text, '', empty, category => {
      requireAirlock(!forbidden.has(category) && disposition(policy, category) === 'T', 'irreversible_vault_entry');
    });
  }
}

export function checkVault(vault) {
  requireAirlock(closed(vault, ['schema', 'doc_sha256', 'airlock_output_sha256', 'policy_profile', 'format', 'entries']) &&
    vault.schema === VAULT_SCHEMA && digest(vault.doc_sha256) && digest(vault.airlock_output_sha256) &&
    PROFILES.includes(vault.policy_profile) && FORMATS.includes(vault.format) &&
    Array.isArray(vault.entries) && vault.entries.length > 0 && vault.entries.length <= LIMIT.spans, INVALID_VAULT);
  const identifiers = new Map();
  for (let i = 0; i < vault.entries.length; i++) {
    const entry = vault.entries[i];
    requireAirlock(closed(entry, ['index', 'category', 'token', 'value']) && count(entry.index, LIMIT.spans - 1) &&
      entry.index === i && unicode(entry.token) && entry.token.length <= 64 && unicode(entry.value) &&
      entry.value.length > 0 && size(entry.value) <= LIMIT.payload && CATEGORIES.includes(entry.category), INVALID_VAULT);
    requireAirlock(disposition(vault.policy_profile, entry.category) === 'T', 'irreversible_vault_entry');
    const markers = markerSequence(entry.token);
    const marker = markers[0];
    requireAirlock(markers.length === 1 && marker.token === entry.token && marker.id &&
      marker.category === entry.category && !identifiers.has(marker.id), INVALID_VAULT);
    safeVaultValue(entry.value, vault.policy_profile);
    identifiers.set(marker.id, entry);
  }
  return identifiers;
}

function mapMarkers(output, format, callback) {
  boundArtifact(output, LIMIT.artifact, RESTORE_BOUNDS);
  requireAirlock(size(canonicalJson(output)) <= LIMIT.artifact, RESTORE_BOUNDS);
  let total = 0;
  return walkFormat(format, output, (text, _context, mode) => {
    if (mode === 'numeric') return [];
    const markers = checkedMarkers(text);
    requireAirlock((total += markers.length) <= LIMIT.spans, RESTORE_BOUNDS);
    requireAirlock(mode !== 'structural' || !markers.length, 'malformed_airlock_token');
    return markers.flatMap(marker => {
      const value = callback(marker);
      return value === undefined ? [] : [{ start: marker.start, end: marker.end, value }];
    });
  }, RESTORE_BOUNDS);
}

function restorationFormat(output, vault) {
  return typeof output === 'string' && ['chat_messages', 'json_document'].includes(vault.format)
    ? 'plain_text' : vault.format;
}

function orderedOutput(output, vault, format, identifiers, replace) {
  const used = new Set();
  const order = [];
  const staged = mapMarkers(output, format, marker => {
    const { category, id } = marker;
    if (id === undefined) {
      requireAirlock(disposition(vault.policy_profile, category) === 'M', 'malformed_airlock_token');
      return undefined;
    }
    const entry = identifiers.get(id);
    requireAirlock(entry !== undefined, 'unknown_airlock_token');
    requireAirlock(category === entry.category, 'token_category_mismatch');
    requireAirlock(!used.has(id), 'duplicate_airlock_token');
    used.add(id);
    order.push(entry.index);
    return replace ? entry.value : undefined;
  });
  requireAirlock(order.length === identifiers.size, 'missing_airlock_token');
  requireAirlock(order.every((index, i) => index === i), 'airlock_token_order_mismatch');
  return staged;
}

export function checkIssuedOutput(output, vault) {
  return orderedOutput(output, vault, vault.format, checkVault(vault), false);
}

export function rehydrateAirlockOutput(llmOutput, rehydrationVault, expectedVaultDigest) {
  requireAirlock(digest(expectedVaultDigest), INVALID_VAULT);
  boundArtifact(rehydrationVault, LIMIT.artifact, RESTORE_BOUNDS);
  let encoded;
  try { encoded = canonicalJson(rehydrationVault); } catch { requireAirlock(false, INVALID_VAULT); }
  requireAirlock(size(encoded) <= LIMIT.artifact, RESTORE_BOUNDS);
  requireAirlock(sha256(encoded) === expectedVaultDigest, 'vault_digest_mismatch');
  // Parse the authenticated bytes into a private snapshot with no caller-owned references.
  const vault = JSON.parse(encoded);
  const format = restorationFormat(llmOutput, vault);
  const staged = orderedOutput(llmOutput, vault, format, checkVault(vault), true);
  requireAirlock(size(canonicalJson(staged)) <= LIMIT.restored, RESTORE_BOUNDS);
  walkFormat(format, staged, text => {
    for (const { id, category } of checkedMarkers(text)) {
      requireAirlock(id === undefined && disposition(vault.policy_profile, category) === 'M', 'malformed_airlock_token');
    }
    return [];
  }, RESTORE_BOUNDS, LIMIT.restored);
  return staged;
}
