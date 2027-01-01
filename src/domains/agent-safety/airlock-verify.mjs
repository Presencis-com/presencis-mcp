import {
  ABSENT, CATEGORIES, ISSUED, KIND, LIMIT, PROFILES, SCHEMA, closed, count, digest, disposition, gradeHolds,
  requireAirlock, restrictedTenantText, size, totalsFor, verdictFor,
} from './airlock-contract.mjs';
import { tenantHasSensitiveData } from './airlock-detect.mjs';
import { analyzeAirlock, renderAirlock } from './airlock-engine.mjs';
import { walkFormat } from './airlock-formats.mjs';
import { canonicalJson } from './airlock-json.mjs';
import { boundArtifact, localPrimitives } from './airlock-local.mjs';
import { checkedMarkers } from './airlock-normalize.mjs';
import { checkVault } from './airlock-rehydrate.mjs';
import { prohibitedText } from './policy-solve-names.mjs';

const required = [
  'kind', 'schema', 'doc_sha256', 'airlock_output_sha256', 'policy_profile', 'egress_verdict',
  'category_counts', 'covert_channels_removed', 'raw_pii_in_receipt', 'secrets_custodied',
  'honesty_boundary', 'observed_at', 'attestation_tier', 'production_audit_eligible',
  'key_id', 'receipt_sha256', 'signatures',
];
const optional = ['tenant_id', 'airlock_vault_sha256'];

function tenantSafe(tenant) {
  return !prohibitedText(tenant) && !restrictedTenantText.test(tenant) && !tenantHasSensitiveData(tenant);
}

export function integersHold(receipt) {
  const counts = receipt.category_counts;
  return closed(counts, CATEGORIES) && CATEGORIES.every(category => count(counts[category], LIMIT.spans)) &&
    Object.values(counts).reduce((sum, n) => sum + n, 0) <= LIMIT.spans &&
    count(receipt.covert_channels_removed, LIMIT.covert);
}

export const outputDue = receipt => receipt.egress_verdict !== 'egress_blocked';

export function vaultDue(receipt) {
  return receipt.honesty_boundary === ISSUED && receipt.egress_verdict === 'egress_redacted' &&
    integersHold(receipt) && PROFILES.includes(receipt.policy_profile) &&
    totalsFor(receipt.policy_profile, receipt.category_counts).T > 0;
}

export function receiptHolds(receipt) {
  if (!closed(receipt, required, optional) || receipt.kind !== KIND || receipt.schema !== SCHEMA ||
      !digest(receipt.doc_sha256) || !digest(receipt.key_id) || !digest(receipt.receipt_sha256) ||
      !PROFILES.includes(receipt.policy_profile) || !integersHold(receipt) ||
      receipt.raw_pii_in_receipt !== false || receipt.secrets_custodied !== false) return false;
  const totals = totalsFor(receipt.policy_profile, receipt.category_counts);
  if (receipt.egress_verdict !== verdictFor(totals, receipt.covert_channels_removed) ||
      (outputDue(receipt) ? !digest(receipt.airlock_output_sha256) : receipt.airlock_output_sha256 !== null)) return false;
  // The shared check authenticates the timestamp and the two signature encodings.
  if (!gradeHolds(receipt, tenantSafe)) return false;
  return receipt.honesty_boundary === ISSUED
    ? vaultDue(receipt) && digest(receipt.airlock_vault_sha256)
    : receipt.honesty_boundary === ABSENT && !Object.hasOwn(receipt, 'airlock_vault_sha256');
}

export function artifactRequested(document) {
  if (document?.include_vault !== true) return false;
  try { return analyzeAirlock(document, canonicalJson, true).issue; } catch { return false; }
}

const mismatch = 'The signed airlock result disagrees with the submitted document.';
export function bindAirlock(document, body, { canonicalize, sha256Hex, maxBodyBytes }) {
  requireAirlock(document.consent_to_remote === true, 'airlock_consent_required');
  return receipt => {
    if (size(body) > maxBodyBytes) return mismatch;
    try {
      const analysis = analyzeAirlock(document, canonicalize, true);
      if (receipt.doc_sha256 !== sha256Hex(body) || receipt.policy_profile !== analysis.profile ||
          receipt.egress_verdict !== analysis.verdict || receipt.covert_channels_removed !== analysis.covertCount ||
          receipt.honesty_boundary !== (analysis.issue ? ISSUED : ABSENT) ||
          !closed(receipt.category_counts, CATEGORIES) ||
          CATEGORIES.some(category => receipt.category_counts[category] !== analysis.counts[category])) return mismatch;
      // A clean result has no token randomness. An ephemeral token result has no replay key.
      if (document.vault_key_hex !== undefined || analysis.pending.length === 0 || analysis.verdict === 'egress_blocked') {
        const expected = renderAirlock(analysis, document.vault_key_hex,
          { ...localPrimitives, canonicalize, hash: sha256Hex }).body;
        if (expected.airlock_output_sha256 !== receipt.airlock_output_sha256 ||
            expected.airlock_vault_sha256 !== receipt.airlock_vault_sha256) return mismatch;
      }
      return null;
    } catch { return mismatch; }
  };
}

export function outputMatches(receipt, { airlock_output: output }, { canonicalize, sha256Hex }) {
  try {
    boundArtifact(output, LIMIT.artifact, 'invalid_airlock_output');
    const encoded = canonicalize(output);
    if (size(encoded) > LIMIT.artifact || sha256Hex(encoded) !== receipt.airlock_output_sha256) return false;
    const inspect = format => {
      const identifiers = new Set();
      const counts = Object.fromEntries(CATEGORIES.map(category => [category, 0]));
      walkFormat(format, output, (text, _context, mode) => {
        for (const { id, category } of checkedMarkers(text)) {
          const modeFor = disposition(receipt.policy_profile, category);
          if (mode || (id === undefined ? modeFor !== 'M' : modeFor !== 'T') ||
              (id !== undefined && identifiers.has(id))) throw new Error('Invalid airlock marker.');
          if (id !== undefined) identifiers.add(id);
          counts[category]++;
        }
        return [];
      });
      return CATEGORIES.every(category => counts[category] === receipt.category_counts[category]);
    };
    // A receipt without the original document carries no format. Chat is an
    // additional interpretation for arrays with embedded function arguments.
    if (typeof output === 'string') {
      try {
        if (inspect('plain_text')) return true;
      } catch { /* CSV marker checks stop at cell boundaries. */ }
      return inspect('csv_table');
    }
    const mayBeChat = Array.isArray(output) && output.length <= LIMIT.messages;
    try {
      if (inspect('json_document')) return true;
    } catch (error) {
      if (!mayBeChat) throw error;
    }
    return mayBeChat && inspect('chat_messages');
  } catch { return false; }
}

export function vaultMatches(receipt, { airlock_vault: vault }, { canonicalize, sha256Hex }) {
  try {
    boundArtifact(vault, LIMIT.artifact, 'invalid_airlock_vault');
    const encoded = canonicalize(vault);
    if (size(encoded) > LIMIT.artifact || sha256Hex(encoded) !== receipt.airlock_vault_sha256 ||
        vault?.doc_sha256 !== receipt.doc_sha256 || vault.airlock_output_sha256 !== receipt.airlock_output_sha256 ||
        vault.policy_profile !== receipt.policy_profile) return false;
    const entries = checkVault(vault);
    const categories = Object.fromEntries(CATEGORIES.map(category => [category, 0]));
    for (const entry of entries.values()) categories[entry.category]++;
    return CATEGORIES.every(category => categories[category] === (disposition(receipt.policy_profile, category) === 'T'
      ? receipt.category_counts[category] : 0));
  } catch { return false; }
}
