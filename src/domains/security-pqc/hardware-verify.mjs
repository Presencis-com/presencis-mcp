import { kind, schema, isDigest, isIdentifier, isInstant, modeAllowed, parseHardwareRequest, profiles, record } from './hardware-request.mjs';
import { evaluateHardwareChain, fixed, honesty, refusalCodes } from './hardware-result.mjs';
import { amdFields, anchorSources, coverages, grades, intelFields, receiptProperties, signedProperties } from './hardware-schema.mjs';
import { hasPinnedRoots, matchesPinnedRoot } from './hardware-trust.mjs';

const required = Object.keys(receiptProperties);
const allowed = new Set([...required, ...Object.keys(signedProperties)]);
const refusal = 'The signed hardware chain evidence disagrees with the submitted request.';
const inRange = (value, min, max) => Number.isSafeInteger(value) && !Object.is(value, -0) && value >= min && value <= max;
const exactHex = (value, width) => typeof value === 'string' && value.length === width && !/[^a-f0-9]/u.test(value);

export function bindHardwareChain(document, canonicalBody, { canonicalize, sha256Hex, maxBodyBytes = 524288 }) {
  // Replay a private snapshot.
  let expected;
  try {
    if (typeof canonicalBody === 'string' && Buffer.byteLength(canonicalBody) <= Math.min(maxBodyBytes, 524288) &&
        canonicalize(document) === canonicalBody) {
      const decoded = JSON.parse(canonicalBody);
      expected = evaluateHardwareChain(parseHardwareRequest(decoded), sha256Hex(canonicalBody));
    }
  } catch {
  }
  return receipt => {
    try {
      if (expected && record(receipt) && required.every(key => Object.hasOwn(receipt, key) &&
          canonicalize(receipt[key]) === canonicalize(expected[key]))) return null;
    } catch {
    }
    return refusal;
  };
}

function holdsTcbIntegers(extensions) {
  if (!record(extensions)) return false;
  if (Object.hasOwn(extensions, 'component_svns') && (!Array.isArray(extensions.component_svns) ||
      extensions.component_svns.length !== 16 ||
      !Array.from(extensions.component_svns).every(value => inRange(value, 0, 255)))) return false;
  const bounds = { pce_svn: 65535, sgx_type: 1, ...Object.fromEntries(Object.keys(amdFields).map(key => [key, 255])) };
  return Object.entries(bounds).every(([key, max]) => !Object.hasOwn(extensions, key) || inRange(extensions[key], 0, max));
}

export function validHardwareIntegers(receipt) {
  return record(receipt) && (inRange(receipt.chain_depth, 0, 0) || inRange(receipt.chain_depth, 2, 8)) &&
    holdsTcbIntegers(receipt.extracted_extensions);
}

function profileFieldsHold(profile, evidence) {
  const fields = Object.keys(evidence);
  if (profile === 'intel_sgx_pck' || profile === 'intel_tdx_pck') {
    return fields.every(key => Object.hasOwn(intelFields, key)) && Array.isArray(evidence.component_svns) &&
      Object.hasOwn(evidence, 'pce_svn') && exactHex(evidence.cpu_svn, 32) &&
      (!Object.hasOwn(evidence, 'pce_id') || exactHex(evidence.pce_id, 4)) &&
      (!Object.hasOwn(evidence, 'fmspc') || exactHex(evidence.fmspc, 12));
  }
  if (profile === 'amd_sev_snp_vcek') {
    return fields.length === 4 && Object.keys(amdFields).every(key => Object.hasOwn(evidence, key));
  }
  return fields.length === 0;
}

function coverageHolds(receipt) {
  const { crl_coverage: coverage, crl_checked: checked, crl_revoked_match: revoked } = receipt;
  return coverages.includes(coverage) && checked === (coverage !== 'none') &&
    (checked ? typeof revoked === 'boolean' : revoked === null);
}

function verifiedHolds(r) {
  const { anchor_source: source, trust_mode: mode, chain_depth: depth, chain_fingerprints: path } = r;
  return r.refusal_codes.length === 0 && depth >= 2 && depth === path.length &&
    Array.from(path).every(isDigest) && new Set(path).size === path.length &&
    path[0] === r.leaf_fingerprint_sha256 && path.at(-1) === r.anchor_fingerprint_sha256 &&
    anchorSources.includes(source) && (source === 'pinned_vendor_root' ?
      mode !== 'caller_anchors_only' && matchesPinnedRoot(r.hardware_profile, r.anchor_fingerprint_sha256) :
      mode !== 'pinned_vendor_only') &&
    r.leaf_spki_sha256 !== null && r.leaf_spki_matched !== false && r.crl_revoked_match !== true &&
    (!r.require_crl || r.crl_coverage === 'complete') &&
    (r.crl_coverage !== 'complete' || depth <= 5) && (r.crl_coverage !== 'partial' || depth >= 3) &&
    profileFieldsHold(r.hardware_profile, r.extracted_extensions);
}

const crlCodes = new Set(['crl_invalid', 'crl_signature_invalid', 'cert_revoked', 'crl_missing_or_stale']);

function refusedHolds(r) {
  const code = r.refusal_codes[0];
  const stage = refusalCodes.indexOf(code);
  if (r.refusal_codes.length !== 1 || stage === -1 || r.chain_depth !== 0 ||
      r.chain_fingerprints.length !== 0 || r.anchor_source !== null || r.anchor_fingerprint_sha256 !== null ||
      Object.keys(r.extracted_extensions).length !== 0 || (r.leaf_spki_sha256 === null && code !== 'malformed_der')) return false;
  if (r.trust_mode === 'pinned_vendor_only' && !hasPinnedRoots(r.hardware_profile) &&
      stage >= refusalCodes.indexOf('chain_signature_invalid')) return false;
  if (!crlCodes.has(code)) {
    return r.crl_coverage === 'none' && r.leaf_spki_matched === (code === 'leaf_spki_mismatch' ? false : null);
  }
  if (r.leaf_spki_matched === false) return false;
  if (code === 'cert_revoked') return r.crl_revoked_match === true;
  if (code === 'crl_missing_or_stale') return r.crl_coverage !== 'complete' && r.crl_revoked_match !== true;
  return code !== 'crl_signature_invalid' || r.crl_coverage !== 'complete';
}

export function validHardwareReceipt(r) {
  if (!validHardwareIntegers(r) || !required.every(key => Object.hasOwn(r, key)) ||
      !Object.keys(r).every(key => allowed.has(key)) || r.kind !== kind || r.schema !== schema ||
      !isDigest(r.doc_sha256) || !isIdentifier(r.verify_id) || !profiles.includes(r.hardware_profile) ||
      !isInstant(r.evaluated_at) || !isInstant(r.observed_at) ||
      (Object.hasOwn(r, 'tenant_id') && (typeof r.tenant_id !== 'string' || r.tenant_id.length === 0)) || !modeAllowed(r.hardware_profile, r.trust_mode) || typeof r.require_crl !== 'boolean' ||
      !isDigest(r.leaf_fingerprint_sha256) || !(r.leaf_spki_sha256 === null || isDigest(r.leaf_spki_sha256)) ||
      !(r.leaf_spki_matched === null || typeof r.leaf_spki_matched === 'boolean') ||
      !Array.isArray(r.refusal_codes) || !Array.isArray(r.chain_fingerprints) ||
      !coverageHolds(r) || !Object.keys(fixed).every(key => r[key] === false) ||
      r.honesty_boundary !== honesty(r.hardware_profile)) return false;
  if (r.verdict === 'verified') return verifiedHolds(r);
  return r.verdict === 'refused' && refusedHolds(r);
}

export const hardwareVerifier = Object.freeze({
  graded: true,
  alwaysFalse: Object.freeze(Object.keys(fixed)),
  invariants: Object.freeze([{ description: 'the hardware path, trust source and revocation findings agree', holds: validHardwareReceipt }]),
  integers: Object.freeze([{ description: 'depth and security versions are whole numbers in range', holds: validHardwareIntegers }]),
  artifacts: Object.freeze([]),
});

export const maxResponseBytes = 65536;
const maxRequestBytes = 524288;
const exactTokens = {
  onNumber({ rawToken, value }) {
    if (!inRange(value, -Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER) || !/^-?(?:0|[1-9][0-9]*)$/u.test(rawToken)) {
      throw new SyntaxError('invalid_exact_integer');
    }
  },
};

function checkedJson(raw, limit, parse, options = exactTokens) {
  if (typeof raw !== 'string' || Buffer.byteLength(raw) > limit) throw new SyntaxError('invalid_json');
  return parse(raw, options);
}

function refusalResult(code, reason, checked = false, checks) {
  return { ok: false, code, reason, request_binding_checked: checked, ...(checks && { checks }) };
}

export async function verifyHardwareChainOffline(rawResponse, trustedKeys, helpers, { rawRequest, receiptOnly = false } = {}) {
  const { parseJsonStrict, canonicalize, verifyApiReceipt, verifySavedArtifacts } = helpers;
  let saved, receipt, receiptText = rawResponse;
  try {
    saved = checkedJson(rawResponse, maxResponseBytes, parseJsonStrict, {
      onMember({ depth, field, start, end }) {
        if (depth === 1 && field === 'receipt') receiptText = rawResponse.slice(start, end);
      },
    });
    if (!record(saved)) throw new SyntaxError();
    receipt = Object.hasOwn(saved, 'receipt') ? saved.receipt : receiptOnly ? saved : null;
    if (!record(receipt)) throw new SyntaxError();
    if (receipt === saved) saved = { receipt };
  } catch {
    return refusalResult('invalid_json_receipt', 'The saved hardware receipt JSON is invalid.');
  }
  const authenticated = await verifyApiReceipt(receipt, trustedKeys,
    { expectedKeyId: Object.hasOwn(saved, 'key_id') ? (saved.key_id ?? '') : null });
  if (!authenticated.ok) {
    const { code, reason, checks } = authenticated;
    return refusalResult(code, reason, false, checks);
  }
  const { checks } = authenticated;
  const { attestation_tier: tier, production_audit_eligible: audit } = receipt;
  if (!grades.includes(tier) || audit !== (tier === 'licensed_tier1')) {
    return refusalResult('receipt_grade_contradiction', 'The signed receipt grade is missing or inconsistent.', false, checks);
  }
  let binding = null;
  if (rawRequest !== undefined) {
    try {
      const document = checkedJson(rawRequest, maxRequestBytes, parseJsonStrict);
      parseHardwareRequest(document);
      binding = { refusalFor: bindHardwareChain(document, canonicalize(document), helpers) };
    } catch {
      return refusalResult('invalid_argument', 'The saved hardware request JSON is invalid.', false, checks);
    }
    if (binding.refusalFor(receipt) !== null) return refusalResult('receipt_binding_mismatch', refusal, true, checks);
  }
  try {
    parseJsonStrict(receiptText, exactTokens);
  } catch {
    return refusalResult('receipt_invariant_violated', 'The signed hardware evidence contains a non-exact number.', binding !== null, checks);
  }
  if (!validHardwareReceipt(receipt)) {
    return refusalResult('receipt_invariant_violated', 'The signed hardware evidence fails its receipt rules.', binding !== null, checks);
  }
  const savedFields = ['receipt', 'key_id', 'ok', 'signed', 'http_status', 'offline_verification', 'artifact_verification'];
  if (!receiptOnly && Object.keys(saved).some(field => !savedFields.includes(field))) {
    return refusalResult('unexpected_side_artifact', 'The hardware response carries an undeclared side artifact.', binding !== null, checks);
  }
  return verifySavedArtifacts(authenticated, receipt, saved, { receiptOnly, binding });
}
