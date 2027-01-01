import { parseCertificate } from './hardware-cert.mjs';
import { checkCrls } from './hardware-crl.mjs';
import { DerError } from './hardware-der.mjs';
import { pathConstraints, pathFor } from './hardware-path.mjs';
import { evidenceFor, purposeAllowed } from './hardware-profiles.mjs';
import { kind, schema } from './hardware-request.mjs';
import { eligibleRoots, matchesPinnedRoot } from './hardware-trust.mjs';
import { digest, validKey, verify } from './hardware-signatures.mjs';

export const refusalCodes = Object.freeze([
  'malformed_der', 'unsupported_algorithm', 'untrusted_root', 'constraints_violation', 'chain_signature_invalid',
  'cert_not_yet_valid', 'cert_expired', 'hardware_profile_mismatch', 'leaf_spki_mismatch', 'crl_invalid',
  'crl_signature_invalid', 'cert_revoked', 'crl_missing_or_stale',
]);
export const fixed = Object.freeze({ network_fetches_performed: false, keys_custodied: false, code_executed: false });

const boundary = 'Checks a certificate path at the supplied time under the stated trust source. Checks revocation only for covered certificates using supplied snapshots. Caller roots express caller trust. This does not establish device origin, quote validity, key possession, current revocation status or an acceptable hardware version.';
const qualifications = Object.freeze({
  intel_sgx_pck: ' The shared PCK certificate profile cannot distinguish an SGX environment from a TDX environment.',
  intel_tdx_pck: ' The shared PCK certificate profile cannot distinguish a TDX environment from an SGX environment.',
  amd_sev_snp_vcek: ' Reported security versions are values from the VCEK certificate.',
  tpm2_ek: ' The endorsement key is distinct from a quote signing key.',
  custom_hardware_root: ' This profile checks a general end-entity certificate path.',
});
export const honesty = profile => boundary + qualifications[profile];

function inspect(bytes) {
  try {
    const certificate = parseCertificate(bytes);
    certificate.fingerprint = digest(bytes);
    certificate.spkiFingerprint = digest(certificate.spki);
    return certificate;
  } catch (error) {
    if (error instanceof DerError) return null;
    throw error;
  }
}

export function evaluateHardwareChain(input, docSha256) {
  const { verify_id, hardware_profile, evaluated_at, trust_mode, require_crl, evaluatedMs } = input;
  const leaf = inspect(input.leaf);
  const initial = {
    kind, schema, doc_sha256: docSha256, verify_id, hardware_profile, evaluated_at, trust_mode, require_crl,
    verdict: 'refused', refusal_codes: [], chain_depth: 0, anchor_source: null, anchor_fingerprint_sha256: null,
    leaf_fingerprint_sha256: leaf?.fingerprint ?? digest(input.leaf),
    leaf_spki_sha256: leaf?.spkiFingerprint ?? null, leaf_spki_matched: null,
    chain_fingerprints: [], extracted_extensions: {},
    crl_checked: false, crl_coverage: 'none', crl_revoked_match: null,
    ...fixed, honesty_boundary: honesty(hardware_profile),
  };
  const refuse = code => ({ ...initial, refusal_codes: [code] });
  const intermediates = input.intermediates.map(inspect);
  const roots = eligibleRoots(input).map(({ bytes, source }) => {
    const certificate = inspect(bytes);
    return certificate && { ...certificate, source };
  });
  const certificates = [leaf, ...intermediates, ...roots];
  if (certificates.includes(null)) return refuse('malformed_der');
  let extracted;
  try {
    extracted = evidenceFor(leaf, hardware_profile);
  } catch (error) {
    if (error instanceof DerError) return refuse('malformed_der');
    throw error;
  }
  if (certificates.some(cert => !cert.signature || !validKey(cert.key))) return refuse('unsupported_algorithm');
  const eligible = roots.filter(root => root.source === 'caller_anchored_root' ||
    matchesPinnedRoot(hardware_profile, root.fingerprint, root.spkiFingerprint));
  const { path, code } = pathFor(leaf, intermediates, eligible);
  if (code) return refuse(code);
  if (!pathConstraints(path, hardware_profile)) return refuse('constraints_violation');
  for (const [index, cert] of path.entries()) {
    const issuer = path[index + 1] ?? cert;
    if (!verify(cert.signature, cert.tbs, issuer.key)) return refuse('chain_signature_invalid');
  }
  if (path.some(cert => evaluatedMs < cert.since)) return refuse('cert_not_yet_valid');
  if (path.some(cert => evaluatedMs > cert.until)) return refuse('cert_expired');
  if (extracted === null || !purposeAllowed(leaf.eku, hardware_profile)) return refuse('hardware_profile_mismatch');
  if (input.expected !== null) {
    initial.leaf_spki_matched = input.expected === leaf.spkiFingerprint;
    if (!initial.leaf_spki_matched) return refuse('leaf_spki_mismatch');
  }
  const { code: crlCode, ...revocation } = checkCrls(input.snapshots, path, evaluatedMs, require_crl, verify);
  Object.assign(initial, revocation);
  if (crlCode) return refuse(crlCode);
  const anchor = path.at(-1);
  return {
    ...initial, verdict: 'verified', chain_depth: path.length,
    anchor_source: anchor.source, anchor_fingerprint_sha256: anchor.fingerprint,
    chain_fingerprints: path.map(cert => cert.fingerprint), extracted_extensions: extracted,
  };
}
