// Vendor pins require verified provenance and both DER and SPKI fingerprints.
const empty = Object.freeze([]);
const pins = Object.freeze({ intel_sgx_pck: empty, intel_tdx_pck: empty, amd_sev_snp_vcek: empty, tpm2_ek: empty });

const profilePins = profile => pins[profile] ?? empty;
export const hasPinnedRoots = profile => profilePins(profile).length > 0;

export function eligibleRoots({ hardware_profile, trust_mode, anchors }) {
  const caller = anchors.map(bytes => ({ bytes, source: 'caller_anchored_root' }));
  if (trust_mode === 'caller_anchors_only') return caller;
  const vendor = profilePins(hardware_profile).map(pin => ({
    bytes: Uint8Array.from(pin.bytes), source: 'pinned_vendor_root',
  }));
  return [...vendor, ...caller];
}

export function matchesPinnedRoot(profile, fingerprint, publicKeyFingerprint) {
  return profilePins(profile).some(pin => pin.fingerprint === fingerprint &&
    (publicKeyFingerprint === undefined || pin.publicKeyFingerprint === publicKeyFingerprint));
}
