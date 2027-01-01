import { equalBytes, hex } from './hardware-der.mjs';
import { authorityMatches, hasUnsupportedConstraint, ku } from './hardware-cert.mjs';
import { profileExtensions, purposeAllowed } from './hardware-profiles.mjs';

const untrusted = 'untrusted_root';
const violation = 'constraints_violation';
const selfIssued = certificate => equalBytes(certificate.issuer.raw, certificate.subject.raw);

export function pathFor(leaf, intermediates, roots) {
  const subjects = new Map();
  const fingerprints = new Map([[leaf.fingerprint, leaf]]);
  for (const cert of [...intermediates, ...roots]) {
    const prior = fingerprints.get(cert.fingerprint);
    if (prior) {
      // A root explicitly admitted by both sources has vendor provenance. Repetition within a source is a refusal.
      if (prior.source === 'pinned_vendor_root' && cert.source === 'caller_anchored_root' && !prior.alsoCaller) {
        prior.alsoCaller = true;
        continue;
      }
      return { code: violation };
    }
    fingerprints.set(cert.fingerprint, cert);
    const subject = hex(cert.subject.raw);
    if (!subjects.has(subject)) subjects.set(subject, []);
    subjects.get(subject).push(cert);
  }
  const path = [leaf], keys = new Set([leaf.spkiFingerprint]);
  let parent = leaf;
  while (!parent.source) {
    const candidates = subjects.get(hex(parent.issuer.raw)) ?? [];
    if (candidates.length === 0) {
      const cyclesToLeaf = parent !== leaf && equalBytes(parent.issuer.raw, leaf.subject.raw);
      return { code: cyclesToLeaf ? violation : untrusted };
    }
    const matching = candidates.filter(candidate => authorityMatches(parent.aki, candidate));
    if (matching.length !== 1) return { code: violation };
    const next = matching[0];
    if (keys.has(next.spkiFingerprint) || path.length === 8) {
      const stranded = next === parent && selfIssued(next) && !next.source;
      return { code: stranded ? untrusted : violation };
    }
    keys.add(next.spkiFingerprint);
    path.push(next);
    parent = next;
  }
  if (path.length !== intermediates.length + 2 || !selfIssued(parent) || !authorityMatches(parent.aki, parent)) {
    return { code: violation };
  }
  return { path };
}

export function pathConstraints(path, profile) {
  const [leaf, ...issuers] = path;
  if ((!leaf.v3 && profile !== 'custom_hardware_root') || leaf.basic?.ca ||
      (leaf.usage & (ku.keyCertSign | ku.crlSign)) ||
      hasUnsupportedConstraint(leaf, profileExtensions(profile))) return false;
  let subordinateCas = 0n;
  for (const issuer of issuers) {
    if (!issuer.v3 || !issuer.basic?.ca || !issuer.basic.critical ||
        (issuer.usage !== null && !(issuer.usage & ku.keyCertSign)) ||
        (issuer.basic.pathLen !== null && subordinateCas > issuer.basic.pathLen) ||
        hasUnsupportedConstraint(issuer) || !purposeAllowed(issuer.eku, profile)) return false;
    if (!selfIssued(issuer)) subordinateCas++;
  }
  return true;
}
