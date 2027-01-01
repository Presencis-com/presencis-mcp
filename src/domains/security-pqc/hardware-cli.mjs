import { closeSync, lstatSync, readSync, realpathSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { isInside, openContained, readExactly } from './scan-files.mjs';
import { inputSchema, modes, parseHardwareRequest, profiles } from './hardware-request.mjs';

const { properties } = inputSchema;
const fileFields = {
  '--leaf': ['leaf_cert_pem', 'CERTIFICATE', 1, properties.leaf_cert_pem.maxLength],
  '--intermediates': ['intermediate_certs_pem', 'CERTIFICATE', 6, properties.intermediate_certs_pem.items.maxLength],
  '--anchors': ['trust_anchors_pem', 'CERTIFICATE', 4, properties.trust_anchors_pem.items.maxLength],
  '--crl': ['crl_snapshots_pem', 'X509 CRL', 4, properties.crl_snapshots_pem.items.maxLength],
};
const values = {
  '--profile': 'hardware_profile',
  '--trust-mode': 'trust_mode',
  '--require-crl': 'require_crl',
  '--expected-leaf-spki-sha256': 'expected_leaf_spki_sha256',
};
const invalid = () => { throw new Error('Invalid hardware chain flags or evidence file.'); };

function rejectLinks(root, file) {
  for (let current = file; current !== root; current = dirname(current)) {
    if (lstatSync(current).isSymbolicLink()) invalid();
  }
}

function readEvidence(root, filename, maxBytes) {
  const file = resolve(root, filename);
  if (file === root || !isInside(root, file)) invalid();
  // Check the original spelling too, before path resolution can remove a link followed by a parent segment.
  if (filename.split(/[\\/]/u).includes('..')) invalid();
  rejectLinks(root, file);
  const { fd, size } = openContained(root, file);
  try {
    rejectLinks(root, file);
    if (size === 0 || size > maxBytes) invalid();
    const content = readExactly(fd, size);
    if (readSync(fd, Buffer.alloc(1), 0, 1, size) !== 0 || content.some(byte => byte > 127)) invalid();
    return content.toString('ascii');
  } finally {
    closeSync(fd);
  }
}

function blocks(text, label, count, limit) {
  const header = '-----BEGIN ' + label + '-----';
  const footer = '-----END ' + label + '-----';
  const result = [];
  let start = 0;
  while (start < text.length) {
    if (result.length === count || !text.startsWith(header, start)) invalid();
    const boundary = text.indexOf(footer, start + header.length);
    if (boundary < 0) invalid();
    let end = boundary + footer.length;
    if (text.startsWith('\r\n', end)) end += 2;
    else if (text.startsWith('\n', end)) end += 1;
    else if (end !== text.length) invalid();
    if (end - start > limit) invalid();
    result.push(text.slice(start, end));
    start = end;
  }
  return result;
}

function applyFlags(document, flags) {
  const expanded = { ...document };
  for (const [flag, value] of Object.entries(flags)) {
    const spec = fileFields[flag];
    const field = spec?.[0] ?? values[flag];
    if (!field || Object.hasOwn(document, field)) invalid();
    if (spec) {
      const [, label, count, limit] = spec;
      const evidence = blocks(readEvidence(realpathSync(process.cwd()), value, count * limit), label, count, limit);
      expanded[field] = flag === '--leaf' ? evidence[0] : evidence;
    } else {
      expanded[field] = value;
    }
  }
  parseHardwareRequest(expanded);
  return expanded;
}

export const hardwareCli = {
  help: 'Check a hardware certificate path. The CLI sends the selected public certificates and CRLs to the verification API.',
  flags: [
    { name: '--leaf', type: 'string', description: 'Read one public leaf certificate from a PEM file.' },
    { name: '--intermediates', type: 'string', description: 'Read up to six public intermediate certificates from a PEM bundle.' },
    { name: '--anchors', type: 'string', description: 'Read up to four public caller trust anchors from a PEM bundle.' },
    { name: '--crl', type: 'string', description: 'Read up to four public CRL snapshots from a PEM bundle.' },
    { name: '--profile', type: 'enum', values: [...profiles], description: 'Select the certificate profile.' },
    { name: '--trust-mode', type: 'enum', values: [...modes], description: 'Select eligible trust sources.' },
    { name: '--require-crl', type: 'boolean', description: 'Require fresh CRL coverage for every non-root certificate.' },
    { name: '--expected-leaf-spki-sha256', type: 'string', description: 'Require the given lowercase SHA-256 public key digest.' },
  ],
  applyFlags,
};
