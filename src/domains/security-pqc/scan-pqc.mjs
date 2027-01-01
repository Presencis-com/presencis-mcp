import { Buffer } from 'node:buffer';
import {
  closeSync, fstatSync, lstatSync, opendirSync, realpathSync,
} from 'node:fs';
import path from 'node:path';
import { checkedDirectory, fileIdentity, isInside, openContained, preflightOutputs, readExactly } from './scan-files.mjs';
import {
  algorithms, canonicalAlgorithm, maxInputBytes, planMigration, profiles, sourceReference, unassessedHost,
} from './pqc-migrate.mjs';

const MAX_FILES = 10000;
const MAX_DIRS = 10000;
const MAX_DEPTH = 64;
const MAX_FILE_BYTES = 1048576;
const MAX_BYTES = 67108864;
const MAX_PEM = 64;
const MAX_DER_DEPTH = 32;
const MAX_DER_NODES = 4096;
const MAX_ASSETS = 64;
const MAX_USAGE = 10000;
const MAX_FINDINGS = 2048;
const MAX_ENTRIES = MAX_FILES + MAX_DIRS;
const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const manifests = new Set(['package.json', 'Cargo.toml', 'go.mod', 'pyproject.toml', 'requirements.txt']);
const namedConfigs = new Set(['.mcp.json', 'mcp.json', 'claude_desktop_config.json']);
const ignoredDirs = new Set(['.git', 'node_modules', '.venv', '__pycache__']);
const decoder = new TextDecoder('utf-8', { fatal: true });
const own = Object.hasOwn;

const flag = (name, type, description, extra = {}) => Object.freeze({ name: '--' + name, type, description, ...extra });
export const scanFlags = Object.freeze([
  flag('offline', 'boolean', 'Generate unsigned artifacts locally, with no network access.'),
  flag('out', 'string', 'Write the local report or verified response to this file.'),
  flag('policy', 'enum', 'Migration planning profile.', { values: profiles }),
  flag('shelf-life-years', 'integer', 'Years the data must remain confidential.', { minimum: 0, maximum: 100 }),
  flag('max-files', 'integer', 'Maximum number of files to inspect.', { minimum: 1, maximum: MAX_FILES }),
  flag('format', 'enum', 'Choose the report format.', { values: Object.freeze(['json', 'text']) }),
  flag('force', 'boolean', 'Replace existing output files outside the inspected inventory.'),
  flag('ci', 'boolean', 'Use machine-readable output in an automated job.'),
  flag('assessment-year', 'integer', 'Planning baseline year.', { minimum: 2025, maximum: 2040 }),
  flag('quantum-horizon-years', 'integer', 'Years to the assumed quantum planning horizon.', { minimum: 1, maximum: 50 }),
  flag('migration-years', 'integer', 'Estimated years to complete migration.', { minimum: 0, maximum: 30 }),
  flag('prefer-hybrid', 'boolean', 'Prefer a compatible hybrid key-establishment group.'),
  flag('no-prefer-hybrid', 'boolean', 'Prefer standalone key encapsulation.'),
  flag('cbom-out', 'string', 'Write the CycloneDX artifact to this file.'),
  flag('plan-out', 'string', 'Write the remediation plan to this file.'),
]);

export const scanUsage = '[directory] [--offline] [--policy PROFILE] [--shelf-life-years N] [--max-files N] ' +
  '[--format json|text] [--out FILE] [--force] [--ci] [--assessment-year N] [--quantum-horizon-years N] ' +
  '[--migration-years N] [--prefer-hybrid | --no-prefer-hybrid] [--cbom-out FILE] [--plan-out FILE]';

class ScanRefusal extends Error {
  constructor(code) {
    super(code);
    this.code = code;
  }
}
const insist = (condition, code = 'malformed_certificate') => {
  if (!condition) throw new ScanRefusal(code);
};
const supported = condition => insist(condition, 'unrecognized_cert_oid');

function readOptions(args) {
  const result = Object.create(null), places = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i], rule = scanFlags.find(entry => entry.name === arg);
    if (!rule) {
      insist(!arg.startsWith('-') && !arg.includes('\0'), 'invalid_options');
      places.push(arg);
      continue;
    }
    insist(!own(result, arg), 'invalid_options');
    let value = rule.type === 'boolean' ? true : args[++i];
    if (rule.type !== 'boolean') insist(typeof value === 'string' && value !== '' && !value.startsWith('-') &&
      !value.includes('\0'), 'invalid_options');
    if (rule.type === 'integer') {
      insist(/^(?:0|[1-9][0-9]*)$/.exec(value)?.[0] === value, 'invalid_options');
      value = Number(value);
      insist(Number.isSafeInteger(value) && value >= rule.minimum && value <= rule.maximum, 'invalid_options');
    }
    if (rule.type === 'enum') insist(rule.values.includes(value), 'invalid_options');
    result[arg] = value;
  }
  insist(places.length <= 1 && !(result['--prefer-hybrid'] && result['--no-prefer-hybrid']) &&
    !(result['--ci'] && result['--format'] === 'text'), 'invalid_options');
  return { options: result, directory: places[0] ?? '.' };
}

function parseDer(bytes, budget = { left: MAX_DER_NODES }, startDepth = 0) {
  function parse(start, limit, depth) {
    insist(depth <= MAX_DER_DEPTH, 'der_depth_limit_reached');
    insist(--budget.left >= 0, 'der_element_limit_reached');
    insist(start + 2 <= limit);
    const tag = bytes[start];
    insist((tag & 31) !== 31 && (tag >>> 6 === 0 || tag >>> 6 === 2));
    const constructed = Boolean(tag & 32);
    if ((tag & 192) === 0) {
      insist(constructed ? tag === 48 || tag === 49 :
        [1, 2, 3, 4, 5, 6, 12, 18, 19, 20, 22, 23, 24, 26, 27, 28, 30].includes(tag));
    }

    let cursor = start + 1, length = bytes[cursor++];
    if (length >= 128) {
      const count = length - 128;
      insist(count >= 1 && count <= 4 && cursor + count <= limit && bytes[cursor] !== 0);
      length = 0;
      for (let i = 0; i < count; i++) length = 256 * length + bytes[cursor++];
      insist(length >= 128);
    }
    const end = cursor + length;
    insist(end <= limit);
    const data = bytes.subarray(cursor, end), children = [];
    if (constructed) {
      while (cursor < end) {
        const child = parse(cursor, end, depth + 1);
        children.push(child);
        cursor = child.end;
      }
      if (tag === 49) insist(children.every((child, i) => i === 0 || Buffer.compare(children[i - 1].raw, child.raw) <= 0));
    } else if (tag === 1) insist(length === 1 && [0, 255].includes(data[0]));
    else if (tag === 2) insist(length > 0 && !(length > 1 &&
      ((data[0] === 0 && data[1] < 128) || (data[0] === 255 && data[1] >= 128))));
    else if (tag === 3) bitString(data);
    else if (tag === 5) insist(length === 0);
    return { tag, raw: bytes.subarray(start, end), data, children, end, oid: tag === 6 ? objectIdentifier(data) : null };
  }
  const node = parse(0, bytes.length, startDepth);
  insist(node.end === bytes.length);
  return node;
}

function objectIdentifier(bytes) {
  insist(bytes.length > 0);
  const arcs = [];
  let arc = 0n, width = 0;
  for (const byte of bytes) {
    insist((width > 0 || byte !== 128) && ++width <= 16 && arcs.length < 64);
    arc = (arc << 7n) | BigInt(byte & 127);
    if (byte < 128) {
      arcs.push(arc);
      arc = 0n;
      width = 0;
    }
  }
  insist(width === 0);
  const first = arcs.shift(), lead = first < 40n ? 0n : first < 80n ? 1n : 2n;
  return [lead, first - 40n * lead, ...arcs].join('.');
}

function bitString(data) {
  insist(data.length >= 1 && data[0] <= 7 && (data.length > 1 || data[0] === 0) &&
    (data.at(-1) & ((1 << data[0]) - 1)) === 0);
  return data.subarray(1);
}

function sequence(node, minimum, maximum = minimum) {
  insist(node?.tag === 48 && node.children.length >= minimum && node.children.length <= maximum);
  return node.children;
}

function positiveInteger(node) {
  insist(node?.tag === 2 && node.data[0] < 128);
  const value = node.data[0] === 0 ? node.data.subarray(1) : node.data;
  insist(value.length > 0);
  return value;
}

function sizeOf(node) {
  const value = positiveInteger(node);
  return (value.length - 1) * 8 + (32 - Math.clz32(value[0]));
}

function algorithmIdentifier(node) {
  const [name, parameters = null] = sequence(node, 1, 2);
  insist(name.tag === 6);
  return { oid: name.oid, parameters };
}

const rsa = '1.2.840.113549.1.1.';
const nist = '2.16.840.1.101.3.4.';
const rsaOid = rsa + '1', pssOid = rsa + '10', ecOid = '1.2.840.10045.2.1', dsaOid = '1.2.840.10040.4.1';
const curves = new Map([['1.2.840.10045.3.1.7', 256], ['1.3.132.0.34', 384], ['1.3.132.0.35', 521]]);
const publicKeys = new Map([
  ['1.3.101.110', ['X25519', 'kex', 32]], ['1.3.101.111', ['X448', 'kex', 56]],
  ['1.3.101.112', ['Ed25519', 'signature', 32]], ['1.3.101.113', ['Ed448', 'signature', 57]],
  [nist + '3.17', ['ML-DSA-44', 'signature', 1312]], [nist + '3.18', ['ML-DSA-65', 'signature', 1952]],
  [nist + '3.19', ['ML-DSA-87', 'signature', 2592]],
  [nist + '4.1', ['ML-KEM-512', 'kex', 800]], [nist + '4.2', ['ML-KEM-768', 'kex', 1184]],
  [nist + '4.3', ['ML-KEM-1024', 'kex', 1568]],
]);
const digestOids = new Map([
  ['1.3.14.3.2.26', 'SHA-1'], [nist + '2.4', 'SHA-224'], [nist + '2.1', 'SHA-256'],
  [nist + '2.2', 'SHA-384'], [nist + '2.3', 'SHA-512'],
]);
const rsaSignatures = new Map([[4, 'MD5'], [5, 'SHA-1'], [14, 'SHA-224'], [11, 'SHA-256'], [12, 'SHA-384'], [13, 'SHA-512']]
  .map(([number, name]) => [rsa + number, name]));
const otherSignatures = new Map([
  ['1.2.840.10040.4.3', 'SHA-1'], ['1.2.840.10045.4.1', 'SHA-1'],
  ...['SHA-224', 'SHA-256', 'SHA-384', 'SHA-512'].flatMap((hash, i) =>
    [['1.2.840.10045.4.3.' + (i + 1), hash], [nist + '3.' + (i + 1), hash]]),
]);

function digestName(node) {
  const { oid, parameters } = algorithmIdentifier(node);
  supported(digestOids.has(oid) && (parameters === null || parameters.tag === 5));
  return digestOids.get(oid);
}

function pssDigest(parameters) {
  insist(parameters?.tag === 48);
  let last = 159, hash = 'SHA-1', mask = 'SHA-1';
  for (const part of parameters.children) {
    insist(part.tag > last && part.tag <= 163 && part.children.length === 1);
    last = part.tag;
    const [value] = part.children;
    if (last === 160) hash = digestName(value);
    else if (last === 161) {
      const algorithm = algorithmIdentifier(value);
      supported(algorithm.oid === rsa + '8' && algorithm.parameters !== null);
      mask = digestName(algorithm.parameters);
    } else {
      insist(value.tag === 2 && value.data[0] < 128);
      supported(last === 162 || (value.data.length === 1 && value.data[0] === 1));
    }
  }
  supported(hash === mask);
  return hash;
}

function signatureHash(node) {
  const { oid, parameters } = algorithmIdentifier(node);
  if (oid === pssOid) return pssDigest(parameters);
  if (rsaSignatures.has(oid)) {
    supported(parameters === null || parameters.tag === 5);
    return rsaSignatures.get(oid);
  }
  supported(parameters === null);
  if (otherSignatures.has(oid)) return otherSignatures.get(oid);
  supported(publicKeys.get(oid)?.[1] === 'signature');
  return null;
}

function keyUsages(extensions, budget) {
  insist(extensions.children.length === 1);
  let usage = null;
  const seen = new Set();
  for (const extension of sequence(extensions.children[0], 1, MAX_DER_NODES)) {
    const [name, option, value] = sequence(extension, 2, 3), body = value ?? option;
    insist(name.tag === 6 && !seen.has(name.oid) && body.tag === 4 &&
      (value === undefined || (option.tag === 1 && option.data[0] === 255)));
    seen.add(name.oid);
    if (name.oid === '2.5.29.15') {
      const bits = parseDer(body.data, budget, 5);
      insist(bits.tag === 3 && bits.data.length >= 2 && bits.data.length <= 3);
      usage = bits.data[1];
    }
  }
  return usage;
}

function subjectKey(node, usage, budget) {
  const [identifier, bitNode] = sequence(node, 2);
  const { oid, parameters } = algorithmIdentifier(identifier);
  insist(bitNode.tag === 3 && bitNode.data[0] === 0 && bitNode.data.length > 1);
  const data = bitNode.data.subarray(1);
  const signing = Boolean(usage & 198), enciphering = Boolean(usage & 48), agreement = Boolean(usage & 8);
  if (oid === rsaOid || oid === pssOid) {
    if (oid === pssOid && parameters !== null) pssDigest(parameters);
    if (oid === rsaOid) supported(parameters === null || parameters.tag === 5);
    const [modulus, exponent] = sequence(parseDer(data, budget, 5), 2);
    const bits = sizeOf(modulus), exponentBytes = positiveInteger(exponent);
    supported([1024, 2048, 3072, 4096].includes(bits));
    insist((modulus.data.at(-1) & 1) === 1 && exponentBytes.length <= 4 &&
      (exponentBytes.length > 1 || exponentBytes[0] >= 3) && (exponentBytes.at(-1) & 1) === 1);
    const roles = [((oid === pssOid && usage === null) || signing) && 'signature', oid === rsaOid && enciphering && 'kex'].filter(Boolean);
    insist(roles.length > 0, 'ambiguous_key_usage');
    return roles.map(primitive => ({ algorithm: 'RSA-' + bits, primitive, key_bits: bits }));
  }
  if (oid === ecOid) {
    const bits = curves.get(parameters?.oid);
    supported(bits !== undefined);
    const coordinate = Math.ceil(bits / 8);
    insist((data[0] === 4 && data.length === 1 + 2 * coordinate) ||
      ([2, 3].includes(data[0]) && data.length === 1 + coordinate));
    insist(signing || agreement, 'ambiguous_key_usage');
    return [
      ...(signing ? [{ algorithm: 'ECDSA-P' + bits, primitive: 'signature', key_bits: bits }] : []),
      ...(agreement ? [{ algorithm: 'ECDHE-P' + bits, primitive: 'kex', key_bits: bits }] : []),
    ];
  }
  if (oid === dsaOid) {
    supported(parameters !== null);
    const [p, q, generator] = sequence(parameters, 3), bits = sizeOf(p), qBits = sizeOf(q);
    supported((bits === 1024 && qBits === 160) || (bits === 2048 && [224, 256].includes(qBits)) ||
      (bits === 3072 && qBits === 256));
    const publicValue = parseDer(data, budget, 5);
    insist(sizeOf(generator) <= bits && sizeOf(publicValue) <= bits);
    return [{ algorithm: 'DSA-' + bits, primitive: 'signature', key_bits: bits }];
  }
  const fixed = publicKeys.get(oid);
  supported(fixed && parameters === null);
  const [algorithm, primitive, length] = fixed;
  insist(data.length === length);
  const bits = algorithms[algorithm].bits;
  return [{ algorithm, primitive, ...(bits === undefined ? {} : { key_bits: bits }) }];
}

export function decodePublicInventory(data, label) {
  insist(Buffer.isBuffer(data) && data.length <= MAX_FILE_BYTES);
  const budget = { left: MAX_DER_NODES }, root = parseDer(data, budget);
  if (label === 'PUBLIC KEY') return subjectKey(root, null, budget);
  insist(label === 'CERTIFICATE' || label === 'X509 CERTIFICATE');
  const [tbs, outer, signature] = sequence(root, 3);
  insist(signature.tag === 3 && signature.data[0] === 0 && signature.data.length > 1);
  const fields = [...sequence(tbs, 6, 10)];
  let version = 0;
  if (fields[0].tag === 160) {
    const node = fields.shift();
    insist(node.children.length === 1 && node.children[0].tag === 2 &&
      node.children[0].data.length === 1 && [1, 2].includes(node.children[0].data[0]));
    version = node.children[0].data[0];
  }
  const [serial, inner, issuer, validity, subject, publicKey, ...optional] = fields;
  positiveInteger(serial);
  insist(inner.raw.equals(outer.raw) && issuer.tag === 48 && subject.tag === 48);
  insist(sequence(validity, 2).every(item => item.tag === 23 || item.tag === 24));
  let usage = null, prior = 128;
  for (const field of optional) {
    insist(field.tag > prior && ((version >= 1 && [129, 130].includes(field.tag)) ||
      (version === 2 && field.tag === 163)));
    prior = field.tag;
    if (field.tag === 163) usage = keyUsages(field, budget);
    else bitString(field.data);
  }
  const hash = signatureHash(outer), keys = subjectKey(publicKey, usage, budget);
  if (hash !== null) keys.push({ algorithm: hash, primitive: 'hash' });
  return keys;
}

const beginMarker = Buffer.from('-----BEGIN ');
const dashes = Buffer.from('-----');
const privateSuffix = Buffer.from('PRIVATE KEY');
const privateLabels = [
  'PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY', 'DSA PRIVATE KEY',
  'OPENSSH PRIVATE KEY', 'ENCRYPTED PRIVATE KEY', 'PGP PRIVATE KEY BLOCK',
].map(label => [Buffer.from(label), label]);
const publicLabels = new Set(['CERTIFICATE', 'X509 CERTIFICATE', 'PUBLIC KEY']);
const certificateName = /\.(?:pem|crt|cer|der)$/i;

function pemHeaderEnd(data, start) {
  for (let i = start; i <= start + 64 && i < data.length; i++) {
    const byte = data[i];
    if (byte === 45 && i > start && dashes.every((dash, j) => data[i + j] === dash)) return i;
    if (!(byte === 32 || byte === 45 || (byte >= 48 && byte <= 57) || (byte >= 65 && byte <= 90))) break;
  }
  return -1;
}

function privateCategory(label) {
  return privateLabels.find(([bytes]) => bytes.equals(label))?.[1] ??
    (label.subarray(-privateSuffix.length).equals(privateSuffix) ? 'PRIVATE KEY' : null);
}

function scanPrivateHeaders(data, block) {
  for (let start = data.indexOf(beginMarker); start !== -1; start = data.indexOf(beginMarker, start + 1)) {
    const first = start + beginMarker.length, end = pemHeaderEnd(data, first);
    const category = end === -1 ? null : privateCategory(data.subarray(first, end));
    if (category) block(category);
  }
}

function maskPem(data, start, end) {
  for (let i = start; i < end; i++) {
    if (data[i] !== 10 && data[i] !== 13) data[i] = 32;
  }
}

const footerPadding = Buffer.from(' \t\v\f,;)]}');
function cleanPemFooter(bytes, offset) {
  for (; offset < bytes.length; offset++) {
    const byte = bytes[offset];
    if ([10, 13, 34, 39, 96].includes(byte)) return true; // Line end or closing quote.
    if (!footerPadding.includes(byte)) return false;
  }
  return true;
}

function pemInventory(data, emit, gap) {
  let blocks = 0, line = 1, cursor = 0;
  for (let start = data.indexOf(beginMarker); start !== -1; start = data.indexOf(beginMarker, cursor)) {
    for (let i = cursor; i < start; i++) if (data[i] === 10) line++;
    const labelStart = start + beginMarker.length;
    const labelEnd = pemHeaderEnd(data, labelStart);
    if (labelEnd === -1) {
      gap('malformed_certificate');
      const newline = data.indexOf(10, labelStart);
      const nextBegin = data.indexOf(beginMarker, labelStart);
      cursor = newline === -1 ? data.length : newline;
      if (nextBegin !== -1) cursor = Math.min(cursor, nextBegin);
      maskPem(data, start, cursor);
      continue;
    }
    if (++blocks > MAX_PEM) {
      gap('pem_limit_reached');
      maskPem(data, start, data.length);
      return blocks;
    }
    const bodyStart = labelEnd + dashes.length;
    const label = data.subarray(labelStart, labelEnd);
    const category = privateCategory(label);
    const endMarker = Buffer.concat([Buffer.from('-----END '), label, dashes]);
    const next = data.indexOf(beginMarker, bodyStart);
    // Search for a private footer without interpreting any bytes in the body.
    const limit = category || next === -1 ? data.length : next;
    const bytes = data.subarray(0, limit);
    let end = bytes.indexOf(endMarker, bodyStart);
    while (end !== -1 && ((category && ![10, 13].includes(bytes[end - 1])) ||
      !cleanPemFooter(bytes, end + endMarker.length))) {
      end = bytes.indexOf(endMarker, end + 1);
    }
    cursor = end === -1 ? limit : end + endMarker.length;
    if (end === -1) gap('malformed_certificate');
    else if (!category) {
      const name = label.toString('ascii');
      if (!publicLabels.has(name)) gap('unrecognized_cert_oid');
      else {
        try {
          const body = data.toString('latin1', bodyStart, end).replace(/[\r\n \t]/g, '');
          insist(body !== '' && body.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(body));
          const der = Buffer.from(body, 'base64');
          insist(der.toString('base64') === body);
          for (const entry of decodePublicInventory(der, name)) emit(entry, line);
        } catch (error) {
          if (!(error instanceof ScanRefusal)) throw error;
          gap(error.code);
        }
      }
    }
    for (let i = start; i < cursor; i++) if (data[i] === 10) line++;
    maskPem(data, start, cursor);
  }
  return blocks || Number(cursor > 0);
}

const directives = new Map(Object.entries({
  ssl_protocols: 'tls_profile', sslprotocol: 'tls_profile', tls_minimum_protocol_version: 'tls_profile',
  minprotocol: 'tls_profile', maxprotocol: 'tls_profile', ciphersuites: 'symmetric',
  ssl_ecdh_curve: 'kex', kexalgorithms: 'kex', hostkeyalgorithms: 'signature',
  ssl_ciphers: 'symmetric', sslciphersuite: 'symmetric', ciphers: 'symmetric', macs: 'hash',
}));
const groupNames = new Map(Object.entries({
  secp256r1: 'ECDHE-P256', prime256v1: 'ECDHE-P256', secp384r1: 'ECDHE-P384', secp521r1: 'ECDHE-P521',
  'p-256': 'ECDHE-P256', 'p-384': 'ECDHE-P384', 'p-521': 'ECDHE-P521',
}));
const macs = new Map(Object.entries({
  'hmac-sha1': 'SHA-1', 'hmac-sha2-256': 'SHA-256', 'hmac-sha2-512': 'SHA-512',
}));
const ciphers = new Map(Object.entries({
  TLS_AES_128_GCM_SHA256: ['AES-128-GCM', 'SHA-256'],
  TLS_AES_256_GCM_SHA384: ['AES-256-GCM', 'SHA-384'],
  TLS_CHACHA20_POLY1305_SHA256: ['ChaCha20-Poly1305', 'SHA-256'],
}));
const knownTokens = /(?<![A-Za-z0-9_.@])(?:SLH[-_ ]DSA[-_ ](?:SHA2|SHAKE)[-_ ]\d{3}[sf]|ML[-_ ]?(?:KEM|DSA)[-_ ]?\d{2,4}|(?:X25519|SecP(?:256|384)r1)MLKEM\d{3,4}|(?:RSA|DSA|DH)[-_ ]\d{3,5}|(?:ECDSA|ECDHE)[-_ ]P\d{3}|Ed25519|Ed448|X25519|X448|AES[-_ ]?\d{3}[-_ ](?:GCM|CBC)|X?ChaCha20[-_ ]Poly1305|(?:HKDF|PBKDF2)[-_ ]SHA[-_ ]?\d{1,3}|SHA3[-_ ]\d{3}|SHA[-_ ]?\d{1,3}|MD5|3DES|RC4|TLS_1_[0-3](?:_[A-Z0-9_]+)?|TLSv?-?1(?:[._-][0-3])?|VersionTLS1[0-3])(?![A-Za-z0-9_.@-])/gi;
const sslOption = /(?<![A-Za-z0-9_])OP_NO_TLSv1(?:[_.]([0-3]))?(?![A-Za-z0-9_])/gi;
const purpose = /algorithm|crypto|cipher|digest|hash|signature|sign|key[\s_-]*(?:exchange|encipherment|size|bits|length|transport|agreement|type)|rsa|kyber|tls|encrypt|decrypt|generateKeyPair|(?:create|subtle\.)[A-Z]/i;
const codeTypes = /\.(?:[cm]?[jt]sx?|py|rs|go|java|cs|rb|php|c|cc|cpp|h|hpp|swift|kt|sh|json|conf|cfg|toml|ini|ya?ml)$/i;
const rsaPurpose = /oaep|encrypt|decrypt|(?:key[\s_-]*)?(?:exchange|transport)|\bkex\b/i;
const signaturePurpose = /pss|(?:^|\W)(?:sign|signature|verify)(?:\W|$)|createSign|createVerify/i;

function declaredName(token) {
  if (/^VersionTLS1[0-3]$/i.test(token)) return canonicalAlgorithm('TLS1.' + token.at(-1));
  const name = canonicalAlgorithm(token.replace(/^ML(KEM|DSA)-?(\d+)$/i, 'ML-$1-$2'));
  if (name !== null) return name;
  if (/^AES\d{3}[-_]CBC$/i.test(token)) return canonicalAlgorithm(token.replace(/^AES/i, 'AES-'));
  return null;
}

function byCipher(token) {
  const named = ciphers.get(token.toUpperCase());
  if (named) return named.map((algorithm, i) => ({ algorithm, primitive: i === 0 ? 'symmetric' : 'hash' }));
  const parsed = /^(?:TLS_)?(ECDHE|RSA)[-_](?:RSA[-_]|ECDSA[-_])?(?:WITH[-_])?AES[-_]?(128|256)[-_](GCM|CBC)[-_](SHA|SHA256|SHA384|SHA512)$/i.exec(token);
  if (!parsed) return null;
  const [, kex, bits, mode, digest] = parsed.map(value => value.toUpperCase());
  return [
    { algorithm: kex === 'RSA' ? 'TLS_1_2_RSA_KEX' : 'TLS_1_2_ECDHE', primitive: 'tls_profile' },
    { algorithm: 'AES-' + bits + '-' + mode, primitive: 'symmetric' },
    { algorithm: digest === 'SHA' ? 'SHA-1' : canonicalAlgorithm(digest), primitive: 'hash' },
  ];
}

function directiveInventory(type, value, add, gap) {
  const terms = value.replace(/["']/g, '').split(/[\s,:;]+/).filter(Boolean);
  const normalize = token => groupNames.get(token.toLowerCase()) ??
    macs.get(token.toLowerCase().replace(/-etm@openssh\.com$/i, '')) ?? declaredName(token);
  const excluded = new Set(terms.filter(token => /^[-!]/.test(token)).flatMap(token => {
    const bare = token.slice(1);
    return [bare.toUpperCase(), normalize(bare)];
  }));
  if (terms.length === 0) gap('unsupported_declaration');
  for (const raw of terms) {
    if (/^[-!]/.test(raw)) continue;
    const token = raw.replace(/^\+/, ''), name = normalize(token);
    if (excluded.has(token.toUpperCase()) || (name !== null && excluded.has(name))) continue;
    if (type === 'symmetric') {
      const suite = byCipher(token);
      if (suite) {
        for (const entry of suite) add(entry);
        continue;
      }
    }
    if (type === 'tls_profile' && /^(?:min|max)$/i.test(token)) continue;
    if (!name || !algorithms[name].roles.includes(type)) {
      gap('unsupported_declaration');
      continue;
    }
    add({ algorithm: name, primitive: type });
  }
}

const tlsNames = ['TLS_1_0', 'TLS_1_1', 'TLS_1_2_UNSPECIFIED', 'TLS_1_3_CLASSICAL'];
const tlsVersion = algorithm => Number(/^TLS_1_([0-3])(?:_|$)/.exec(algorithm)?.[1]);
const versionOfToken = token => tlsVersion(declaredName(token));
const tlsOption = /\b(disabledProtocols|secureOptions|minVersion|maxVersion)["']?\s*:\s*(\[[^\]]*\]|"[^"]*"|'[^']*'|[^,]+)/gi;
const proxyTls = /^(?:ssl-default-(?:bind|server)-options|(?:bind|server)\s+.*\bssl\b)/i;

function tlsSettings() {
  return { minimum: 0, maximum: 3, disabled: new Set(), bounds: new Set() };
}

function setBound(settings, bound, version) {
  if (!Number.isNaN(version)) {
    settings[bound] = version;
    settings.bounds.add(version);
  }
}

function declarationsByScope(text) {
  const rows = [];
  let scope = null, inComment = false, bracketDepth = 0, number = 0, statement = '';
  const finish = () => {
    if (statement.trim()) rows.push({ line: statement.trim(), number, scope });
    statement = '';
  };
  for (const [index, raw] of text.split(/\r?\n/).entries()) {
    const trimmed = raw.trim();
    if (trimmed.startsWith('/*')) inComment = true;
    if (inComment) {
      if (trimmed.includes('*/')) inComment = false;
      continue;
    }
    if (/^(?:#|\/\/|<!--|;|\*)/.test(trimmed)) continue;
    const parts = trimmed.matchAll(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`|[{};\[\]]|[ \t]+(?:#|\/\/).*|[^"'\x60{};\[\] \t]+|[ \t]+|./g);
    for (const [part] of parts) {
      if (/^[ \t]+(?:#|\/\/)/.test(part)) break;
      if (part === '[') bracketDepth++;
      else if (part === ']') bracketDepth = Math.max(0, bracketDepth - 1);
      if (part === '{' || part === '}' || (part === ';' && bracketDepth === (scope?.bracketDepth ?? 0))) {
        finish();
        if (part === '{') scope = { parent: scope, bracketDepth, settings: tlsSettings() };
        if (part === '}') scope = scope?.parent ?? null;
      } else {
        if (!statement) number = index + 1;
        statement += part;
      }
    }
    if (bracketDepth === (scope?.bracketDepth ?? 0)) finish();
    else statement += ' ';
  }
  finish();
  return rows;
}

function declarationInventory(text, emit, gap) {
  const rows = declarationsByScope(text);
  for (const row of rows) {
    row.local = tlsSettings();
    row.line = row.line.replace(tlsOption, (_option, name, value) => {
      const rules = row.scope?.settings ?? row.local;
      const versions = [...value.matchAll(knownTokens)].map(([token]) => versionOfToken(token)).filter(Number.isInteger);
      switch (name.toLowerCase()) {
        case 'disabledprotocols': for (const version of versions) rules.disabled.add(version); break;
        case 'secureoptions':
          for (const [, minor] of value.matchAll(sslOption)) rules.disabled.add(Number(minor ?? 0));
          break;
        case 'minversion': setBound(rules, 'minimum', versions[0] ?? NaN); break;
        case 'maxversion': setBound(rules, 'maximum', versions[0] ?? NaN); break;
      }
      return '';
    }).trim();
    for (const [, minor] of row.line.matchAll(sslOption)) row.local.disabled.add(Number(minor ?? 0));
    if (proxyTls.test(row.line)) {
      for (const [, bound, token] of row.line.matchAll(/\bssl-(min|max)-ver\s+(\S+)/gi)) {
        setBound(row.local, bound === 'min' ? 'minimum' : 'maximum', versionOfToken(token));
      }
      for (const [, minor] of row.line.matchAll(/\bno-tlsv1\.?([0-3])?\b/gi)) row.local.disabled.add(Number(minor ?? 0));
      row.line = '';
    }
  }
  const emittedBounds = new Set();
  for (const { line, number, scope, local } of rows) {
    const block = scope?.settings;
    const permitted = (rules, version) => !rules || (!rules.disabled.has(version) &&
      version >= rules.minimum && version <= rules.maximum);
    const direct = /^["']?([A-Za-z_]+)["']?(?:\s*[:=]\s*|\s+)(.*)$/.exec(line);
    const role = direct && directives.get(direct[1].toLowerCase());
    const add = (entry, isConfig = Boolean(role)) => {
      const version = tlsVersion(entry.algorithm);
      if (Number.isNaN(version) || (permitted(local, version) && permitted(block, version))) emit(entry, number, isConfig);
    };
    for (const rules of [local, block]) {
      if (!rules?.bounds.size || emittedBounds.has(rules)) continue;
      emittedBounds.add(rules);
      if (rules.minimum > rules.maximum) gap('unsupported_declaration');
      else for (const version of rules.bounds) add({ algorithm: tlsNames[version], primitive: 'tls_profile' }, true);
    }
    if (role) {
      directiveInventory(role, direct[2], add, gap);
      continue;
    }
    if (!purpose.test(line) || /^\s*-----/.test(line)) continue;
    const found = [...line.matchAll(knownTokens)];
    const disabledTokens = new Set(found.filter(match => /[-!]$/.test(line.slice(0, match.index)))
      .map(match => declaredName(match[0])));
    for (const match of found) {
      if (disabledTokens.has(declaredName(match[0])) || /(?:OP_NO_|NO_)$/i.test(line.slice(0, match.index))) continue;
      const name = declaredName(match[0]);
      if (!name) {
        gap('unsupported_declaration');
        continue;
      }
      const [primitive] = algorithms[name].roles;
      if (algorithms[name].roles.length === 1) add({ algorithm: name, primitive });
      else if (rsaPurpose.test(line) || signaturePurpose.test(line)) {
        if (rsaPurpose.test(line)) add({ algorithm: name, primitive: 'kex' });
        if (signaturePurpose.test(line)) add({ algorithm: name, primitive: 'signature' });
      } else gap('ambiguous_key_usage');
    }
    const rsaCall = /(?:generateKeyPair(?:Sync)?|RSA\.generate)\s*\(\s*(?:['"]rsa['"]|(\d+))/i.exec(line);
    if (rsaCall && found.length === 0) {
      const bits = rsaCall[1] ?? /\bmodulusLength\s*:\s*(\d+)/.exec(line)?.[1];
      const name = canonicalAlgorithm('RSA-' + bits);
      if (!name || (!signaturePurpose.test(line) && !rsaPurpose.test(line))) gap('ambiguous_key_usage');
      else add({ algorithm: name, primitive: rsaPurpose.test(line) ? 'kex' : 'signature' });
    }
    if (found.length === 0 && /\b(?:createHash|createCipheriv|Signature\.getInstance|Cipher\.getInstance)\s*\(\s*['"]/i.test(line)) {
      gap('unsupported_declaration');
    }
  }
}

const packageAdvisories = new Map([
  ['crypto-js', 'review_legacy_crypto_dependency'], ['node-forge', 'review_legacy_crypto_dependency'],
  ['pycrypto', 'review_legacy_crypto_dependency'], ['rust-crypto', 'review_legacy_crypto_dependency'],
  ['golang.org/x/crypto', 'review_crypto_dependency'], ['oqs', 'review_pqc_dependency'],
  ['liboqs', 'review_pqc_dependency'], ['liboqs-python', 'review_pqc_dependency'], ['pqcrypto', 'review_pqc_dependency'],
  ['@noble/post-quantum', 'review_pqc_dependency'], ['ml-kem', 'review_pqc_dependency'],
  ['ml-dsa', 'review_pqc_dependency'], ['slh-dsa', 'review_pqc_dependency'],
]);

const configHost = /(?:^|\n)\s*(?:server_name|hostname|host)\s*[:= ]\s*["']?([A-Za-z0-9.-]{1,253})(?=[\s;"']|$)/gi;


function scanHelpers(helpers) {
  insist(['readManifest', 'holdsCredential', 'isSecretText'].every(name => typeof helpers?.[name] === 'function'),
    'missing_scan_helpers');
  return helpers;
}

export function scanDirectory(root, { maxFiles = 2000, shelfLife = 10, helpers } = {}) {
  const { readManifest, holdsCredential, isSecretText } = scanHelpers(helpers);
  insist(Number.isSafeInteger(maxFiles) && maxFiles >= 1 && maxFiles <= MAX_FILES &&
    Number.isSafeInteger(shelfLife) && shelfLife >= 0 && shelfLife <= 100, 'invalid_options');
  root = checkedDirectory(root, 'invalid_directory').path;
  const publicPath = relative => sourceReference(relative) && !isSecretText(relative) ? relative : '[redacted path]';
  const found = new Map(), findings = [], inputs = new Set(), seenDirectories = new Set();
  let directories = 0, files = 0, bytes = 0, visited = 0, stopped = false;
  function report(code, relative, data) {
    if (findings.length < MAX_FINDINGS) findings.push({ code, ...(relative && { file: publicPath(relative) }), ...data });
    else if (findings.length === MAX_FINDINGS) {
      findings.push({ code: 'finding_limit_reached', coverage_gap: true });
      stopped = true;
    }
  }
  function limit(code, relative) {
    report(code, relative, { coverage_gap: true });
    stopped = true;
  }

  function inspect(file, relative, listed) {
    if (files >= maxFiles) return limit('file_limit_reached', relative);
    files++;
    inputs.add(fileIdentity(listed));
    const gap = code => report(code, relative, { coverage_gap: true });
    let data;
    try {
      const { fd, size } = openContained(root, file);
      try {
        const actual = fstatSync(fd, { bigint: true });
        insist(fileIdentity(actual) === fileIdentity(listed) && actual.nlink === 1n, 'unreadable_entries');
        if (size > MAX_FILE_BYTES) return gap('byte_limit_reached');
        if (bytes + size > MAX_BYTES) return limit('byte_limit_reached', relative);
        bytes += size;
        data = readExactly(fd, size);
        const after = fstatSync(fd, { bigint: true });
        insist(after.size === actual.size && after.mtimeNs === actual.mtimeNs && after.ctimeNs === actual.ctimeNs, 'unreadable_entries');
      } finally {
        closeSync(fd);
      }
    } catch {
      return gap('unreadable_entries');
    }

    const basename = path.basename(file);
    const certificateFile = certificateName.test(basename);
    const isManifest = manifests.has(basename);
    const declarations = codeTypes.test(basename) || /^(?:ssh_config|sshd_config|nginx|haproxy)$/i.test(basename);
    const pemEntries = [];
    let text, blocks = 0;
    scanPrivateHeaders(data, label => report('private_key_in_repo', relative, { severity: 'critical', blocking: true, label }));
    if (certificateFile && data[0] === 48 && !data.includes(beginMarker)) {
      try {
        for (const entry of decodePublicInventory(data, 'CERTIFICATE')) pemEntries.push([entry, 1]);
      } catch (error) {
        if (!(error instanceof ScanRefusal)) throw error;
        gap(error.code);
      }
    } else {
      blocks = pemInventory(data, (entry, line) => pemEntries.push([entry, line]), gap);
      if (certificateFile && blocks === 0) gap('malformed_certificate');
      if (certificateFile || isManifest || declarations || blocks > 0) {
        try {
          text = decoder.decode(data);
        } catch {
          gap('unreadable_entries');
        }
      }
    }
    data.fill(0);
    const hosts = new Set(text ? [...text.matchAll(configHost)]
      .map(([, host]) => unassessedHost(host)?.host).filter(host => host && !isSecretText(host)) : []);
    const [host] = hosts;
    function emit(entry, line, isConfig = false) {
      const source = relative + ':' + line, locator = publicPath(source);
      if (!found.has(relative)) found.set(relative, new Map());
      const inFile = found.get(relative), key = entry.algorithm + ':' + entry.primitive;
      if (inFile.has(key)) {
        const earlier = inFile.get(key);
        earlier.usage_count++;
        if (earlier.usage_count === MAX_USAGE + 1) gap('usage_count_limit_exceeded');
        if (isConfig && entry.primitive === 'tls_profile') earlier.exposure = 'external';
        return;
      }
      if (assetCount >= MAX_ASSETS) {
        if (!omitted) gap('assets_omitted');
        omitted = true;
        return;
      }
      assetCount++;
      inFile.set(key, {
        ...entry, shelf_life_years: shelfLife, usage_count: 1,
        exposure: isConfig && entry.primitive === 'tls_profile' ? 'external' : 'internal',
        ...(hosts.size === 1 && isConfig && ['tls_profile', 'symmetric', 'kex'].includes(entry.primitive) ? { host } : {}),
        ...(locator === source ? { source_ref: source } : {}),
      });
    }
    for (const [entry, line] of pemEntries) emit(entry, line);
    if (text === undefined) return;
    if (isSecretText(text)) return gap('credential_declaration_refused');
    if (isManifest || basename.endsWith('.json')) {
      try {
        if (basename.endsWith('.json') && holdsCredential(JSON.parse(text))) return gap('credential_declaration_refused');
        if (isManifest) {
          const { packages, refused } = readManifest(basename, text);
          if (refused.length > 0) gap('manifest_declaration_refused');
          for (const name of new Set(packages.map(entry => entry.name.toLowerCase()))) {
            if (packageAdvisories.has(name)) report(packageAdvisories.get(name), relative, { package: name });
          }
        }
      } catch {
        return gap(isManifest ? 'unreadable_manifest' : 'unreadable_entries');
      }
    }
    if (!isManifest) declarationInventory(text, emit, gap);
  }

  function walk(directory, depth) {
    if (++directories > MAX_DIRS || depth > MAX_DEPTH) return limit('directory_limit_reached', path.relative(root, directory));
    let entries;
    try {
      const state = lstatSync(directory, { bigint: true }), identity = fileIdentity(state);
      insist(state.isDirectory() && !seenDirectories.has(identity) && realpathSync(directory) === directory &&
        isInside(root, directory), 'unreadable_entries');
      seenDirectories.add(identity);
      entries = [];
      const handle = opendirSync(directory);
      try {
        for (let entry; (entry = handle.readSync()) !== null;) {
          if (++visited > MAX_ENTRIES) return limit('entry_limit_reached', path.relative(root, directory));
          if (!/^\.env/i.test(entry.name) && !namedConfigs.has(entry.name.toLowerCase()) &&
              !(entry.isDirectory() && ignoredDirs.has(entry.name))) entries.push(entry.name);
        }
        const after = lstatSync(directory, { bigint: true });
        insist(fileIdentity(after) === identity && realpathSync(directory) === directory, 'unreadable_entries');
      } finally {
        handle.closeSync();
      }
    } catch {
      report('unreadable_entries', path.relative(root, directory), { coverage_gap: true });
      return;
    }
    for (const name of entries.sort(compare)) {
      if (stopped) return;
      const file = path.join(directory, name), relative = path.relative(root, file).split(path.sep).join('/');
      let listed;
      try {
        listed = lstatSync(file, { bigint: true });
        insist(!listed.isSymbolicLink() && isInside(root, realpathSync(file)), 'unreadable_entries');
      } catch {
        report('unreadable_entries', relative, { coverage_gap: true });
        continue;
      }
      if (listed.isDirectory()) walk(file, depth + 1);
      else if (listed.isFile()) inspect(file, relative, listed);
      else report('unreadable_entries', relative, { coverage_gap: true });
    }
  }

  let assetCount = 0, omitted = false;
  walk(root, 0);
  let index = 0;
  const assets = [];
  for (const entries of found.values()) {
    const local = [...entries.values()].sort((a, b) => compare(a.primitive + ':' + a.algorithm, b.primitive + ':' + b.algorithm));
    for (const asset of local) {
      asset.asset_id = 'asset-' + String(++index).padStart(3, '0');
      asset.name = 'Cryptographic asset ' + index;
    }
    assets.push(...local);
  }
  if (assets.length === 0) report('no_assets', null, { coverage_gap: true });
  return { assets, findings, inputs, files, bytes };
}

function settingsFor(options) {
  const profile = options['--policy'] ?? 'nist_ir_8547';
  const result = { system_id: 'local-inventory', policy_profile: profile };
  for (const field of ['assessment_year', 'quantum_horizon_years', 'migration_years']) {
    const value = options['--' + field.replaceAll('_', '-')];
    if (value !== undefined) result[field] = value;
  }
  if (options['--prefer-hybrid']) result.prefer_hybrid = true;
  if (options['--no-prefer-hybrid']) result.prefer_hybrid = false;
  insist(profile !== 'cnsa_2_0' || !result.prefer_hybrid, 'invalid_options');
  return result;
}

function outbound(settings, assets) {
  return { ...settings, assets: assets.map(({ asset_id, name, primitive, algorithm, shelf_life_years, key_bits, exposure, usage_count }) => ({
    asset_id, name, primitive, algorithm, shelf_life_years, exposure, usage_count,
    ...(key_bits === undefined ? {} : { key_bits }),
  })) };
}

export async function submitOutbound(document, helpers, client, onEgress) {
  const { holdsCredential, isSecretText } = scanHelpers(helpers);
  const serialized = JSON.stringify(document);
  insist(Buffer.byteLength(serialized) <= maxInputBytes && !holdsCredential(document) && !isSecretText(serialized),
    'secret_in_payload');
  planMigration(document);
  onEgress?.();
  return client.planPqcMigration(document);
}

function present(report, options, ctx) {
  if (options['--format'] !== 'text') {
    ctx.write(JSON.stringify(report, null, 2) + '\n');
    return;
  }
  const summary = report.receipt ?? report.remediation_plan;
  const lines = [
    'Files inspected: ' + report.files_inspected,
    'Assets inventoried: ' + report.inventory.length,
    'API calls attempted: ' + report.api_calls_attempted,
    'Signed assessment: ' + (report.signed ? 'yes' : 'no'),
    ...(summary ? ['Verdict: ' + summary.verdict] : []),
    ...report.findings.map(finding => [finding.code, finding.file].filter(Boolean).join(' ')),
  ];
  for (const action of report.remediation_plan?.actions ?? []) {
    lines.push([action.priority_tier, action.asset_id, action.current_algorithm, action.target ?? action.action].join(' ') +
      '\n  ' + action.implementation + '\n  ' + action.interoperability_test + '\n  ' + action.rollback);
  }
  ctx.write(lines.join('\n') + '\n');
}

export async function runScan(args, ctx) {
  let options = {}, outputs;
  let report = { ok: false, signed: false, network_egress: false, api_calls_attempted: 0,
    files_inspected: 0, bytes_inspected: 0, inventory: [], findings: [] };
  try {
    const parsed = readOptions(args);
    options = parsed.options;
    const settings = settingsFor(options), root = checkedDirectory(parsed.directory, 'invalid_directory');
    const helpers = scanHelpers(ctx.helpers);
    outputs = preflightOutputs(options, root);
    const scan = scanDirectory(root.path, { maxFiles: options['--max-files'], shelfLife: options['--shelf-life-years'], helpers });
    insist(checkedDirectory(root.path, 'invalid_directory').identity === root.identity, 'invalid_directory');
    report = { ...report, files_inspected: scan.files, bytes_inspected: scan.bytes, inventory: scan.assets, findings: scan.findings };
    if (scan.findings.some(item => item.coverage_gap || item.blocking)) {
      present(report, options, ctx);
      return 1;
    }
    try {
      outputs.check(scan.inputs);
    } catch {
      throw new ScanRefusal('invalid_output');
    }
    if (options['--offline']) {
      const { migration_cbom, remediation_plan } = planMigration({ ...settings, assets: scan.assets });
      report = { ...report, migration_cbom, remediation_plan };
    } else {
      const document = outbound(settings, scan.assets);
      const reply = await submitOutbound(document, helpers, ctx.client, () => {
        report = { ...report, network_egress: true, api_calls_attempted: 1 };
      });
      insist(reply.ok && reply.signed && reply.receipt && reply.migration_cbom && reply.remediation_plan, 'verification_failed');
      report = { ...report, signed: true, receipt: reply.receipt, migration_cbom: reply.migration_cbom,
        remediation_plan: reply.remediation_plan };
    }
    report.ok = report.remediation_plan.verdict !== 'critical_action_required';
    const envelope = report.signed
      ? { receipt: report.receipt, migration_cbom: report.migration_cbom, remediation_plan: report.remediation_plan } : report;
    try {
      outputs.publish({ '--out': envelope, '--cbom-out': report.migration_cbom, '--plan-out': report.remediation_plan }, scan.inputs);
    } catch {
      throw new ScanRefusal('invalid_output');
    }
  } catch (error) {
    report.ok = false;
    report.findings.push({ code: error instanceof ScanRefusal ? error.code :
      ['invalid_directory', 'invalid_output'].includes(error?.code) ? error.code : 'scan_failed' });
  } finally {
    outputs?.close();
  }
  present(report, options, ctx);
  return report.ok ? 0 : 1;
}
