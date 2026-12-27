// Finds the names of cryptographic algorithms that a repository declares, spelled as the pqc-cbom API classifies them.
// This is a search for names, line by line. It is not an analysis of the code: a name in a comment counts, and an algorithm
// that is used without being named is not seen.

import { isPrivateHost } from './shield-rules.mjs';

export const MAX_CBOM_ASSETS = 64;
export const MAX_ASSET_NAME_CHARS = 128;
const MAX_LINE_CHARS = 4_096;
const MAX_LINES = 20_000;

const RANKS = ['deprecated', 'transitional', 'unlisted', 'ready'];
const algorithm = (name, primitive, status, spelling, keyBits = null) => Object.freeze({
  name, primitive, status, keyBits, spelling: new RegExp(`(?<![A-Za-z0-9])(?:${spelling})(?![A-Za-z0-9])`, 'iu'),
});
// A digest written out behind the name of its algorithm, as in an image reference or an integrity attribute, is data.
const NOT_A_DIGEST = '(?![:-][A-Za-z0-9+/=]{40})';

// name, primitive, and keyBits follow the published table of the API, which refuses a pair that it does not list together.
export const DECLARED_ALGORITHMS = Object.freeze([
  algorithm('MD5', 'hash', 'deprecated', 'MD5|HMACMD5'),
  algorithm('SHA-1', 'hash', 'deprecated', 'SHA[-_]?1|HMACSHA1|SHA1with(?:RSA|DSA|ECDSA)(?:Encryption)?'),
  algorithm('3DES', 'symmetric', 'deprecated', '3DES|TripleDES|DES3|DES[-_]EDE3?'),
  algorithm('RC4', 'symmetric', 'deprecated', 'RC4|ARC4|ARCFOUR(?:128|256)?'),
  algorithm('RSA-1024', 'signature', 'deprecated', 'RSA[-_: ]?1024', 1024),
  algorithm('DSA-1024', 'signature', 'deprecated', 'DSA[-_: ]?1024', 1024),
  algorithm('TLS_1_2_RSA_KEX', 'tls_profile', 'deprecated', 'TLS_1_2_RSA_KEX|TLS_RSA_WITH_[A-Z0-9_]{1,64}'),

  algorithm('X25519', 'kex', 'transitional', 'X25519(?![-_]?ML[-_]?KEM)', 256),
  algorithm('ECDHE-P256', 'kex', 'transitional', 'ECDHE?[-_](?:P[-_]?256|secp256r1|prime256v1)', 256),
  algorithm('ECDHE-P384', 'kex', 'transitional', 'ECDHE?[-_](?:P[-_]?384|secp384r1)', 384),
  algorithm('RSA-2048', 'signature', 'transitional', 'RSA[-_: ]?2048', 2048),
  algorithm('RSA-3072', 'signature', 'transitional', 'RSA[-_: ]?3072', 3072),
  algorithm('RSA-4096', 'signature', 'transitional', 'RSA[-_: ]?4096', 4096),
  algorithm('Ed25519', 'signature', 'transitional', 'Ed25519', 256),
  algorithm('ECDSA-P256', 'signature', 'transitional', 'ECDSA[-_](?:P[-_]?256|secp256r1|prime256v1)|ES256', 256),
  algorithm('ECDSA-P384', 'signature', 'transitional', 'ECDSA[-_](?:P[-_]?384|secp384r1)|ES384', 384),
  algorithm('AES-128-GCM', 'symmetric', 'transitional', 'AES[-_]?128[-_]?GCM|A128GCM', 128),
  algorithm('SHA-256', 'hash', 'transitional', `SHA[-_]?256${NOT_A_DIGEST}|HMACSHA256`),
  algorithm('TLS_1_3_CLASSICAL', 'tls_profile', 'transitional', 'TLS_1_3_CLASSICAL'),

  algorithm('ML-KEM-512', 'kex', 'ready', 'ML[-_]?KEM[-_]?512'),
  algorithm('ML-KEM-768', 'kex', 'ready', 'ML[-_]?KEM[-_]?768'),
  algorithm('ML-KEM-1024', 'kex', 'ready', 'ML[-_]?KEM[-_]?1024'),
  algorithm('X25519MLKEM768', 'kex', 'ready', 'X25519[-_]?ML[-_]?KEM[-_]?768'),
  algorithm('SecP256r1MLKEM768', 'kex', 'ready', 'SecP256r1[-_]?ML[-_]?KEM[-_]?768'),
  algorithm('ML-DSA-44', 'signature', 'ready', 'ML[-_]?DSA[-_]?44'),
  algorithm('ML-DSA-65', 'signature', 'ready', 'ML[-_]?DSA[-_]?65'),
  algorithm('ML-DSA-87', 'signature', 'ready', 'ML[-_]?DSA[-_]?87'),
  ...['SHA2', 'SHAKE'].flatMap((family) => [128, 192, 256].flatMap((bits) => ['s', 'f'].map((speed) =>
    algorithm(`SLH-DSA-${family}-${bits}${speed}`, 'signature', 'ready', `SLH[-_]?DSA[-_]${family}[-_]${bits}${speed}`)))),
  algorithm('AES-256-GCM', 'symmetric', 'ready', 'AES[-_]?256[-_]?GCM|A256GCM', 256),
  algorithm('ChaCha20-Poly1305', 'symmetric', 'ready', 'ChaCha20[-_]?Poly1305', 256),
  algorithm('SHA-384', 'hash', 'ready', `SHA[-_]?384${NOT_A_DIGEST}|HMACSHA384`),
  algorithm('SHA-512', 'hash', 'ready', `SHA[-_]?512${NOT_A_DIGEST}|HMACSHA512`),
  algorithm('SHA3-256', 'hash', 'ready', 'SHA[-_]?3[-_]256'),
  algorithm('SHA3-384', 'hash', 'ready', 'SHA[-_]?3[-_]384'),
  algorithm('SHA3-512', 'hash', 'ready', 'SHA[-_]?3[-_]512'),
  algorithm('HKDF-SHA384', 'kdf', 'ready', 'HKDF[-_]?SHA[-_]?384'),
  algorithm('TLS_1_3_HYBRID_PQC', 'tls_profile', 'ready', 'TLS_1_3_HYBRID_PQC'),
]);

// A TLS version by number. One that is switched off, as in !TLSv1, -TLSv1.1, or OP_NO_TLSv1, is not declared.
const TLS_VERSION_RE = /(?<![A-Za-z0-9!-])(?<!NO_)(?:TLS[ _-]?v?1[._]([0-3])(?![0-9A-Za-z]|_(?:RSA_KEX|CLASSICAL|HYBRID))|VersionTLS1([0-3])(?![0-9])|TLSv1(?![0-9A-Za-z._]))/giu;
// The table has no row for TLS 1.2 alone, because the version does not say which key exchange is used. It is submitted under its
// own name, and the API reports it as unclassified and never as ready. TLS 1.3 counts as classical unless the hybrid profile is named.
const TLS_PROFILES = Object.freeze([
  { name: 'TLS_1_0', status: 'deprecated' }, { name: 'TLS_1_1', status: 'deprecated' },
  { name: 'TLS-1.2', status: 'unlisted' }, { name: 'TLS_1_3_CLASSICAL', status: 'transitional' },
]);

// Any of these words has to be in a file before its lines are searched.
const ANY_NAME_RE = /RSA|DSA|DES|RC4|ARC4|ARCFOUR|MD5|SHA|TLS|25519|ECDH|ES256|ES384|GCM|ChaCha|KEM|HKDF/iu;
// RSA is filed as a signature unless its own line speaks of encryption, because the two uses carry different risks.
const RSA_ENCRYPTION_RE = /OAEP|encrypt|key[-_ ]?(?:exchange|transport|wrap)|\bkex\b/iu;

// A public host that a configuration file names. A schema address says nothing about where data goes.
const URL_HOST_RE = /https?:\/\/([a-z0-9-]+(?:\.[a-z0-9-]+)+)/giu;
const NAMED_HOST_RE = /(?:^|[^A-Za-z0-9])(?:server_name|hostname|host|endpoint)["']?[ \t]*[:= ][ \t]*["']?([a-z0-9-]+(?:\.[a-z0-9-]+)+)/giu;
const HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/u;

function onlyExternalHost(lines) {
  const hosts = new Set();
  for (const line of lines) {
    if (/\$schema|xmlns/iu.test(line)) continue;
    for (const [, name] of [...line.matchAll(URL_HOST_RE), ...line.matchAll(NAMED_HOST_RE)]) {
      const host = name.toLowerCase();
      if (host.length <= 253 && HOST_RE.test(host) && /[a-z]/u.test(host.split('.').at(-1)) && !isPrivateHost(host)) hosts.add(host);
    }
  }
  return hosts.size === 1 ? [...hosts][0] : null;
}

function primitiveOf({ name, primitive }, line) {
  return name.startsWith('RSA-') && RSA_ENCRYPTION_RE.test(line) ? 'kex' : primitive;
}

// What one file declares: one entry for each algorithm and primitive, with the first line it stands on. isConfiguration says
// whether a host named in the file belongs to what the file configures.
export function declaredCryptography(text, isConfiguration) {
  if (!ANY_NAME_RE.test(text)) return { found: [], truncated: false };
  const all = text.split(/\r?\n/u);
  const lines = all.slice(0, MAX_LINES).map((line) => line.slice(0, MAX_LINE_CHARS));
  const found = new Map();
  const add = ({ name, status, keyBits = null }, primitive, index) => {
    const key = `${name}:${primitive}`;
    if (!found.has(key)) found.set(key, { algorithm: name, primitive, status, key_bits: keyBits, line: index + 1 });
  };
  lines.forEach((line, index) => {
    if (!ANY_NAME_RE.test(line)) return;
    for (const entry of DECLARED_ALGORITHMS) if (entry.spelling.test(line)) add(entry, primitiveOf(entry, line), index);
    for (const [, dotted, joined] of line.matchAll(TLS_VERSION_RE)) add(TLS_PROFILES[Number(dotted ?? joined ?? 0)], 'tls_profile', index);
  });
  const host = isConfiguration && found.size > 0 ? onlyExternalHost(lines) : null;
  return {
    found: [...found.values()].map((entry) => ({ ...entry, host: ['kex', 'tls_profile', 'symmetric'].includes(entry.primitive) ? host : null })),
    truncated: all.length > MAX_LINES || all.some((line) => line.length > MAX_LINE_CHARS),
  };
}

// The assets of a request to the pqc-cbom API, most urgent first, so that the limit on their number never hides a deprecated
// algorithm behind a sound one. found is a list of { file, ...entry }.
export function cryptoAssets(found, shelfLifeYears) {
  const ordered = found.map((entry, index) => ({ entry, index }))
    .sort((left, right) => RANKS.indexOf(left.entry.status) - RANKS.indexOf(right.entry.status) || left.index - right.index)
    .map(({ entry }) => entry);
  const assets = ordered.slice(0, MAX_CBOM_ASSETS).map(({ file, algorithm: name, primitive, key_bits: keyBits, host }, index) => ({
    asset_id: `crypto-${String(index + 1).padStart(4, '0')}`,
    name: [...file].slice(-MAX_ASSET_NAME_CHARS).join(''),
    primitive,
    algorithm: name,
    ...(keyBits === null ? {} : { key_bits: keyBits }),
    shelf_life_years: shelfLifeYears,
    ...(host === null ? {} : { host }),
  }));
  return { assets, omitted: ordered.length - assets.length };
}
