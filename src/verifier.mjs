// Offline post-quantum receipt, audit tape, and TFPAK001 verifier for @presencis/mcp.
// Checks RFC 8785 JCS SHA-256 and key windows locally in Node.js, and verifies Ed25519 +
// FIPS 204 ML-DSA-65 signatures inside the pinned 128,499-byte zero-import presencis-verify.wasm binary.

import { createHash, timingSafeEqual } from 'node:crypto';
import {
  BUNDLED_WASM_BYTES,
  BUNDLED_WASM_SHA256,
  createPresencisVerifier,
  loadBundledWasm,
} from '@presencis/verify/node';

export const PACKAGE_VERSION = '0.9.0';
export const WASM_BYTES = 128_499;
export const WASM_SHA256 = '523cf4ee412363ed66595c11b78b08836f58504d069dc6fd1eeb9d21e1314d71';
export const SIGNING_DOMAIN = 'presencis-verify-api-v1:';
export const MAX_OFFLINE_TFPAK_BYTES = 32 + 65_536 + 64 * 32 + (32 + 64 + 3309) + 64 * 1_048_576; // 67,179,885 B
export const MAX_MCP_OFFLINE_TFPAK_BYTES = 11 * 1024 * 1024; // ~11 MiB raw pack fits inside 16 MiB base64 JSON-RPC stdio line
export const MAX_PINS_JSON_BYTES = 16_384;

const UTF8_ENC = new TextEncoder();
const DOMAIN_BYTES = UTF8_ENC.encode(SIGNING_DOMAIN);
const PURE_MLDSA_CONTEXT = Uint8Array.of(0, 0);
const SURROGATE_RE = /\p{Surrogate}/u;
const LOWER_HEX_RE = /^[0-9a-f]+$/;
const RFC3339_RE = /^(\d{4}-\d\d-\d\d)[Tt]\d\d:\d\d:\d\d(?:\.\d+)?(?:[Zz]|[+-]\d\d:\d\d)$/;

const KEY_RECORD_FIELDS = [
  'status', 'key_id', 'valid_from', 'valid_until', 'signing_domain',
  'algorithms', 'ed25519_pk_hex', 'mldsa65_pk_hex',
];
const DISCOVERY_TOP_FIELDS = [
  'key_id', 'valid_from', 'valid_until', 'signing_domain',
  'algorithms', 'ed25519_pk_hex', 'mldsa65_pk_hex', 'active_key_id', 'keys',
];
const ALGORITHMS = ['Ed25519', 'ML-DSA-65'];

let cachedWasmCorePromise = null;
let cachedPackVerifierPromise = null;

export function isPlainObject(value) {
  return Boolean(
    value && typeof value === 'object' && !Array.isArray(value) &&
    [null, Object.prototype].includes(Object.getPrototypeOf(value)),
  );
}

export function isLowerHex(value, length) {
  return typeof value === 'string' && value.length === length && LOWER_HEX_RE.test(value);
}

function hexToBytes(hex) {
  return Uint8Array.from(Buffer.from(hex, 'hex'));
}

function concatBytes(left, right) {
  const out = new Uint8Array(left.length + right.length);
  out.set(left, 0);
  out.set(right, left.length);
  return out;
}

function constantTimeEqual(left, right) {
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}

export function sha256Bytes(input) {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
  return new Uint8Array(createHash('sha256').update(buf).digest());
}

export function sha256Hex(input) {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
  return createHash('sha256').update(buf).digest('hex');
}

// Strict canonical base64 decoder matching api.presencis.dev (rejects whitespace and non-canonical padding).
export function decodeStrictBase64(b64) {
  if (typeof b64 !== 'string' || !b64.length || b64.length % 4 !== 0) return null;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) return null;
  const decoded = Buffer.from(b64, 'base64');
  if (decoded.toString('base64') !== b64) return null;
  return new Uint8Array(decoded.buffer, decoded.byteOffset, decoded.byteLength);
}

// Exact decimal integer checks on raw JSON numeric tokens before JS float coercion can round
// large integers (> 2^53 - 1) or tiny fractional components (e.g. 1.00000000000000001).
export function isExactSafeIntegerToken(rawToken, numericValue, { nonNegative = false } = {}) {
  if (!Number.isSafeInteger(numericValue)) return false;
  if (nonNegative && numericValue < 0) return false;
  const [rawMantissa, expStr = '0'] = rawToken.toLowerCase().split('e');
  const negative = rawMantissa.startsWith('-');
  const unsigned = negative ? rawMantissa.slice(1) : rawMantissa;
  const [intPart, fracPart = ''] = unsigned.split('.');
  const exp = Number(expStr);
  if (!Number.isSafeInteger(exp)) return false;
  const digits = intPart + fracPart;
  if (!/[1-9]/.test(digits)) return numericValue === 0;
  if (nonNegative && negative) return false;
  const shift = exp - fracPart.length;
  let intDigits;
  if (shift < 0) {
    const fracOffset = Math.max(0, digits.length + shift);
    const fracTail = digits.slice(fracOffset);
    if (/[1-9]/.test(fracTail)) return false;
    intDigits = digits.slice(0, fracOffset);
  } else {
    const trimmed = digits.replace(/^0+/, '');
    if (trimmed.length + shift > 16) return false;
    intDigits = trimmed + '0'.repeat(shift);
  }
  const magnitude = BigInt(intDigits || '0');
  const exact = negative ? -magnitude : magnitude;
  const maxSafe = BigInt(Number.MAX_SAFE_INTEGER);
  if (exact < -maxSafe || exact > maxSafe) return false;
  if (nonNegative && exact < 0n) return false;
  return Number(exact) === numericValue;
}

export function isExactNonNegSafeIntegerToken(rawToken, numericValue) {
  return isExactSafeIntegerToken(rawToken, numericValue, { nonNegative: true });
}

// The magnitude of a JSON number as its digits without zeros at either end and a power of ten, so that every spelling of one
// decimal gives the same text. No digit is rounded.
function decimalMagnitude(text) {
  const [mantissa, exponent = '0'] = text.toLowerCase().replace(/^-/, '').split('e');
  const [whole, fraction = ''] = mantissa.split('.');
  const digits = whole + fraction;
  let start = 0;
  let end = digits.length;
  while (start < end && digits[start] === '0') start += 1;
  while (end > start && digits[end - 1] === '0') end -= 1;
  return start === end ? '0' : `${digits.slice(start, end)}e${Number(exponent) - fraction.length + digits.length - end}`;
}

// Whether a number keeps its exact decimal value when it is parsed and then written again. 0.1 does: it is written as 0.1.
// 0.10000000000000001 does not, because it would be written as 0.1 too.
export function isExactDecimalToken(rawToken, numericValue) {
  return Number.isFinite(numericValue) && decimalMagnitude(rawToken) === decimalMagnitude(JSON.stringify(numericValue));
}

export const isCount = (value) => Number.isSafeInteger(value) && value >= 0;

function assertExactMinorUnitToken(rawToken, numericValue) {
  if (!isExactNonNegSafeIntegerToken(rawToken, numericValue)) {
    throw new RangeError('invalid_minor_units');
  }
}

// Strict RFC 8259 JSON parser rejecting duplicate object members, dangerous keys,
// lone surrogates, non-finite numbers, excessive nesting, and (when monetary: true)
// *_minor_units members that are not exact non-negative safe integers. exactIntFields names further members that must be
// one, exactIntObjects names objects whose every member must be, and exactIntArrays names arrays whose every direct element
// must be. exactSignedIntOrBoolObjects names objects whose every member must be a boolean or an exact safe integer of either
// sign. Text, null, a list, or an object is no such value, so it is refused as a fraction is, and so is anything but an
// object under a name in exactIntObjects or exactSignedIntOrBoolObjects. openObjects names objects in which the caller
// chooses the member names: a name there says nothing about its value, so only the numbers are checked. onNumber is told of
// every number with its raw token, onArrayItem of every other value held directly by the array of a named member, and onMember
// of every member with its value and where the text of that value starts and ends in raw.
export function parseJsonStrict(
  raw,
  {
    monetary = false, exactIntFields = null, exactIntObjects = null, exactIntArrays = null,
    exactSignedIntOrBoolObjects = null, openObjects = null, exactNumbers = false, onNumber = null, onArrayItem = null,
    onMember = null, allowOverflow = false,
  } = {},
) {
  if (typeof raw !== 'string') throw new SyntaxError('invalid_json');
  let pos = raw.charCodeAt(0) === 0xfeff ? 1 : 0;
  const spacing = /[ \t\r\n]*/y;
  const token = /true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[Ee][+-]?\d+)?/y;
  function space() {
    spacing.lastIndex = pos;
    spacing.exec(raw);
    pos = spacing.lastIndex;
  }
  function take(ch) {
    space();
    if (raw[pos] !== ch) return false;
    pos++;
    return true;
  }
  function invalid(msg = 'invalid_json') {
    throw new SyntaxError(msg);
  }
  function readString() {
    space();
    const start = pos;
    if (raw[pos++] !== '"') invalid();
    while (pos < raw.length) {
      const c = raw[pos++];
      if (c === '\\') pos++;
      else if (c === '"') {
        let value;
        try {
          value = JSON.parse(raw.slice(start, pos));
        } catch {
          invalid();
        }
        if (SURROGATE_RE.test(value)) invalid();
        return value;
      }
    }
    invalid();
  }
  const isExactObject = (name) => Boolean(exactIntObjects?.has(name) || exactSignedIntOrBoolObjects?.has(name));
  // The members of an exact object are checked one by one, so whatever stands in its place has to be an object. A member of
  // one may bear the name of another, and is then held to its own rule.
  function refuseNonObject(value, field, parent, open) {
    if (isExactObject(field) && !isExactObject(parent) && !open && !isPlainObject(value)) {
      throw new SyntaxError('invalid_exact_integer');
    }
  }
  // A number is checked where it is read, by its raw text. This checks whatever else a member holds.
  function refuseNonInteger(value, field, parent, open) {
    if (monetary && !open && field.endsWith('_minor_units')) throw new RangeError('invalid_minor_units');
    if ((!open && exactIntFields?.has(field)) || exactIntObjects?.has(parent) ||
        (exactSignedIntOrBoolObjects?.has(parent) && typeof value !== 'boolean')) {
      throw new SyntaxError('invalid_exact_integer');
    }
  }
  // array is the name of the member whose array holds this value directly, and null anywhere else. open says whether the
  // value stands anywhere inside an open object.
  function readValue(depth, field, rootIndex, parent, array, open) {
    if (depth > 128) invalid('json_too_deep');
    space();
    if (raw[pos] === '"') return readString();
    if (take('{')) {
      const doc = Object.create(null);
      if (take('}')) return doc;
      const inside = open || Boolean(openObjects?.has(field));
      do {
        const key = readString();
        if (key === '__proto__' || key === 'constructor' || key === 'prototype' || Object.hasOwn(doc, key)) {
          invalid('duplicate_or_disallowed_key');
        }
        if (!take(':')) invalid();
        space();
        const start = pos;
        doc[key] = readValue(depth + 1, key, rootIndex, field, null, inside);
        if (onMember) onMember({ field: key, value: doc[key], start, end: pos });
        if (typeof doc[key] !== 'number') refuseNonInteger(doc[key], key, field, inside);
        refuseNonObject(doc[key], key, field, inside);
      } while (take(','));
      if (!take('}')) invalid();
      return doc;
    }
    if (take('[')) {
      const arr = [];
      if (take(']')) return arr;
      let idx = 0;
      do {
        const childRoot = depth === 0 ? idx : rootIndex;
        const item = readValue(depth + 1, null, childRoot, null, field, open);
        if (field !== null && typeof item !== 'number') {
          if (onArrayItem) onArrayItem({ rootIndex: childRoot, array: field });
          if (exactIntArrays?.has(field)) throw new SyntaxError('invalid_exact_integer');
        }
        arr.push(item);
        idx++;
      } while (take(','));
      if (!take(']')) invalid();
      return arr;
    }
    token.lastIndex = pos;
    const match = token.exec(raw);
    if (!match) invalid();
    pos = token.lastIndex;
    const value = JSON.parse(match[0]);
    if (typeof value === 'number') {
      if (onNumber) onNumber({ depth, rootIndex, field, parent, array, rawToken: match[0], value });
      if (!Number.isFinite(value)) {
        if (!allowOverflow) invalid();
      } else if (exactNumbers && !isExactSafeIntegerToken(match[0], value)) {
        throw new SyntaxError('invalid_exact_integer');
      } else if (monetary && field?.endsWith('_minor_units')) {
        assertExactMinorUnitToken(match[0], value);
      } else if ((field && exactIntFields?.has(field)) || (parent && exactIntObjects?.has(parent)) ||
          (array && exactIntArrays?.has(array))) {
        if (!isExactNonNegSafeIntegerToken(match[0], value)) {
          throw new SyntaxError('invalid_exact_integer');
        }
      } else if (parent && exactSignedIntOrBoolObjects?.has(parent) && !isExactSafeIntegerToken(match[0], value)) {
        throw new SyntaxError('invalid_exact_integer');
      }
    }
    return value;
  }
  const doc = readValue(0, null, null, null, null, false);
  space();
  if (pos !== raw.length) invalid();
  return doc;
}

function quoteJcs(value) {
  if (SURROGATE_RE.test(value)) throw new TypeError('Invalid Unicode string');
  return JSON.stringify(value);
}

// RFC 8785 JSON Canonicalization Scheme.
export function canonicalize(value) {
  if (value === null || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'string') return quoteJcs(value);
  if (typeof value === 'number' && Number.isFinite(value)) return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + Array.from(value, canonicalize).join(',') + ']';
  if (isPlainObject(value)) {
    return '{' + Object.keys(value).sort().map((k) => quoteJcs(k) + ':' + canonicalize(value[k])).join(',') + '}';
  }
  throw new TypeError('Value is outside the JSON data model');
}

// Strict RFC 3339 parser and sub-millisecond comparator.
export function timestamp(value) {
  if (typeof value !== 'string') return NaN;
  const match = RFC3339_RE.exec(value);
  if (!match) return NaN;
  const day = new Date(match[1]);
  if (!Number.isFinite(day.valueOf()) || day.toISOString().slice(0, 10) !== match[1]) return NaN;
  const clock = value.slice(11, 19);
  if (clock.slice(0, 2) > '23' || clock.slice(3, 5) > '59' || clock.slice(6) > '59') return NaN;
  const offset = /[+-](\d\d):(\d\d)$/.exec(value);
  if (offset && (offset[1] > '23' || offset[2] > '59')) return NaN;
  return Date.parse(value);
}

export function compareTime(left, right) {
  const difference = timestamp(left) - timestamp(right);
  if (difference !== 0) return difference;
  const fraction = (s) => (s.match(/\.(\d+)/)?.[1] ?? '').replace(/0+$/, '');
  const a = fraction(left);
  const b = fraction(right);
  return a === b ? 0 : a < b ? -1 : 1;
}

function exactFields(obj, required) {
  return isPlainObject(obj) && Object.keys(obj).length === required.length &&
    required.every((k) => Object.hasOwn(obj, k));
}

function validAlgorithms(value) {
  return Array.isArray(value) && value.length === ALGORITHMS.length &&
    ALGORITHMS.every((alg) => value.includes(alg));
}

function validKeyMaterial(key) {
  if (!isPlainObject(key)) return null;
  if (key.signing_domain !== SIGNING_DOMAIN) return null;
  if (!isLowerHex(key.key_id, 64)) return null;
  if (!isLowerHex(key.ed25519_pk_hex, 64) || !isLowerHex(key.mldsa65_pk_hex, 3904)) return null;
  if (!validAlgorithms(key.algorithms)) return null;
  const edPk = hexToBytes(key.ed25519_pk_hex);
  const mlPk = hexToBytes(key.mldsa65_pk_hex);
  const derived = sha256Bytes(concatBytes(edPk, mlPk));
  const expectedId = hexToBytes(key.key_id);
  const idMatches = constantTimeEqual(derived, expectedId);
  derived.fill(0);
  expectedId.fill(0);
  if (!idMatches) {
    edPk.fill(0);
    mlPk.fill(0);
    return null;
  }
  return { edPk, mlPk };
}

export function validateKeysDocument(doc) {
  if (!exactFields(doc, DISCOVERY_TOP_FIELDS)) {
    return { ok: false, code: 'invalid_keys_document', reason: 'Keys discovery document has missing or unexpected fields.' };
  }
  if (!Array.isArray(doc.keys) || doc.keys.length === 0) {
    return { ok: false, code: 'invalid_keys_document', reason: 'Keys discovery document must contain a non-empty keys array.' };
  }
  const active = doc.keys[0];
  if (!exactFields(active, KEY_RECORD_FIELDS) || active.status !== 'active' ||
      active.valid_until !== null || !Number.isFinite(timestamp(active.valid_from))) {
    return { ok: false, code: 'invalid_keys_document', reason: 'Active key record is malformed or lacks mandatory validity bounds.' };
  }
  if (doc.active_key_id !== active.key_id ||
      doc.key_id !== active.key_id ||
      doc.signing_domain !== active.signing_domain ||
      doc.valid_from !== active.valid_from ||
      doc.valid_until !== null ||
      doc.ed25519_pk_hex !== active.ed25519_pk_hex ||
      doc.mldsa65_pk_hex !== active.mldsa65_pk_hex ||
      !validAlgorithms(doc.algorithms)) {
    return { ok: false, code: 'invalid_keys_document', reason: 'Top-level discovery fields disagree with the active key entry.' };
  }
  const activeMat = validKeyMaterial(active);
  if (!activeMat) {
    return { ok: false, code: 'key_material_invalid', reason: 'Active key ID does not match SHA-256(ed25519_pk || mldsa65_pk).' };
  }
  activeMat.edPk.fill(0);
  activeMat.mlPk.fill(0);

  const seenIds = new Set([active.key_id]);
  for (let i = 1; i < doc.keys.length; i++) {
    const key = doc.keys[i];
    if (!exactFields(key, KEY_RECORD_FIELDS) || key.status !== 'retired' ||
        !Number.isFinite(timestamp(key.valid_from)) || !Number.isFinite(timestamp(key.valid_until)) ||
        !(compareTime(key.valid_until, key.valid_from) > 0) ||
        !(compareTime(active.valid_from, key.valid_until) >= 0) ||
        seenIds.has(key.key_id)) {
      return { ok: false, code: 'invalid_keys_document', reason: 'Retired key entry has invalid bounds, ordering, or duplicate key_id.' };
    }
    const mat = validKeyMaterial(key);
    if (!mat) {
      return { ok: false, code: 'key_material_invalid', reason: 'Retired key ID does not match SHA-256(ed25519_pk || mldsa65_pk).' };
    }
    mat.edPk.fill(0);
    mat.mlPk.fill(0);
    seenIds.add(key.key_id);
  }
  return { ok: true, activeKeyId: active.key_id, keys: doc.keys };
}

function withinWindow(key, body) {
  const bounded = key.valid_from !== undefined || (key.valid_until !== undefined && key.valid_until !== null);
  if (!Object.hasOwn(body, 'observed_at')) return !bounded;
  if (typeof body.observed_at !== 'string' || !Number.isFinite(timestamp(body.observed_at))) return false;
  if (key.valid_from !== undefined && !(compareTime(body.observed_at, key.valid_from) >= 0)) return false;
  if (key.valid_until !== undefined && key.valid_until !== null && !(compareTime(key.valid_until, body.observed_at) >= 0)) {
    return false;
  }
  return true;
}

// The commerce and agent receipts, by the schema that each kind is published under. Each of them states both members of its
// grade.
const GRADED_SCHEMAS = new Map([
  ['commerce_margin', 'presencis-commerce-margin-v1'], ['decimal_migration', 'presencis-decimal-migration-v1'],
  ['agent_shield', 'presencis-agent-shield-v1'], ['causal_undo', 'presencis-causal-undo-v1'],
  ['decision_arbiter', 'presencis-decision-arbiter-v1'], ['token_diet', 'presencis-token-diet-v1'],
  ['licence_verify', 'presencis-licence-verify-v1'], ['policy_replay', 'presencis-policy-replay-v1'],
]);
// The four tiers published in OpenAPI that such a receipt may name. Only licensed_tier1 may state production_audit_eligible: true.
const GRADED_TIERS = ['public_sandbox', 'sandbox_key', 'test_billing_sandbox', 'licensed_tier1'];

// Returns why a signed receipt contradicts its own grade, or null. Only the licensed tier may state that it is eligible for
// production audit, and every other tier has to state that it is not. A receipt with neither member is a licensed mandate
// receipt, whose published contract has no place for a grade, or one from before grades were signed. A commerce or agent
// receipt is neither, so it has to state both, and under one of the two tiers above.
export function gradeContradiction({ kind, schema, attestation_tier: tier, production_audit_eligible: eligible }) {
  const isGraded = GRADED_SCHEMAS.has(kind) || [...GRADED_SCHEMAS.values()].includes(schema);
  if (isGraded) {
    return GRADED_TIERS.includes(tier) && typeof eligible === 'boolean' && eligible === (tier === 'licensed_tier1') ? null
      : 'The signed attestation_tier and production_audit_eligible are missing or contradict each other, so nothing in this receipt can be relied on.';
  }
  if (tier === undefined && eligible === undefined) return null;
  const isConsistent = tier === 'licensed_tier1'
    ? eligible === true || eligible === undefined
    : typeof tier === 'string' && tier !== '' && eligible === false;
  return isConsistent ? null
    : 'The signed attestation_tier and production_audit_eligible contradict each other, so nothing in this receipt can be relied on.';
}

function failResult(code, reason, checks, extra = {}) {
  return { ok: false, code, reason, wasmSha256: WASM_SHA256, checks, ...extra };
}

export async function measureLocalWasm() {
  try {
    const bytes = loadBundledWasm();
    const sha256 = sha256Hex(bytes);
    const module = await WebAssembly.compile(bytes);
    const importsCount = WebAssembly.Module.imports(module).length;
    const ok = bytes.byteLength === WASM_BYTES && sha256 === WASM_SHA256 && importsCount === 0;
    return {
      ok,
      bytes: bytes.byteLength,
      sha256,
      pinnedSha256: WASM_SHA256,
      importsCount,
    };
  } catch (err) {
    return {
      ok: false,
      bytes: 0,
      sha256: null,
      pinnedSha256: WASM_SHA256,
      importsCount: null,
      error: err?.message || 'Could not load or verify bundled presencis-verify.wasm.',
    };
  }
}

async function loadPinnedWasm() {
  if (BUNDLED_WASM_BYTES !== WASM_BYTES || BUNDLED_WASM_SHA256 !== WASM_SHA256) {
    throw new Error('Pinned WASM metadata mismatch in @presencis/verify.');
  }
  const bytes = loadBundledWasm();
  if (bytes.byteLength !== WASM_BYTES) {
    throw new Error(`Pinned WASM byte length mismatch: expected ${WASM_BYTES}, got ${bytes.byteLength}`);
  }
  const actualSha = sha256Hex(bytes);
  if (actualSha !== WASM_SHA256) {
    throw new Error(`Pinned WASM SHA-256 mismatch: expected ${WASM_SHA256}, got ${actualSha}`);
  }
  const module = await WebAssembly.compile(bytes);
  if (WebAssembly.Module.imports(module).length !== 0) {
    throw new Error('Unexpected WebAssembly module imports.');
  }
  return { bytes, module };
}

export async function getWasmCore() {
  if (!cachedWasmCorePromise) {
    cachedWasmCorePromise = (async () => {
      const { module } = await loadPinnedWasm();
      const instance = await WebAssembly.instantiate(module, {});
      const {
        memory,
        presencis_verify_alloc: allocate,
        presencis_verify_free: free,
        presencis_verify_digest32: digest32,
        presencis_verify_ed25519_verify: ed25519Verify,
        presencis_verify_mldsa65_verify_ctx: mldsa65Verify,
      } = instance.exports;

      function call(inputs, outputSize, invoke) {
        const allocations = [];
        function alloc(size) {
          const ptr = allocate(size);
          if (!ptr) throw new Error('Presencis WASM verifier workspace unavailable.');
          allocations.push([ptr, size]);
          return ptr;
        }
        try {
          const pointers = inputs.map((buf) => {
            const ptr = alloc(buf.length);
            new Uint8Array(memory.buffer, ptr, buf.length).set(buf);
            return ptr;
          });
          const output = outputSize ? alloc(outputSize) : 0;
          const code = invoke(pointers, output);
          if (!outputSize) return code === 0;
          if (code !== 0) throw new Error('Presencis WASM verifier digest failed.');
          return new Uint8Array(memory.buffer, output, outputSize).slice();
        } finally {
          for (const [ptr, size] of allocations) {
            new Uint8Array(memory.buffer, ptr, size).fill(0);
            free(ptr, size);
          }
        }
      }

      return Object.freeze({
        digest32(buf) {
          return call([buf], 32, ([input], output) => digest32(input, buf.length, output));
        },
        verifyEd25519(key, message, signature) {
          return call([key, message, signature], 0, ([pk, msg, sig]) =>
            ed25519Verify(pk, msg, message.length, sig));
        },
        verifyMlDsa65(key, message, context, signature) {
          return call([key, message, context, signature], 0, ([pk, msg, pre, sig]) =>
            mldsa65Verify(pk, msg, message.length, pre, context.length, sig));
        },
      });
    })().catch((err) => {
      cachedWasmCorePromise = null;
      throw err;
    });
  }
  return cachedWasmCorePromise;
}

async function getOfflinePackVerifier() {
  if (!cachedPackVerifierPromise) {
    cachedPackVerifierPromise = (async () => {
      const { bytes } = await loadPinnedWasm();
      return createPresencisVerifier({ wasm: bytes });
    })().catch((err) => {
      cachedPackVerifierPromise = null;
      throw err;
    });
  }
  return cachedPackVerifierPromise;
}

export async function verifyApiReceipt(
  receipt,
  keysDocument,
  { expectedKeyId = null, keyIdPolicy = 'body' } = {},
) {
  const checks = { jcs: false, keyMaterial: false, keyWindow: false, ed25519: false, mldsa65: false };
  try {
    if (!isPlainObject(receipt)) {
      return failResult('invalid_receipt', 'Receipt must be a JSON object.', checks);
    }
    if (!['body', 'envelope', 'body_or_legacy'].includes(keyIdPolicy)) {
      return failResult('invalid_policy', 'Unsupported key ID verification policy.', checks);
    }
    const { receipt_sha256, signatures, ...body } = receipt;
    if (!isPlainObject(signatures) || Object.keys(signatures).length !== 2 ||
        !Object.hasOwn(signatures, 'ed25519') || !Object.hasOwn(signatures, 'ml_dsa_65')) {
      return failResult('invalid_signatures', 'Receipt must carry exactly ed25519 and ml_dsa_65 signatures.', checks);
    }
    if (!isLowerHex(receipt_sha256, 64)) {
      return failResult('invalid_digest', 'receipt_sha256 must be a 64-character lowercase hex SHA-256 digest.', checks);
    }
    if (!isLowerHex(signatures.ed25519, 128) || !isLowerHex(signatures.ml_dsa_65, 6618)) {
      return failResult('invalid_signature_encoding', 'Signature lengths must be 64 B (Ed25519) and 3,309 B (ML-DSA-65).', checks);
    }

    const canonical = canonicalize(body);
    const computedDigest = sha256Bytes(UTF8_ENC.encode(canonical));
    const expectedDigest = hexToBytes(receipt_sha256);
    const digestOk = constantTimeEqual(computedDigest, expectedDigest);
    computedDigest.fill(0);
    if (!digestOk) {
      expectedDigest.fill(0);
      return failResult('digest_mismatch', 'RFC 8785 JCS SHA-256 digest does not match receipt_sha256.', checks);
    }
    checks.jcs = true;

    const validatedKeys = validateKeysDocument(keysDocument);
    if (!validatedKeys.ok) {
      expectedDigest.fill(0);
      return failResult(validatedKeys.code, validatedKeys.reason, checks);
    }

    const hasBodyKeyId = Object.hasOwn(body, 'key_id');
    if (hasBodyKeyId && !isLowerHex(body.key_id, 64)) {
      expectedDigest.fill(0);
      return failResult('invalid_key_id', 'Receipt key_id is malformed.', checks);
    }

    let targetKeyId = null;
    if (keyIdPolicy === 'body') {
      if (!hasBodyKeyId) {
        expectedDigest.fill(0);
        return failResult('missing_key_id', 'Receipt body is missing a required key_id.', checks);
      }
      if (expectedKeyId !== null && expectedKeyId !== undefined) {
        if (!isLowerHex(expectedKeyId, 64)) {
          expectedDigest.fill(0);
          return failResult('invalid_key_id', 'Expected key_id is malformed.', checks);
        }
        if (body.key_id !== expectedKeyId) {
          expectedDigest.fill(0);
          return failResult('key_id_mismatch', 'Envelope key_id disagrees with receipt body key_id.', checks);
        }
      }
      targetKeyId = body.key_id;
    } else if (keyIdPolicy === 'envelope') {
      if (hasBodyKeyId) {
        expectedDigest.fill(0);
        return failResult('unexpected_body_key_id', 'Metered receipts must supply key_id in the outer envelope, not inside the body.', checks);
      }
      if (!isLowerHex(expectedKeyId, 64)) {
        expectedDigest.fill(0);
        return failResult('missing_key_id', 'Response envelope is missing a valid 64-hex key_id.', checks);
      }
      targetKeyId = expectedKeyId;
    } else {
      // body_or_legacy: permitted strictly for pre-key-history vsbom_ratchet head reads.
      if (expectedKeyId !== null && expectedKeyId !== undefined) {
        if (!isLowerHex(expectedKeyId, 64)) {
          expectedDigest.fill(0);
          return failResult('invalid_key_id', 'Expected key_id is malformed.', checks);
        }
        if (hasBodyKeyId && body.key_id !== expectedKeyId) {
          expectedDigest.fill(0);
          return failResult('key_id_mismatch', 'Envelope key_id disagrees with receipt body key_id.', checks);
        }
      }
      if (!hasBodyKeyId && body.kind !== 'vsbom_ratchet') {
        expectedDigest.fill(0);
        return failResult('missing_key_id', 'Missing body key_id is permitted only for legacy vsbom_ratchet receipts.', checks);
      }
      targetKeyId = hasBodyKeyId ? body.key_id : (expectedKeyId ?? null);
    }

    let candidates = validatedKeys.keys;
    if (targetKeyId !== null) {
      candidates = candidates.filter((k) => k.key_id === targetKeyId);
      if (candidates.length === 0) {
        expectedDigest.fill(0);
        return failResult('unknown_key_id', 'Receipt key_id was not found in the published keys document.', checks, {
          keyId: targetKeyId,
        });
      }
    }

    const core = await getWasmCore();
    const msg = concatBytes(DOMAIN_BYTES, expectedDigest);
    const edSig = hexToBytes(signatures.ed25519);
    const mlSig = hexToBytes(signatures.ml_dsa_65);
    expectedDigest.fill(0);

    let lastFailure = failResult('key_material_invalid', 'No valid key material matched this receipt.', checks);
    try {
      for (const key of candidates) {
        const material = validKeyMaterial(key);
        if (!material) {
          lastFailure = failResult('key_material_invalid', 'Key ID does not match SHA-256(ed25519_pk || mldsa65_pk).', {
            ...checks,
          }, { keyId: key.key_id });
          continue;
        }
        const keyWindow = withinWindow(key, body);
        if (!keyWindow) {
          material.edPk.fill(0);
          material.mlPk.fill(0);
          lastFailure = failResult('outside_key_window', 'Receipt observed_at falls outside the signing key validity window.', {
            ...checks, keyMaterial: true, keyWindow: false,
          }, { keyId: key.key_id });
          continue;
        }
        const edOk = core.verifyEd25519(material.edPk, msg, edSig);
        const mlOk = core.verifyMlDsa65(material.mlPk, msg, PURE_MLDSA_CONTEXT, mlSig);
        material.edPk.fill(0);
        material.mlPk.fill(0);
        if (edOk && mlOk) {
          // Both signatures are genuine, so what the receipt says about its own grade is now a statement to hold it to. The
          // refusal does not name the key: the receipt is authentic and still withheld.
          const contradiction = gradeContradiction(body);
          if (contradiction !== null) {
            return failResult('receipt_grade_contradiction', contradiction, {
              jcs: true, keyMaterial: true, keyWindow: true, ed25519: true, mldsa65: true,
            });
          }
          return {
            ok: true,
            code: 'verified',
            reason: 'RFC 8785 JCS SHA-256 digest checked locally and dual Ed25519 + FIPS 204 ML-DSA-65 signatures verified offline in the pinned 128 KB WASM core.',
            keyId: key.key_id,
            keyStatus: key.status,
            receiptSha256: receipt_sha256,
            wasmSha256: WASM_SHA256,
            checks: { jcs: true, keyMaterial: true, keyWindow: true, ed25519: true, mldsa65: true },
          };
        }
        lastFailure = failResult(
          'signature_invalid',
          !edOk && !mlOk
            ? 'Both Ed25519 and ML-DSA-65 signatures failed verification.'
            : !edOk
              ? 'Ed25519 signature failed verification.'
              : 'ML-DSA-65 (FIPS 204) signature failed verification.',
          { jcs: true, keyMaterial: true, keyWindow: true, ed25519: edOk, mldsa65: mlOk },
          { keyId: key.key_id },
        );
      }
      return lastFailure;
    } finally {
      msg.fill(0);
      edSig.fill(0);
      mlSig.fill(0);
    }
  } catch {
    return failResult('verification_error', 'Receipt could not be verified.', checks);
  }
}

export async function verifyApiTape(
  tape,
  keyIds,
  keysDocument,
  opts = {},
) {
  const {
    mandateId,
    after = 0,
    expectedPrevSha256 = null,
    genesisAnchored = (after === 0),
    nextAfter,
  } = opts ?? {};
  const emptyChecks = { jcs: false, keyMaterial: false, keyWindow: false, ed25519: false, mldsa65: false };
  if ((Object.hasOwn(opts ?? {}, 'expectedHead') && opts.expectedHead !== undefined) ||
      (Object.hasOwn(opts ?? {}, 'expectedTenantId') && opts.expectedTenantId !== undefined)) {
    return failResult(
      'unsupported_mandate_option',
      'expectedHead and expectedTenantId are only supported for sequential ledgers, not for mandates.',
      emptyChecks,
    );
  }
  if (!Array.isArray(tape) || !Array.isArray(keyIds) || tape.length !== keyIds.length || tape.length > 50) {
    return failResult('invalid_tape', 'Audit tape and key_ids arrays must match in length and contain at most 50 entries.', emptyChecks);
  }
  if (typeof mandateId !== 'string' || !mandateId) {
    return failResult('invalid_tape', 'Mandate identifier is required to verify an audit tape.', emptyChecks);
  }
  if (!Number.isSafeInteger(after) || after < 0) {
    return failResult('invalid_cursor', 'Tape cursor after must be a non-negative safe integer.', emptyChecks);
  }
  if (nextAfter === undefined) {
    return failResult('invalid_cursor', 'Tape response is missing required next_after cursor field.', emptyChecks);
  }
  if (nextAfter !== null) {
    if (!Number.isSafeInteger(nextAfter) || tape.length !== 50 || nextAfter !== after + 50) {
      return failResult('invalid_cursor', 'Non-null next_after requires a full 50-entry page equal to after + 50.', emptyChecks);
    }
  }
  const validatedKeys = validateKeysDocument(keysDocument);
  if (!validatedKeys.ok) {
    return failResult(validatedKeys.code, validatedKeys.reason, emptyChecks);
  }
  if (typeof genesisAnchored !== 'boolean') {
    return failResult('invalid_genesis_anchored', 'genesis_anchored must be a boolean.', emptyChecks);
  }
  if (expectedPrevSha256 !== null && !isLowerHex(expectedPrevSha256, 64)) {
    return failResult('invalid_prev_sha', 'expected_prev_sha256 must be null or 64-character lowercase hex.', emptyChecks);
  }
  const anchored = after === 0 || (genesisAnchored === true && isLowerHex(expectedPrevSha256, 64));
  if (tape.length === 0) {
    if (after === 0) {
      return failResult(
        'empty_genesis_tape',
        'Genesis audit tape page (after=0) must contain at least one receipt.',
        emptyChecks,
      );
    }
    return {
      ok: true,
      empty: true,
      code: 'empty_tape',
      reason: `No further receipts after cursor ${after}.`,
      verifiedCount: 0,
      totalCount: 0,
      anchored,
      lastReceiptSha256: expectedPrevSha256,
      nextAfter: null,
      wasmSha256: WASM_SHA256,
      results: [],
    };
  }

  const results = [];
  let prevSha = after === 0 ? null : expectedPrevSha256;
  for (let idx = 0; idx < tape.length; idx++) {
    const entry = tape[idx];
    const keyId = keyIds[idx];
    if (!isPlainObject(entry) || entry.schema !== 'presencis-metered-receipt-v1') {
      return {
        ok: false, code: 'invalid_tape_entry',
        reason: `Tape entry ${idx} is not a presencis-metered-receipt-v1 object.`,
        verifiedCount: results.length, totalCount: tape.length, anchored, nextAfter, wasmSha256: WASM_SHA256, results,
      };
    }
    if (entry.mandate_id !== mandateId) {
      return {
        ok: false, code: 'mandate_id_mismatch',
        reason: `Tape entry ${idx} mandate_id disagrees with requested mandate.`,
        verifiedCount: results.length, totalCount: tape.length, anchored, nextAfter, wasmSha256: WASM_SHA256, results,
      };
    }
    if (idx === 0 && after === 0) {
      if (entry.chain_prev_sha256 !== null) {
        return {
          ok: false, code: 'chain_broken',
          reason: 'Genesis tape receipt (after=0) must have chain_prev_sha256 === null.',
          verifiedCount: results.length, totalCount: tape.length, anchored, nextAfter, wasmSha256: WASM_SHA256, results,
        };
      }
    } else if (idx === 0 && prevSha === null) {
      if (!isLowerHex(entry.chain_prev_sha256, 64)) {
        return {
          ok: false, code: 'chain_broken',
          reason: 'Non-genesis tape receipt must link to a 64-hex predecessor digest.',
          verifiedCount: results.length, totalCount: tape.length, anchored, nextAfter, wasmSha256: WASM_SHA256, results,
        };
      }
    } else if (entry.chain_prev_sha256 !== prevSha) {
      return {
        ok: false, code: 'chain_broken',
        reason: `Tape continuity broken at entry ${idx}: chain_prev_sha256 does not match preceding receipt_sha256.`,
        verifiedCount: results.length, totalCount: tape.length, anchored, nextAfter, wasmSha256: WASM_SHA256, results,
      };
    }
    const verified = await verifyApiReceipt(entry, keysDocument, {
      expectedKeyId: keyId,
      keyIdPolicy: 'envelope',
    });
    results.push(verified);
    if (!verified.ok) {
      return {
        ok: false,
        code: verified.code,
        reason: `Tape entry ${idx} failed verification (${verified.code}): ${verified.reason}`,
        verifiedCount: idx,
        totalCount: tape.length,
        anchored,
        nextAfter,
        wasmSha256: WASM_SHA256,
        results,
      };
    }
    prevSha = entry.receipt_sha256;
  }

  return {
    ok: true,
    empty: false,
    code: 'verified',
    reason: anchored
      ? `Verified ${tape.length}/${tape.length} chained receipts locally (RFC 8785 JCS + chain continuity in JS/Node crypto; Ed25519 + ML-DSA-65 signatures in pinned 128 KB WASM).`
      : `Verified ${tape.length}/${tape.length} receipts and intra-page chain continuity locally (started at cursor ${after}; start at after=0 to anchor genesis).`,
    verifiedCount: tape.length,
    totalCount: tape.length,
    anchored,
    lastReceiptSha256: prevSha,
    nextAfter,
    wasmSha256: WASM_SHA256,
    results,
  };
}

export async function verifyTfpakOffline(packBytes, pins, { requireHumanCrafted = true } = {}) {
  if (!(packBytes instanceof Uint8Array) || packBytes.byteLength === 0 || packBytes.byteLength > MAX_OFFLINE_TFPAK_BYTES) {
    return {
      ok: false,
      code: 'length',
      reason: `Pack must be between 1 and ${MAX_OFFLINE_TFPAK_BYTES} bytes.`,
      pinnedWasmSha256: WASM_SHA256,
    };
  }
  if (!isPlainObject(pins)) {
    return {
      ok: false,
      code: 'pins',
      reason: 'Publisher pins must be a JSON object.',
      pinnedWasmSha256: WASM_SHA256,
    };
  }
  let canonicalPins;
  try {
    canonicalPins = canonicalize(pins);
  } catch {
    return {
      ok: false,
      code: 'pins',
      reason: 'Publisher pins must contain valid JSON values.',
      pinnedWasmSha256: WASM_SHA256,
    };
  }
  if (Buffer.byteLength(canonicalPins, 'utf8') > MAX_PINS_JSON_BYTES) {
    return {
      ok: false,
      code: 'pins',
      reason: `Publisher pins JSON exceeds ${MAX_PINS_JSON_BYTES} bytes.`,
      pinnedWasmSha256: WASM_SHA256,
    };
  }
  if (typeof requireHumanCrafted !== 'boolean') {
    return {
      ok: false,
      code: 'policy',
      reason: 'requireHumanCrafted must be a boolean.',
      pinnedWasmSha256: WASM_SHA256,
    };
  }
  const verifier = await getOfflinePackVerifier();
  const result = verifier.verifyTfpak(packBytes, { pins, requireHumanCrafted });
  const base = {
    ok: Boolean(result.ok),
    packSha256: sha256Hex(packBytes),
    pinsSha256: sha256Hex(canonicalPins),
    pinnedWasmSha256: WASM_SHA256,
    requireHumanCrafted,
    verdicts: result.verdicts ?? null,
  };
  if (result.ok) {
    return {
      ...base,
      code: 'verified',
      manifestDigestHex: result.manifestDigestHex,
      header: result.header,
      category: result.category,
      parcelId: result.parcelId,
      ageRating: result.ageRating,
      licenseTier: result.licenseTier,
      humanCrafted: result.humanCrafted,
      custodyState: result.custodyState,
    };
  }
  return {
    ...base,
    code: result.code ?? 'verification',
    reason: result.reason ?? 'Pack verification failed.',
  };
}

// Binary SHA-256 Merkle root over ordered 64-hex leaf digests, exactly as the compute endpoints build it: a level
// with an odd count promotes its last node unchanged, a single leaf is its own root, and an empty list has no
// root. This is not the RFC 6962 tree used by provenance chains.
export function merkleRootSha256(leaves) {
  if (!Array.isArray(leaves) || leaves.length === 0 || !leaves.every((leaf) => isLowerHex(leaf, 64))) return null;
  let level = leaves.map(hexToBytes);
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(i + 1 < level.length ? sha256Bytes(concatBytes(level[i], level[i + 1])) : level[i]);
    }
    level = next;
  }
  return Buffer.from(level[0]).toString('hex');
}

// In all three digest checks a missing, null, or malformed signed digest matches nothing.
function jcsMatchesDigest(value, digest) {
  if (!isLowerHex(digest, 64)) return false;
  try {
    return sha256Hex(canonicalize(value)) === digest;
  } catch {
    return false;
  }
}

function textMatchesDigest(value, digest) {
  return isLowerHex(digest, 64) && typeof value === 'string' && !SURROGATE_RE.test(value) && sha256Hex(value) === digest;
}

function bytesMatchDigest(value, byteLength, digest) {
  const bytes = decodeStrictBase64(value);
  return isLowerHex(digest, 64) && bytes !== null && bytes.byteLength === byteLength && sha256Hex(bytes) === digest;
}

// Every shard must be present, in index order, and carry the bytes its signed digest names. The signed Merkle
// root is taken over the sorted shard digests.
function shardsMatchReceipt(receipt, shards) {
  const { n, shard_bytes: shardBytes, shard_digests: digests } = receipt;
  if (!Array.isArray(shards) || !Array.isArray(digests) || shards.length !== n || digests.length !== n) return false;
  for (let index = 0; index < digests.length; index++) {
    const shard = shards[index];
    const signed = digests[index];
    if (!exactFields(shard, ['index', 'data_b64', 'shard_sha256']) || !exactFields(signed, ['index', 'shard_sha256']) ||
        shard.index !== index || signed.index !== index || shard.shard_sha256 !== signed.shard_sha256 ||
        !bytesMatchDigest(shard.data_b64, shardBytes, signed.shard_sha256)) return false;
  }
  const root = merkleRootSha256(digests.map((entry) => entry.shard_sha256).sort());
  return root !== null && root === receipt.merkle_root_sha256;
}

// A scrub receipt signs whether a rehydration map was issued beside it, and the digest of that map exactly when one was.
// Returns what is wrong with that pair, or null when it is sound.
export function scrubMapCommitmentError(receipt) {
  const { rehydration_map_included: included, token_map_sha256: digest } = receipt;
  if (typeof included !== 'boolean') {
    return 'Signed pii_scrub receipt rehydration_map_included must be a boolean.';
  }
  return (included ? isLowerHex(digest, 64) : digest === null)
    ? null
    : 'Signed pii_scrub receipt token_map_sha256 must be a 64-hex digest when rehydration_map_included is true, and null when it is false.';
}

// What a receipt of each kind always states about itself, whatever was asked: an AI proposal is never authoritative and
// never applied to a record, the life-safety check never calls a language model, and model admission neither runs the
// model nor inspects its weights. A decision gate is evaluated in software from inputs nobody checked, a spreadsheet audit and
// a document screening open no file, a payment screening pays nobody and asks no bank, and a sovereignty decision enforces
// nothing. The commerce and agent checks move no money, read no source or content, run and revert nothing, consult no list,
// and leave the decision and the rules to the caller. The API signs each of these as false in every receipt it issues.
const ALWAYS_FALSE = new Map([
  ['ai_proposal_gate', ['authoritative', 'applied_to_record']],
  ['life_safety_redirect', ['llm_invoked']],
  ['model_admission', ['model_executed', 'weights_inspected']],
  ['decision_gate', ['hardware_synthesized', 'inputs_verified_externally']],
  // Retained strictly for offline verification of saved pre-rename historical receipts.
  ['proof_tile', ['hardware_synthesized', 'inputs_verified_externally']],
  ['spreadsheet_audit', ['macros_executed', 'workbook_binary_parsed']],
  ['doc_quarantine', ['document_executed', 'macros_executed', 'raw_bytes_inspected']],
  ['payee_shield', ['payment_initiated', 'bank_cop_queried']],
  ['sovereignty_dial', ['network_enforced', 'model_invoked']],
  ['commerce_margin', ['payment_moved']],
  ['decimal_migration', ['source_code_inspected']],
  ['agent_shield', ['commands_executed', 'network_contacted']],
  ['causal_undo', ['rollback_executed']],
  ['decision_arbiter', ['human_decision_made']],
  ['token_diet', ['content_read', 'content_forwarded']],
  ['licence_verify', ['revocation_list_consulted']],
  ['policy_replay', ['rules_promoted']],
]);

// How the members of a receipt of each kind must agree with each other, whatever was asked. An emergency never reaches the
// model pipeline, a red flag is always an emergency, and an emergency without a declared route goes nowhere.
const isEmergency = (receipt) => receipt.effective_priority === 'life_safety_emergency';
const reachesModel = (receipt) => receipt.dispatch_route === 'model_pipeline';
// A verdict is decided by counts, so each count must be the one its own list gives. A list that is not there counts nothing.
const isListOf = (list, count) => Array.isArray(list) && list.length === count;
const countOf = (list, field, value) => list.filter((entry) => entry?.[field] === value).length;
const hasNoRepeats = (list) => new Set(list).size === list.length;
// Whether list holds each of values once and nothing else.
const listsExactly = (list, values) => list.length === new Set(values).size && values.every((value) => list.includes(value));

// Why a gate can end as it does: the outcome of each reason, and whether the inputs were inside the domain that the rule was
// proved over. Outside it a rule has nothing to say, so it can neither allow nor deny.
const GATE_REASONS = new Map([
  ['predicate_satisfied', ['allow', true]],
  ['predicate_unsatisfied', ['deny', true]],
  ['input_outside_u32_domain', ['refuse_out_of_domain', false]],
  ['domain_guard_failed', ['refuse_out_of_domain', false]],
]);
const LEGACY_TILE_REASONS = new Map([
  ['predicate_satisfied', ['allow', true]],
  ['predicate_unsatisfied', ['deny', true]],
  ['input_outside_u32_domain', ['refuse_liquid', false]],
  ['domain_guard_failed', ['refuse_liquid', false]],
]);

const CELL_REF_RE = /^[A-Z]{1,2}[1-9][0-9]{0,2}$/;
const CELL_KINDS = ['value', 'formula'];
const CELL_STATUSES = ['ok', 'mismatch', 'float_drift', 'error'];
const refsWith = (cells, status) => cells.filter((cell) => cell.status === status).map((cell) => cell.ref);

// Every finding code that the API publishes, each with its one severity. The severity decides the verdict, so a known hazard
// under a milder one is refused. The tests compare both tables with the ones that the API itself uses.
export const DOC_FINDING_SEVERITIES = Object.freeze({
  document_digest_mismatch: 'critical',
  archive_path_traversal: 'critical',
  suspicious_compression_ratio: 'critical',
  active_macro_or_embedded_code: 'critical',
  active_macro_stream: 'critical',
  embedded_ole_or_activex: 'critical',
  pdf_active_action: 'critical',
  external_template_or_object_injection: 'critical',
  unc_or_local_file_target: 'critical',
  executable_uri_scheme: 'critical',
  insecure_external_hyperlink: 'medium',
  external_image_relationship: 'medium',
  dde_or_command_field_code: 'critical',
  remote_beacon_field_code: 'medium',
  obfuscated_field_code: 'medium',
  dangling_citation_span: 'critical',
  citation_offset_out_of_bounds: 'critical',
  citation_digest_mismatch: 'critical',
});
export const PAYEE_FINDING_SEVERITIES = Object.freeze({
  invalid_iban_format: 'critical',
  invalid_iban_checksum: 'critical',
  invalid_uk_rail_format: 'critical',
  invalid_aba_routing_checksum: 'critical',
  invalid_us_account_format: 'critical',
  invisible_chars_in_payee: 'critical',
  mixed_script_or_homoglyph_spoof: 'critical',
  payee_impersonation_bank_mismatch: 'critical',
  lookalike_domain_detected: 'critical',
  bank_change_callback_unverified: 'critical',
  cooling_period_active: 'high',
  second_approver_required: 'high',
  high_value_uncatalogued_payee: 'high',
});
const MAX_DOC_FINDINGS = 256;

// Both rules on finding codes. counts names the signed member that counts the findings of each severity. A severity with
// findings names at least one code, and only a list that was cut leaves room for a code that no listed finding shows.
const findingCodeRules = (published, counts) => {
  const isPublished = (code) => Object.hasOwn(published, code);
  return [
    ['findings whose codes are published ones, each under its published severity', ({ findings }) => findings
      .every(({ code, severity }) => isPublished(code) && published[code] === severity)],
    ['finding_codes that name each code found, and no other, exactly once', (receipt) => {
      const { findings, finding_codes: codes } = receipt;
      return hasNoRepeats(codes) && codes.every(isPublished) && Object.entries(counts).every(([severity, member]) => {
        const listed = findings.filter((finding) => finding.severity === severity).map(({ code }) => code);
        const named = codes.filter((code) => published[code] === severity);
        return (named.length > 0) === (receipt[member] > 0) && listed.every((code) => named.includes(code)) &&
          named.filter((code) => !listed.includes(code)).length <= receipt[member] - listed.length;
      });
    }],
  ];
};

// Every reason to deny that a sovereignty decision settles by its own members, and the case that calls for it. A receipt
// lists such a reason exactly when its case applies. The one other reason depends on the list of allowed countries, which
// the receipt does not repeat, so all that can be asked of it is a destination that was declared.
export const CLASSIFICATIONS = ['public', 'internal', 'confidential', 'restricted'];
const toCloud = (receipt) => receipt.target_provider_class === 'third_party_cloud';
const toProvider = (receipt) => toCloud(receipt) || receipt.target_provider_class === 'sovereign_eu_fabric';
export const leavesTenant = (receipt) => toProvider(receipt) || receipt.action_kind === 'external_share';
const namesCountry = (receipt) => typeof receipt.target_jurisdiction === 'string';
const SETTLED_DENY_REASONS = [
  ['zero_ai_blocks_model_inference', (receipt) => receipt.dial_position === 'zero_ai' && receipt.action_kind === 'model_inference'],
  ['zero_ai_blocks_third_party_cloud', (receipt) => receipt.dial_position === 'zero_ai' && toCloud(receipt)],
  ['local_only_blocks_external_provider', (receipt) => receipt.dial_position === 'local_only' && toProvider(receipt)],
  ['sovereign_fabric_blocks_third_party_cloud', (receipt) => receipt.dial_position === 'sovereign_fabric' && toCloud(receipt)],
  ['restricted_data_blocked_from_third_party_cloud', (receipt) => receipt.dial_position === 'byo_frontier' && toCloud(receipt) &&
    receipt.document_classification === 'restricted'],
  ['target_jurisdiction_undeclared', (receipt) => leavesTenant(receipt) && !namesCountry(receipt)],
  ['effective_risk_tier_exceeds_ceiling', (receipt) => receipt.effective_risk_tier > receipt.max_permitted_risk_tier],
];
const COUNTRY_NOT_ALLOWED = 'target_jurisdiction_not_allowed';
const DENY_REASONS = [...SETTLED_DENY_REASONS.map(([reason]) => reason), COUNTRY_NOT_ALLOWED];

// The largest whole number at or below a quotient, worked out without a rounded division.
const floorDiv = (top, bottom) => {
  const [numerator, denominator] = [BigInt(top), BigInt(bottom)];
  const quotient = numerator / denominator;
  return Number(numerator % denominator < 0n ? quotient - 1n : quotient);
};
// The sum of one count or amount over a list. Anything else in its place, such as true, makes the sum NaN, which equals nothing.
const totalOf = (list, field) => list.reduce((total, entry) => total + (isCount(entry[field]) ? entry[field] : NaN), 0);
const idsOf = (list, field = 'action_id') => list.map((entry) => entry[field]);

// Commerce margin. An article without a landed cost leaves every figure that needs one empty.
const MARGIN_STEPS = [
  'currency_resolved', 'bundles_expanded', 'landed_costs_known', 'discount_allocated_exactly', 'shipping_rule_applied',
  'vat_allocated_by_line', 'tender_kept_apart', 'refunds_conserved', 'margin_floor_held', 'discount_range_solved',
];
const COST_MEMBERS = [
  'total_landed_cost_minor', 'margin_minor', 'margin_bps', 'holds_floor', 'discount_range', 'min_shipping_threshold_repair_minor',
  'min_price_repair_minor',
];
// The largest order that the API accepts, and the most that its goods and its delivery may cost together, in minor units.
const MAX_ORDER_TOTAL_MINOR = 900_000_000_000;
const costsKnown = (receipt) => receipt.unknown_cost_skus.length === 0;
const overRefunded = (receipt) => receipt.refund !== null && receipt.refund.within_order === false;
const marginFindings = (receipt) => [
  ...(costsKnown(receipt) ? [] : ['unknown_landed_cost']),
  ...(overRefunded(receipt) ? ['refund_exceeds_order'] : []),
  ...(receipt.holds_floor === false ? ['margin_below_floor'] : []),
  ...(receipt.min_shipping_threshold_repair_minor === null ? [] : ['free_shipping_margin_cliff']),
];
// The published ranges of the two repairs. A threshold may lie one unit above the largest order.
const isPriceRepair = (value) => isCount(value) && value >= 1 && value <= MAX_ORDER_TOTAL_MINOR;
const isThresholdRepair = (value) => isCount(value) && value >= 1 && value <= MAX_ORDER_TOTAL_MINOR + 1;
// The price repair that a receipt states, against its floor. A figure stands beside found and beside nothing else, so a search that
// ended early can never read like one that found nothing.
const SOUGHT_REPAIRS = ['found', 'not_possible', 'not_settled'];
const repairFits = ({ holds_floor: holds, min_price_repair_minor: price, price_repair_outcome: outcome }) => (holds === false
  ? SOUGHT_REPAIRS.includes(outcome) && (outcome === 'found') === (price !== null)
  : price === null && outcome === (holds === true ? 'not_needed' : 'not_evaluated'));
const stepOutcome = (receipt, name) => receipt.audit_steps.find((entry) => entry.step === name).outcome;

// A decimal text as a whole number of units of 10^-40, so that sums and differences are exact. No receipt states more places,
// and a text that is no plain decimal throws, which breaks the rule that reads it.
const DECIMAL_TEXT_RE = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/;
const SCALED_PLACES = 40;
function scaledDecimal(text) {
  if (typeof text !== 'string' || !DECIMAL_TEXT_RE.test(text)) throw new TypeError('Not a decimal text');
  const [whole, fraction = ''] = text.split('.');
  return BigInt(whole + fraction) * 10n ** BigInt(SCALED_PLACES - fraction.length);
}
const scaledSum = (list, field) => list.reduce((total, entry) => total + scaledDecimal(entry[field]), 0n);
const absolute = (value) => (value < 0n ? -value : value);
// The most decimal places that a result can have. The rule that holds a scale to it is read before any power of ten is taken.
const MAX_MIGRATION_SCALE = 8;
// The difference of two decimal texts, in minor units of a scale and as whole units of 10^-40.
const scaledDrift = (value, reference, scale) => (scaledDecimal(value) - scaledDecimal(reference)) * 10n ** BigInt(scale);

const MIGRATION_CAUSES = [
  'exact_match', 'ieee754_float_drift', 'rounding_mode_divergence', 'scale_or_currency_mismatch', 'value_mismatch',
];

const SHIELD_KINDS = ['command', 'egress', 'payload', 'call_step'];
const SHIELD_DENY_REASONS = [
  'binary_not_allowed', 'shell_wrapper', 'inline_interpreter_code', 'launcher_indirection', 'shell_metacharacter',
  'path_escapes_workspace', 'privilege_escalation', 'malformed_url', 'insecure_scheme', 'unsupported_scheme',
  'credentials_in_url', 'private_or_metadata_address', 'host_not_allowed', 'repeat_limit_exceeded', 'dependency_cycle',
  'depends_on_cycle', 'cascade_depth_exceeded',
];
const SECRET_EXPOSED = 'secret_exposed';
const SECRET_CATEGORIES = [
  'private_key', 'json_web_token', 'cloud_access_key', 'live_api_key', 'source_host_token', 'bearer_token', 'credential_assignment',
];
const MAX_REPORTED_SECRETS = 256;
const exposesSecret = (action) => action.reasons.includes(SECRET_EXPOSED);

// The targets that an undo plan holds back, over all of its conflicts.
const heldTargets = (receipt) => receipt.quarantined_conflicts.flatMap((conflict) => conflict.target_action_ids);
const EXTERNAL_REMEDIES = new Map([['compensatable', 'compensating_action_required'], ['irreversible', 'cannot_be_undone']]);

const CITATION_OUTCOMES = [
  'verified', 'document_not_sealed', 'span_not_sealed', 'span_out_of_range', 'span_splits_character', 'length_mismatch',
  'digest_mismatch', 'quote_at_other_offset', 'quote_not_in_document',
];
const CONFIDENCE_CAP_BPS = 9800;
const MAX_EXACT_DECISIONS = 16;

const DIET_REASONS = [
  'path_not_canonical', 'path_outside_allowed_prefixes', 'sensitivity_blocked_external', 'sensitive_content_in_message',
];
const EXTERNAL_ONLY_REASONS = ['sensitivity_blocked_external', 'sensitive_content_in_message'];

// The verdict that the first failed check of a licence gives, in the order in which the checks are made.
const LICENCE_VERDICTS = new Map([
  ['signature', 'invalid_signature'], ['validity_window', 'expired_or_not_yet_valid'], ['revocation_epoch', 'revoked'],
  ['feature_entitled', 'entitlement_exceeded'], ['seat_ceiling', 'entitlement_exceeded'], ['node_ceiling', 'entitlement_exceeded'],
  ['fingerprint_binding', 'fingerprint_mismatch'],
]);

const isTally = (tally) => isListOf(tally.event_ids, tally.count) && hasNoRepeats(tally.event_ids);
const isWithin = (list, whole) => list.every((entry) => whole.includes(entry));
const isApart = (left, right) => !left.some((entry) => right.includes(entry));
const sharedBy = (left, right) => left.filter((entry) => right.includes(entry)).length;
// An undo plan carries the digest of its own five parts, taken under a prefix that is used for nothing else.
const UNDO_PLAN_DOMAIN = 'presencis/causal-undo-plan/v1\0';

// Every integer that a commerce or agent receipt states, with its published range. The rules below compare most of these members
// with each other, and a few are compared with nothing. In a comparison true counts as 1 and text as the number it spells, so each
// member is also held to its own type and range. The ranges follow the published OpenAPI 3.1 contract, and the tests compare them.
const integerFrom = (least, most) => (value) => Number.isSafeInteger(value) && value >= least && value <= most;
const orNull = (holds) => (value) => value === null || holds(value);
const isShare = integerFrom(0, 10_000);
const isOrderAmount = integerFrom(0, MAX_ORDER_TOTAL_MINOR);
const isTenderAmount = integerFrom(0, 2_000_000_000_000);
const isLineNumber = integerFrom(1, 50);
const isVatRate = integerFrom(0, 5_000);
// A margin can lie far below zero, where nothing but exactness limits it, and never above the whole of the revenue.
const isMarginShare = orNull(integerFrom(Number.MIN_SAFE_INTEGER, 10_000));
const isRecordCount = integerFrom(0, 200);
const isShieldCount = integerFrom(0, 64);
const isUndoCount = integerFrom(0, 200);
const isCitationCount = integerFrom(0, 128);
const isDietTotal = integerFrom(0, 768_000_000_000);
const isEventCount = integerFrom(0, 250);
// Each row gives the objects that a receipt holds at one place, and the integers in every one of them.
const RECEIPT_INTEGERS = new Map([
  ['commerce_margin', [
    [(receipt) => [receipt], {
      minor_unit_exponent: integerFrom(0, 3), margin_floor_bps: isShare, line_count: isLineNumber, list_total_minor: isOrderAmount,
      discount_minor: isOrderAmount, merchandise_minor: isOrderAmount, shipping_fee_minor: isOrderAmount, vat_minor: isOrderAmount,
      net_revenue_minor: isOrderAmount, order_paid_minor: isTenderAmount, gift_card_applied_minor: isTenderAmount,
      other_tender_due_minor: isTenderAmount, total_landed_cost_minor: orNull(isOrderAmount),
      margin_minor: orNull(integerFrom(-MAX_ORDER_TOTAL_MINOR, MAX_ORDER_TOTAL_MINOR)), margin_bps: isMarginShare,
      min_shipping_threshold_repair_minor: orNull(isThresholdRepair), min_price_repair_minor: orNull(isPriceRepair),
    }],
    [(receipt) => receipt.lines, {
      line_no: isLineNumber, quantity: integerFrom(1, 1_000_000), list_minor: isOrderAmount, discount_minor: isOrderAmount,
      vat_rate_bps: isVatRate, vat_minor: isOrderAmount, net_minor: isOrderAmount, landed_cost_minor: orNull(isOrderAmount),
    }],
    [(receipt) => receipt.vat_by_rate, { vat_rate_bps: isVatRate, net_minor: isOrderAmount, vat_minor: isOrderAmount }],
    [(receipt) => (receipt.discount_range === null ? [] : [receipt.discount_range]), {
      evaluated_discount_bps: isShare, max_safe_discount_bps: orNull(isShare), first_breach_discount_bps: orNull(isShare),
      highest_passing_discount_bps: orNull(isShare), free_shipping_ends_at_discount_bps: orNull(isShare),
    }],
    [(receipt) => (receipt.discount_range === null ? [] : receipt.discount_range.boundary_points), {
      discount_bps: isShare, merchandise_minor: isOrderAmount, net_revenue_minor: isOrderAmount, margin_bps: isMarginShare,
    }],
    [(receipt) => (receipt.refund === null ? [] : [receipt.refund]), {
      order_paid_minor: isTenderAmount, prior_refunds_minor: isTenderAmount, requested_refund_minor: isTenderAmount,
      cumulative_refunds_minor: integerFrom(0, 4_000_000_000_000), refundable_before_request_minor: isTenderAmount,
      refundable_after_request_minor: orNull(isTenderAmount), requested_refund_vat_minor: orNull(isTenderAmount),
      requested_refund_net_minor: orNull(isTenderAmount),
    }],
  ]],
  ['decimal_migration', [
    [(receipt) => [receipt], {
      scale: integerFrom(0, MAX_MIGRATION_SCALE), record_count: integerFrom(1, 200), candidate_exact_count: isRecordCount,
      legacy_exact_count: isRecordCount,
    }],
    [(receipt) => [receipt.candidate_cause_counts], Object.fromEntries(MIGRATION_CAUSES.map((cause) => [cause, isRecordCount]))],
  ]],
  ['agent_shield', [
    [(receipt) => [receipt], {
      action_count: integerFrom(1, 64), allowed_count: isShieldCount, redact_count: isShieldCount, denied_count: isShieldCount,
      secret_count: isCount, most_identical_calls: isShieldCount, deepest_cascade: isShieldCount,
    }],
  ]],
  ['causal_undo', [
    [(receipt) => [receipt], {
      action_count: integerFrom(1, 200), target_count: integerFrom(1, 200), reverted_count: isUndoCount, irreversible_count: isUndoCount,
      compensatable_count: isUndoCount,
    }],
  ]],
  ['decision_arbiter', [
    [(receipt) => [receipt], {
      citation_count: isCitationCount, verified_citation_count: isCitationCount,
      confidence_cap_bps: integerFrom(CONFIDENCE_CAP_BPS, CONFIDENCE_CAP_BPS), task_count: integerFrom(1, 64), decision_count: integerFrom(1, 512),
    }],
    [(receipt) => receipt.citations, { byte_start: isCount, byte_end: isCount }],
    [(receipt) => receipt.plans, {
      reviewer_count: integerFrom(1, 128), mean_score_bps: isShare, confidence_bps: integerFrom(0, CONFIDENCE_CAP_BPS),
      blocking_defect_count: integerFrom(0, 128),
    }],
    [(receipt) => receipt.decisions, {
      unlocks_task_count: integerFrom(0, 64), waiting_task_count: integerFrom(1, 64), other_decision_count: integerFrom(0, 512),
    }],
  ]],
  ['token_diet', [
    [(receipt) => [receipt], {
      stale_threshold: integerFrom(0, 100_000), max_context_bytes: integerFrom(1, 1_000_000_000_000), original_bytes: isDietTotal,
      reduced_bytes: isDietTotal, bytes_saved: isDietTotal, reduction_bps: isShare, estimated_tokens_saved: isCount,
      violation_count: integerFrom(0, 640),
    }],
    [(receipt) => [receipt.savings], {
      idle_tool_bytes: isDietTotal, repeated_message_bytes: isDietTotal, repeated_attachment_bytes: isDietTotal, stale_message_bytes: isDietTotal,
    }],
    [(receipt) => receipt.repeated_attachments, { index: integerFrom(0, 127), kept_index: integerFrom(0, 127) }],
    [(receipt) => receipt.violations, { index: integerFrom(0, 511) }],
  ]],
  ['licence_verify', [[(receipt) => [receipt], { seats_remaining: isCount, nodes_remaining: isCount }]]],
  ['policy_replay', [
    [(receipt) => [receipt], {
      max_allowed_flips: isEventCount, max_false_negatives: isEventCount, total_events: integerFrom(1, 250), reviewed_events: isEventCount,
      unchanged_count: isEventCount, total_flips: isEventCount, flip_rate_bps: isShare, false_positives: isEventCount,
      false_negatives: isEventCount, historical_false_positives: isEventCount, historical_false_negatives: isEventCount,
      incident_prevented_count: isEventCount, incident_introduced_count: isEventCount, default_decision_count: isEventCount,
      unanswered_condition_count: isCount,
    }],
    [(receipt) => [receipt.allow_to_deny_flips, receipt.deny_to_allow_flips], { count: isEventCount }],
    [(receipt) => receipt.rule_matches, { matched_event_count: isEventCount }],
  ]],
]);
const integersHold = (receipt) => (RECEIPT_INTEGERS.get(receipt.kind) ?? []).every(([entriesOf, members]) =>
  entriesOf(receipt).every((entry) => Object.entries(members).every(([name, holds]) => holds(entry[name]))));

const CONSISTENCY_RULES = new Map([
  ['life_safety_redirect', [
    ['the same route in verdict and dispatch_route', (receipt) => receipt.verdict === receipt.dispatch_route],
    ['emergency_route_declared as true or false', (receipt) => typeof receipt.emergency_route_declared === 'boolean'],
    ['red_flag_categories as a list', (receipt) => Array.isArray(receipt.red_flag_categories)],
    ['forbidden_capabilities as a list', (receipt) => Array.isArray(receipt.forbidden_capabilities)],
    ['a route other than model_pipeline when it lists a red flag',
      (receipt) => receipt.red_flag_categories.length === 0 || !reachesModel(receipt)],
    ['a route other than model_pipeline for an emergency, and only for an emergency',
      (receipt) => isEmergency(receipt) === !reachesModel(receipt)],
    ['refused_fail_closed and hops: 0 for an emergency without a declared route',
      (receipt) => !isEmergency(receipt) || receipt.emergency_route_declared ||
        (receipt.dispatch_route === 'refused_fail_closed' && receipt.hops === 0)],
  ]],
  // A rule with nothing to say leaves the whole chain undecided, even beside a denial.
  ['decision_gate', [
    ['schema: presencis-decision-gate-v1', (receipt) => receipt.schema === 'presencis-decision-gate-v1'],
    ['steps as a list of step_count entries, at least one', (receipt) => receipt.step_count >= 1 && isListOf(receipt.steps, receipt.step_count)],
    ['allow_count, deny_count, and out_of_domain_count that add up to step_count and match the outcomes in steps', (receipt) => {
      const { steps, step_count: total, allow_count: allowed, deny_count: denied, out_of_domain_count: undecided } = receipt;
      return allowed + denied + undecided === total && countOf(steps, 'outcome', 'allow') === allowed &&
        countOf(steps, 'outcome', 'deny') === denied && countOf(steps, 'outcome', 'refuse_out_of_domain') === undecided;
    }],
    ['a reason in every step that fits its outcome and in_proved_domain, where only refuse_out_of_domain stands outside the proved domain',
      (receipt) => receipt.steps.every((step) => {
        const [outcome, inDomain] = GATE_REASONS.get(step.reason) ?? [];
        return step.outcome === outcome && step.in_proved_domain === inDomain;
      })],
    ['the mode that step_count gives',
      (receipt) => receipt.mode === (receipt.step_count === 1 ? 'single_gate' : 'chained_gates')],
    ['gate_chain_sha256 as a 64-character lowercase hex digest', (receipt) => isLowerHex(receipt.gate_chain_sha256, 64)],
    ['fallback_required exactly when out_of_domain_count is above zero',
      (receipt) => receipt.fallback_required === (receipt.out_of_domain_count > 0)],
    ['the verdict that its counts give', (receipt) => receipt.verdict === (receipt.out_of_domain_count > 0
      ? 'fallback_required'
      : receipt.allow_count === receipt.step_count ? 'all_gates_allow' : 'gate_denied')],
  ]],
  // Retained strictly for offline verification of saved historical pre-rename receipts.
  ['proof_tile', [
    ['schema: presencis-proof-tile-v1', (receipt) => receipt.schema === 'presencis-proof-tile-v1'],
    ['steps as a list of step_count entries, at least one', (receipt) => receipt.step_count >= 1 && isListOf(receipt.steps, receipt.step_count)],
    ['allow_count, deny_count, and liquid_count that add up to step_count and match the outcomes in steps', (receipt) => {
      const { steps, step_count: total, allow_count: allowed, deny_count: denied, liquid_count: liquid } = receipt;
      return allowed + denied + liquid === total && countOf(steps, 'outcome', 'allow') === allowed &&
        countOf(steps, 'outcome', 'deny') === denied && countOf(steps, 'outcome', 'refuse_liquid') === liquid;
    }],
    ['a reason in every step that fits its outcome and in_proved_domain, where only refuse_liquid stands outside the proved domain',
      (receipt) => receipt.steps.every((step) => {
        const [outcome, inDomain] = LEGACY_TILE_REASONS.get(step.reason) ?? [];
        return step.outcome === outcome && step.in_proved_domain === inDomain;
      })],
    ['the mode that step_count gives',
      (receipt) => receipt.mode === (receipt.step_count === 1 ? 'single_tile' : 'combinatory_weave')],
    ['weave_chain_sha256 as a 64-character lowercase hex digest', (receipt) => isLowerHex(receipt.weave_chain_sha256, 64)],
    ['liquid_fallback_required exactly when liquid_count is above zero',
      (receipt) => receipt.liquid_fallback_required === (receipt.liquid_count > 0)],
    ['the verdict that its counts give', (receipt) => receipt.verdict === (receipt.liquid_count > 0
      ? 'liquid_fallback_required'
      : receipt.allow_count === receipt.step_count ? 'all_tiles_allow' : 'tile_denied')],
  ]],
  // A cell can be both wrong and drifted. Its status then says mismatch, and both lists name it.
  ['spreadsheet_audit', [
    ['cells as a list of cell_count entries, at least one', (receipt) => receipt.cell_count >= 1 && isListOf(receipt.cells, receipt.cell_count)],
    ['a different ref, a known kind, and a known status for every cell', ({ cells }) => hasNoRepeats(cells.map((cell) => cell.ref)) &&
      cells.every(({ ref, kind, status }) => typeof ref === 'string' && CELL_REF_RE.test(ref) && CELL_KINDS.includes(kind) &&
        CELL_STATUSES.includes(status))],
    ['an error_code for each cell in error and for no other, and an exact_decimal for every other cell',
      ({ cells }) => cells.every((cell) => (cell.status === 'error') === (cell.exact_decimal === null) &&
        (cell.status === 'error') === (typeof cell.error_code === 'string'))],
    ['the formula_count that its cells give', (receipt) => receipt.formula_count === countOf(receipt.cells, 'kind', 'formula')],
    ['cycle_paths as a list', (receipt) => Array.isArray(receipt.cycle_paths)],
    ['error_cells as a list of error_count entries', (receipt) => isListOf(receipt.error_cells, receipt.error_count)],
    ['mismatch_cells as a list of mismatch_count entries', (receipt) => isListOf(receipt.mismatch_cells, receipt.mismatch_count)],
    ['float_drift_cells as a list of float_drift_count entries', (receipt) => isListOf(receipt.float_drift_cells, receipt.float_drift_count)],
    ['error_cells and mismatch_cells that name the cells with those statuses',
      (receipt) => listsExactly(receipt.error_cells, refsWith(receipt.cells, 'error')) &&
        listsExactly(receipt.mismatch_cells, refsWith(receipt.cells, 'mismatch'))],
    ['float_drift_cells that name every cell with that status, and beside them only cells that are listed as wrong as well',
      ({ cells, float_drift_cells: drifted, mismatch_cells: wrong }) => hasNoRepeats(drifted) &&
        listsExactly(drifted.filter((ref) => !wrong.includes(ref)), refsWith(cells, 'float_drift'))],
    ['the verdict that its counts give', (receipt) => receipt.verdict === (receipt.error_count > 0 || receipt.mismatch_count > 0
      ? 'audit_failed'
      : receipt.float_drift_count > 0 ? 'float_drift_detected' : 'verified_exact')],
  ]],
  // The list is cut at its limit with the critical findings first. The counts are never cut.
  ['doc_quarantine', [
    ['findings as a list of at most 256 entries', (receipt) => Array.isArray(receipt.findings) && receipt.findings.length <= MAX_DOC_FINDINGS],
    ['finding_codes as a list', (receipt) => Array.isArray(receipt.finding_codes)],
    ['critical_count, medium_count, total_finding_count, and findings_truncated that match findings', (receipt) => {
      const { findings, critical_count: critical, medium_count: medium, total_finding_count: total } = receipt;
      const listed = countOf(findings, 'severity', 'critical');
      return isCount(critical) && isCount(medium) && total === critical + medium &&
        receipt.findings_truncated === (total > MAX_DOC_FINDINGS) && findings.length === Math.min(total, MAX_DOC_FINDINGS) &&
        listed === Math.min(critical, MAX_DOC_FINDINGS) && countOf(findings, 'severity', 'medium') === findings.length - listed;
    }],
    ...findingCodeRules(DOC_FINDING_SEVERITIES, { critical: 'critical_count', medium: 'medium_count' }),
    // A quotation of part of a span is held to its position alone. It counts as verified, and subspan_bound counts it again.
    ['a citation_summary whose verified and failed add up to total, with subspan_bound counted within verified', ({ citation_summary: summary }) => {
      const { total, verified, subspan_bound: subspans, failed } = summary;
      return [total, verified, subspans, failed].every(isCount) && verified + failed === total && subspans <= verified;
    }],
    ['a critical finding for every failed citation', (receipt) => receipt.citation_summary.failed <= receipt.critical_count],
    ['a critical finding when digest_check is mismatch', (receipt) => receipt.digest_check !== 'mismatch' || receipt.critical_count > 0],
    ['the verdict that its counts give', (receipt) => receipt.verdict === (receipt.critical_count > 0
      ? 'reject'
      : receipt.medium_count > 0 ? 'quarantine' : 'admit')],
  ]],
  ['payee_shield', [
    ['findings as a list', (receipt) => Array.isArray(receipt.findings)],
    ['finding_codes as a list', (receipt) => Array.isArray(receipt.finding_codes)],
    ['critical_count and high_count that match findings',
      (receipt) => countOf(receipt.findings, 'severity', 'critical') === receipt.critical_count &&
        countOf(receipt.findings, 'severity', 'high') === receipt.high_count &&
        receipt.findings.length === receipt.critical_count + receipt.high_count],
    ...findingCodeRules(PAYEE_FINDING_SEVERITIES, { critical: 'critical_count', high: 'high_count' }),
    // Coordinates that fail their own check are always a critical finding, and a wait that is not over always holds the payment.
    ['rail_valid as true or false, and a critical finding when it is false',
      (receipt) => typeof receipt.rail_valid === 'boolean' && (receipt.rail_valid || receipt.critical_count > 0)],
    ['cooling_satisfied as true, false, or null, and cooling_period_active with a high finding when it is false',
      ({ cooling_satisfied: cooled, finding_codes: codes, high_count: high }) => cooled === null || cooled === true ||
        (cooled === false && codes.includes('cooling_period_active') && high > 0)],
    ['the verdict that its counts give', (receipt) => receipt.verdict === (receipt.critical_count > 0
      ? 'block_payment'
      : receipt.high_count > 0 ? 'hold_for_verification' : 'clear_to_proceed')],
    // cooling_satisfied is null when no change of bank details was declared. Nothing then explains a known name with another
    // account, and the API always blocks that payment.
    ['payee_impersonation_bank_mismatch and block_payment for matched_name_rail_changed when cooling_satisfied is null',
      ({ directory_match: standing, cooling_satisfied: cooled, finding_codes: codes, critical_count: critical, verdict }) =>
        standing !== 'matched_name_rail_changed' || cooled !== null ||
        (codes.includes('payee_impersonation_bank_mismatch') && critical > 0 && verdict === 'block_payment')],
  ]],
  // The strictest list that holds a reason decides, whichever others hold one too.
  ['sovereignty_dial', [
    ...['deny_reasons', 'redaction_reasons', 'confirmation_reasons']
      .map((field) => [`${field} as a list`, (receipt) => Array.isArray(receipt[field])]),
    ['the classification_rank of its document_classification', (receipt) => CLASSIFICATIONS.includes(receipt.document_classification) &&
      receipt.classification_rank === CLASSIFICATIONS.indexOf(receipt.document_classification)],
    ['an effective_risk_tier no lower than its classification_rank, and a max_permitted_risk_tier, as whole numbers',
      ({ effective_risk_tier: tier, max_permitted_risk_tier: ceiling, classification_rank: rank }) => isCount(tier) &&
        isCount(ceiling) && tier >= rank],
    ['deny_reasons that are all known, with none repeated',
      ({ deny_reasons: reasons }) => hasNoRepeats(reasons) && reasons.every((reason) => DENY_REASONS.includes(reason))],
    ...SETTLED_DENY_REASONS.map(([reason, applies]) => [`${reason} in deny_reasons exactly when the decision it describes calls for it`,
      (receipt) => receipt.deny_reasons.includes(reason) === applies(receipt)]),
    [`${COUNTRY_NOT_ALLOWED} in deny_reasons only for a declared destination outside the tenant`,
      (receipt) => !receipt.deny_reasons.includes(COUNTRY_NOT_ALLOWED) || (leavesTenant(receipt) && namesCountry(receipt))],
    ['the verdict that its reasons give', (receipt) => receipt.verdict === (receipt.deny_reasons.length > 0
      ? 'deny'
      : receipt.redaction_reasons.length > 0
        ? 'require_redaction'
        : receipt.confirmation_reasons.length > 0 ? 'require_confirmation' : 'allow')],
  ]],
  ['commerce_margin', [
    ['lines as a list of line_count entries, at least one',
      (receipt) => receipt.line_count >= 1 && isListOf(receipt.lines, receipt.line_count)],
    ['line figures that add up to list_total_minor, discount_minor, and merchandise_minor',
      (receipt) => totalOf(receipt.lines, 'list_minor') === receipt.list_total_minor &&
      totalOf(receipt.lines, 'discount_minor') === receipt.discount_minor &&
      receipt.list_total_minor - receipt.discount_minor === receipt.merchandise_minor],
    ['vat_by_rate that adds up to vat_minor, net_revenue_minor, and order_paid_minor',
      (receipt) => totalOf(receipt.vat_by_rate, 'vat_minor') === receipt.vat_minor &&
      totalOf(receipt.vat_by_rate, 'net_minor') === receipt.net_revenue_minor &&
      receipt.net_revenue_minor + receipt.vat_minor === receipt.order_paid_minor],
    ['a gift card and a remainder that add up to order_paid_minor',
      (receipt) => isCount(receipt.gift_card_applied_minor) && isCount(receipt.other_tender_due_minor) &&
      receipt.gift_card_applied_minor + receipt.other_tender_due_minor === receipt.order_paid_minor],
    ['no cost, margin, or discount range when unknown_cost_skus names an article, and a cost for every line otherwise',
      (receipt) => receipt.lines.every((line) => line.landed_cost_minor === null || isCount(line.landed_cost_minor)) &&
      receipt.lines.every((line) => isCount(line.landed_cost_minor)) === costsKnown(receipt) &&
      (costsKnown(receipt)
        ? isCount(receipt.total_landed_cost_minor) && receipt.total_landed_cost_minor >= totalOf(receipt.lines, 'landed_cost_minor') &&
          typeof receipt.holds_floor === 'boolean'
        : COST_MEMBERS.every((name) => receipt[name] === null))],
    // The known costs count towards the limit even where another one is missing and no total is given.
    [`landed costs of at most ${MAX_ORDER_TOTAL_MINOR} minor units, line by line and in total`, (receipt) =>
      receipt.lines.reduce((total, line) => total + (line.landed_cost_minor ?? 0), 0) <= MAX_ORDER_TOTAL_MINOR &&
      (receipt.total_landed_cost_minor === null || receipt.total_landed_cost_minor <= MAX_ORDER_TOTAL_MINOR)],
    // The floor is what was asked for, so it is stated even where a cost is unknown and nothing can be held to it.
    ['the margin that net_revenue_minor and total_landed_cost_minor give, and holds_floor to match', (receipt) => {
      if (!isCount(receipt.margin_floor_bps) || receipt.margin_floor_bps > 10_000) return false;
      if (!costsKnown(receipt)) return true;
      const { net_revenue_minor: net, total_landed_cost_minor: cost, margin_floor_bps: floor } = receipt;
      return receipt.margin_minor === net - cost &&
        receipt.margin_bps === (net > 0 ? floorDiv(10_000 * (net - cost), net) : null) &&
        receipt.holds_floor === (BigInt(net) * BigInt(10_000 - floor) >= 10_000n * BigInt(cost));
    }],
    ['a refund that adds up, and within_order only up to order_paid_minor',
      ({ refund, order_paid_minor: paid }) => refund === null || (refund.order_paid_minor === paid &&
      [refund.prior_refunds_minor, refund.requested_refund_minor].every(isCount) &&
      refund.cumulative_refunds_minor === refund.prior_refunds_minor + refund.requested_refund_minor &&
      refund.within_order === (refund.cumulative_refunds_minor <= paid))],
    [`repairs only for an order below its floor, a threshold repair one unit above merchandise_minor, and a price repair from 1 to ${MAX_ORDER_TOTAL_MINOR}`,
      ({ holds_floor: holds, merchandise_minor: total, min_shipping_threshold_repair_minor: threshold,
      min_price_repair_minor: price, free_shipping_applied: free }) => (holds === false || (threshold === null && price === null)) &&
      (threshold === null || (free === true && isThresholdRepair(threshold) && threshold === total + 1)) &&
      (price === null || isPriceRepair(price))],
    ['a price_repair_outcome that fits holds_floor, with min_price_repair_minor exactly when it is found', repairFits],
    ['a max_safe_discount_bps that ends right before first_breach_discount_bps',
      ({ discount_range: range }) => range === null || ((range.first_breach_discount_bps === null ||
        (isCount(range.first_breach_discount_bps) && range.first_breach_discount_bps <= 10_000)) && range.max_safe_discount_bps ===
      (range.first_breach_discount_bps === null ? 10_000 : range.first_breach_discount_bps === 0 ? null : range.first_breach_discount_bps - 1))],
    ['finding_codes that name each finding, and no other, exactly once',
      (receipt) => listsExactly(receipt.finding_codes, marginFindings(receipt))],
    ['the ten audit_steps in their published order, with outcomes that fit the figures',
      (receipt) => isListOf(receipt.audit_steps, MARGIN_STEPS.length) &&
      receipt.audit_steps.every((entry, index) => entry.step === MARGIN_STEPS[index]) &&
      stepOutcome(receipt, 'landed_costs_known') === (costsKnown(receipt) ? 'pass' : 'fail') &&
      stepOutcome(receipt, 'refunds_conserved') === (receipt.refund === null ? 'not_applicable' : overRefunded(receipt) ? 'fail' : 'pass') &&
      stepOutcome(receipt, 'margin_floor_held') === (receipt.holds_floor === null ? 'not_evaluated' : receipt.holds_floor ? 'pass' : 'fail')],
    ['the verdict that its findings give', (receipt) => receipt.verdict === (!costsKnown(receipt) ? 'unknown_cost_refused'
      : overRefunded(receipt) ? 'refund_exceeds_order' : receipt.holds_floor === false ? 'margin_breach' : 'margin_safe')],
  ]],
  ['decimal_migration', [
    ['records as a list of record_count entries, at least one, each with a record_id of its own',
      (receipt) => receipt.record_count >= 1 && isListOf(receipt.records, receipt.record_count) &&
      hasNoRepeats(idsOf(receipt.records, 'record_id'))],
    ['a known root_cause that stands among consistent_causes, and matched_rounding_mode only for rounding_mode_divergence',
      (receipt) => receipt.records.every((record) => {
      const { root_cause: cause, consistent_causes: causes, matched_rounding_mode: way } = record;
      return MIGRATION_CAUSES.includes(record.legacy_root_cause) && causes.every((entry) => MIGRATION_CAUSES.includes(entry)) &&
        causes.includes(cause) && causes.includes('exact_match') === (cause === 'exact_match' && causes.length === 1) &&
        (way !== null) === (cause === 'rounding_mode_divergence') && way !== receipt.rounding_mode;
    })],
    ['no drift for a result that matches exactly', (receipt) => receipt.records.every((record) =>
      (record.root_cause !== 'exact_match' || record.candidate_drift_minor === '0') &&
      (record.legacy_root_cause !== 'exact_match' || record.legacy_drift_minor === '0'))],
    ['counts of each cause that match its records', (receipt) => MIGRATION_CAUSES.every((cause) =>
      receipt.candidate_cause_counts[cause] === countOf(receipt.records, 'root_cause', cause)) &&
      receipt.candidate_exact_count === countOf(receipt.records, 'root_cause', 'exact_match') &&
      receipt.legacy_exact_count === countOf(receipt.records, 'legacy_root_cause', 'exact_match')],
    ['sums_conserved exactly when neither total has drifted, and no absolute drift exactly when no record has',
      (receipt) => receipt.sums_conserved ===
      (receipt.cumulative_candidate_drift_minor === '0' && receipt.cumulative_legacy_drift_minor === '0') &&
      (receipt.absolute_candidate_drift_minor === '0') === receipt.records.every((record) => record.candidate_drift_minor === '0')],
    ['sums that its records add up to, and sums_conserved exactly when all three are equal', (receipt) => {
      const [candidate, legacy, reference] = ['candidate_sum', 'legacy_sum', 'reference_sum'].map((name) => scaledDecimal(receipt[name]));
      return candidate === scaledSum(receipt.records, 'candidate_output') && legacy === scaledSum(receipt.records, 'legacy_output') &&
        reference === scaledSum(receipt.records, 'exact_reference') &&
        receipt.sums_conserved === (candidate === legacy && legacy === reference);
    }],
    [`a scale from 0 to ${MAX_MIGRATION_SCALE}`, ({ scale }) => isCount(scale) && scale <= MAX_MIGRATION_SCALE],
    ['the drift in minor units that each result and each total gives', (receipt) => {
      const { records, scale, reference_sum: reference } = receipt;
      const drifts = records.map((record) => scaledDrift(record.candidate_output, record.exact_reference, scale));
      return records.every((record, index) => scaledDecimal(record.candidate_drift_minor) === drifts[index] &&
        scaledDecimal(record.legacy_drift_minor) === scaledDrift(record.legacy_output, record.exact_reference, scale)) &&
        scaledDecimal(receipt.cumulative_candidate_drift_minor) === scaledDrift(receipt.candidate_sum, reference, scale) &&
        scaledDecimal(receipt.cumulative_legacy_drift_minor) === scaledDrift(receipt.legacy_sum, reference, scale) &&
        scaledDecimal(receipt.absolute_candidate_drift_minor) === drifts.map(absolute).reduce((total, drift) => total + drift, 0n);
    }],
    ['the verdict that its counts give', (receipt) => receipt.verdict === (receipt.candidate_exact_count === receipt.record_count &&
      receipt.legacy_exact_count === receipt.record_count ? 'equivalent' : 'drift_detected')],
  ]],
  ['agent_shield', [
    ['actions as a list of action_count entries, at least one, each of a known kind with an action_id of its own',
      (receipt) => receipt.action_count >= 1 && isListOf(receipt.actions, receipt.action_count) &&
      hasNoRepeats(idsOf(receipt.actions)) && receipt.actions.every((action) => SHIELD_KINDS.includes(action.kind))],
    ['a decision in every action that its reasons give',
      (receipt) => receipt.actions.every(({ decision, reasons }) => hasNoRepeats(reasons) &&
      reasons.every((reason) => reason === SECRET_EXPOSED || SHIELD_DENY_REASONS.includes(reason)) &&
      decision === (reasons.some((reason) => reason !== SECRET_EXPOSED) ? 'deny' : reasons.length > 0 ? 'redact_required' : 'allow'))],
    ['allowed_count, redact_count, and denied_count that match the decisions in actions',
      (receipt) => receipt.allowed_count === countOf(receipt.actions, 'decision', 'allow') &&
      receipt.redact_count === countOf(receipt.actions, 'decision', 'redact_required') &&
      receipt.denied_count === countOf(receipt.actions, 'decision', 'deny')],
    ['reason_codes that name each reason found, and no other, exactly once',
      (receipt) => listsExactly(receipt.reason_codes, receipt.actions.flatMap((action) => action.reasons))],
    ['secrets as a list of secret_count entries, cut at 256, each a digest in an action that lists secret_exposed', (receipt) => {
      const { actions, secrets, secret_count: count, secrets_truncated: cut } = receipt;
      return isCount(count) && isListOf(secrets, Math.min(count, MAX_REPORTED_SECRETS)) && cut === (count > MAX_REPORTED_SECRETS) &&
        secrets.every((secret) => isLowerHex(secret.sha256, 64) && SECRET_CATEGORIES.includes(secret.category) &&
          actions.some((action) => action.action_id === secret.action_id && exposesSecret(action))) &&
        (cut || actions.every((action) => !exposesSecret(action) || idsOf(secrets).includes(action.action_id)));
    }],
    ['cyclic_action_ids that name the actions with dependency_cycle, and no other', (receipt) => listsExactly(receipt.cyclic_action_ids,
      idsOf(receipt.actions.filter((action) => action.reasons.includes('dependency_cycle'))))],
    ['the verdict that its strictest decision gives',
      (receipt) => receipt.verdict === (receipt.denied_count > 0 ? 'deny' : receipt.redact_count > 0 ? 'redact_required' : 'allow')],
  ]],
  ['causal_undo', [
    ['reversals, conflicts, and outside effects that add up to target_count, each action once', (receipt) => {
      const planned = [...idsOf(receipt.revert_in_order), ...heldTargets(receipt), ...idsOf(receipt.external_effects)];
      return receipt.reverted_count === receipt.revert_in_order.length && receipt.target_count === planned.length &&
        planned.length >= 1 && isCount(receipt.action_count) && planned.length <= receipt.action_count && hasNoRepeats(planned);
    }],
    ['a remedy for every outside effect that fits its reversibility, and counts to match',
      ({ external_effects: effects, irreversible_count: lost, compensatable_count: open }) =>
      effects.every((effect) => EXTERNAL_REMEDIES.has(effect.reversibility) && effect.remedy === EXTERNAL_REMEDIES.get(effect.reversibility)) &&
      lost === countOf(effects, 'reversibility', 'irreversible') && open === countOf(effects, 'reversibility', 'compensatable')],
    // The newest target of a resource is held back by something other than the targets of the same resource. A reversed action
    // no longer stands in the way of anything.
    ['one conflict for every resource, with its targets and an action that blocks them', (receipt) => {
      const { quarantined_conflicts: conflicts, revert_in_order: reverted } = receipt;
      return hasNoRepeats(idsOf(conflicts, 'resource')) && conflicts.every((conflict) => {
        const { target_action_ids: held, blocker_action_ids: blockers } = conflict;
        return held.length > 0 && hasNoRepeats(blockers) && !isWithin(blockers, held) && isApart(blockers, idsOf(reverted));
      });
    }],
    ['a reversed action behind everything to recompute', ({ recompute_required: { actions, artifacts }, revert_in_order: reverted }) =>
      actions.every((action) => action.caused_by.length > 0 && isWithin(action.caused_by, idsOf(reverted))) &&
      artifacts.every((artifact) => artifact.derived_by.length > 0)],
    ['plan_sha256 as the digest of its own plan', (receipt) => {
      const { revert_in_order, quarantined_conflicts, preserved_siblings, recompute_required, external_effects } = receipt;
      return receipt.plan_sha256 === sha256Hex(UNDO_PLAN_DOMAIN + canonicalize({
        revert_in_order, quarantined_conflicts, preserved_siblings, recompute_required, external_effects,
      }));
    }],
    ['the verdict that its plan gives', (receipt) => {
      const { actions, artifacts } = receipt.recompute_required;
      return receipt.verdict === (receipt.irreversible_count > 0 ? 'irreversible_effects_present'
        : receipt.quarantined_conflicts.length > 0 ? 'conflict_quarantined'
          : actions.length + artifacts.length + receipt.external_effects.length > 0 ? 'rollback_with_recompute' : 'clean_rollback');
    }],
  ]],
  ['decision_arbiter', [
    ['citations as a list of citation_count entries with known outcomes, and verified_citation_count to match',
      (receipt) => isListOf(receipt.citations, receipt.citation_count) &&
      hasNoRepeats(idsOf(receipt.citations, 'citation_id')) &&
      receipt.citations.every((citation) => CITATION_OUTCOMES.includes(citation.outcome)) &&
      receipt.verified_citation_count === countOf(receipt.citations, 'outcome', 'verified')],
    ['a confidence in every plan that is capped at 9800 basis points, and 0 beside a blocking defect',
      (receipt) => receipt.confidence_cap_bps === CONFIDENCE_CAP_BPS &&
      receipt.plans.every((plan) => {
        const { mean_score_bps: mean, blocking_defect_count: defects, blocked } = plan;
        return [mean, defects, plan.reviewer_count].every(isCount) && mean <= 10_000 && defects <= plan.reviewer_count && blocked === (defects > 0) &&
          plan.confidence_bps === (blocked ? 0 : Math.min(mean, CONFIDENCE_CAP_BPS)) &&
          plan.confidence_capped === (!blocked && mean > CONFIDENCE_CAP_BPS);
      })],
    ['plans without a blocking defect first, and the first of them in leading_plan_id', ({ plans, leading_plan_id: leading }) =>
      plans.every((plan, index) => index === 0 || plan.blocked || !plans[index - 1].blocked) &&
      leading === (plans.length > 0 && !plans[0].blocked ? plans[0].plan_id : null)],
    ['decisions as a list of decision_count entries, at least one, with the first in top_unlocking_decision_id', (receipt) => {
      const { decisions, decision_count: count, task_count: tasks, top_unlocked_task_ids: freed } = receipt;
      return count >= 1 && isCount(tasks) && isListOf(decisions, count) && hasNoRepeats(idsOf(decisions, 'decision_id')) &&
        decisions.every((decision) => isCount(decision.unlocks_task_count) && isCount(decision.waiting_task_count) &&
          decision.unlocks_task_count <= decision.waiting_task_count && decision.waiting_task_count <= tasks) &&
        receipt.top_unlocking_decision_id === decisions[0].decision_id && isListOf(freed, decisions[0].unlocks_task_count);
    }],
    ['covering_decision_ids taken from its decisions, by the method that their number calls for',
      ({ covering_decision_ids: covering, covering_method: method, decisions }) =>
      covering.length > 0 && hasNoRepeats(covering) && isWithin(covering, idsOf(decisions, 'decision_id')) &&
      method === (decisions.length <= MAX_EXACT_DECISIONS ? 'exact' : 'greedy')],
    ['the verdict that its citations and plans give',
      (receipt) => receipt.verdict === (receipt.verified_citation_count < receipt.citation_count ? 'citation_mismatch'
      : receipt.plans.some((plan) => plan.blocked) ? 'blocking_defect_flagged' : 'verified_compressed')],
  ]],
  ['token_diet', [
    ['savings that add up to bytes_saved, and sizes to match',
      ({ savings, bytes_saved: saved, original_bytes: before, reduced_bytes: after }) =>
      [savings.idle_tool_bytes, savings.repeated_message_bytes, savings.repeated_attachment_bytes, savings.stale_message_bytes]
        .reduce((total, bytes) => total + (isCount(bytes) ? bytes : NaN), 0) === saved && [saved, before, after].every(isCount) &&
      before - saved === after],
    ['the reduction_bps and estimated_tokens_saved that bytes_saved gives',
      ({ bytes_saved: saved, original_bytes: before, reduction_bps: share, estimated_tokens_saved: tokens }) =>
      share === (before === 0 ? 0 : floorDiv(BigInt(saved) * 10_000n, before)) && tokens === Math.floor(saved / 4)],
    ['fits_context exactly when reduced_bytes is within max_context_bytes',
      (receipt) => isCount(receipt.max_context_bytes) && receipt.fits_context === (receipt.reduced_bytes <= receipt.max_context_bytes)],
    ['violations as a list of violation_count entries, each with a known reason that its destination allows',
      (receipt) => isListOf(receipt.violations, receipt.violation_count) &&
      receipt.violations.every(({ reasons }) => reasons.length > 0 && hasNoRepeats(reasons) && isWithin(reasons, DIET_REASONS) &&
        (receipt.escalation_target === 'external_frontier' || !reasons.some((reason) => EXTERNAL_ONLY_REASONS.includes(reason))))],
    ['the verdict that its violations and its size give',
      (receipt) => receipt.verdict === (receipt.violation_count > 0 ? 'forwarding_denied'
      : receipt.fits_context ? 'allow_reduced' : 'over_budget_after_diet')],
  ]],
  ['licence_verify', [
    ['issuer_key_source: caller_supplied', (receipt) => receipt.issuer_key_source === 'caller_supplied'],
    ['the seven checks in their published order, with not_applicable only for a licence without a fingerprint',
      ({ checks, fingerprint_bound: bound }) => typeof bound === 'boolean' &&
      isListOf(checks, LICENCE_VERDICTS.size) && [...LICENCE_VERDICTS.keys()].every((name, index) => checks[index].check === name &&
        (name === 'fingerprint_binding' && !bound ? checks[index].outcome === 'not_applicable' : ['pass', 'fail'].includes(checks[index].outcome)))],
    ['failed_checks that name each check that failed, and no other, exactly once', (receipt) => listsExactly(receipt.failed_checks,
      idsOf(receipt.checks.filter((entry) => entry.outcome === 'fail'), 'check'))],
    ['claims_authenticated exactly when the signature check passed',
      (receipt) => receipt.claims_authenticated === (receipt.checks[0].outcome === 'pass')],
    // The receipt repeats the end of the licence and not its beginning. When it does state a not_before, that counts as well.
    ['a validity_window that passes only from not_before to expires_at', (receipt) => {
      const { evaluated_at: evaluated, expires_at: ends, not_before: starts } = receipt;
      return Number.isFinite(timestamp(evaluated)) && Number.isFinite(timestamp(ends)) &&
        (receipt.checks[1].outcome !== 'pass' || (compareTime(evaluated, ends) <= 0 &&
          (starts === undefined || compareTime(evaluated, starts) >= 0)));
    }],
    ['the verdict that its first failed check gives', (receipt) => receipt.verdict === (LICENCE_VERDICTS.get(
      receipt.checks.find((entry) => entry.outcome === 'fail')?.check) ?? 'valid')],
  ]],
  ['policy_replay', [
    ['flips that add up to total_flips, unchanged_count, and flip_rate_bps', (receipt) => {
      const { allow_to_deny_flips: tightened, deny_to_allow_flips: loosened, total_flips: flips, total_events: events } = receipt;
      return events >= 1 && isTally(tightened) && isTally(loosened) && tightened.count + loosened.count === flips && flips <= events &&
        receipt.unchanged_count === events - flips && receipt.flip_rate_bps === floorDiv(BigInt(flips) * 10_000n, events);
    }],
    ['counts of mistakes and incidents that match their event identifiers', (receipt) => [
      ['false_positives', 'false_positive_event_ids'], ['false_negatives', 'false_negative_event_ids'],
      ['incident_prevented_count', 'incident_prevented_event_ids'], ['incident_introduced_count', 'incident_introduced_event_ids'],
    ].every(([count, ids]) => isTally({ count: receipt[count], event_ids: receipt[ids] }))],
    ['prevented incidents among the decisions turned to deny, and introduced ones among the misses turned to allow', (receipt) =>
      isWithin(receipt.incident_prevented_event_ids, receipt.allow_to_deny_flips.event_ids) &&
      isWithin(receipt.incident_introduced_event_ids, receipt.deny_to_allow_flips.event_ids) &&
      isWithin(receipt.incident_introduced_event_ids, receipt.false_negative_event_ids)],
    // Each event is decided once. What was turned to deny, refused wrongly, or prevented is denied, and the rest named is allowed.
    ['allow_to_deny_flips and deny_to_allow_flips with no event in common, and one decision for every event named', (receipt) =>
      isApart([...receipt.allow_to_deny_flips.event_ids, ...receipt.false_positive_event_ids, ...receipt.incident_prevented_event_ids],
        [...receipt.deny_to_allow_flips.event_ids, ...receipt.false_negative_event_ids, ...receipt.incident_introduced_event_ids])],
    // A review gives an event one outcome. A wrong refusal should have been allowed, and every other event named should not.
    ['false_positive_event_ids with no event in common with the misses and the incidents', (receipt) =>
      isApart(receipt.false_positive_event_ids,
        [...receipt.incident_prevented_event_ids, ...receipt.false_negative_event_ids, ...receipt.incident_introduced_event_ids])],
    ['reviewed_events within total_events, with room for every mistake of the old rules and every one of the new', (receipt) => {
      const { reviewed_events: reviewed, historical_false_positives: refused, historical_false_negatives: missed } = receipt;
      return [reviewed, refused, missed].every(isCount) && reviewed <= receipt.total_events && refused + missed <= reviewed &&
        receipt.false_positives + receipt.false_negatives <= reviewed;
    }],
    // A miss is an old one that was not prevented, or one that a flip introduced. There is no third way to come by one.
    ['false_negatives as historical_false_negatives less incident_prevented_count plus incident_introduced_count', (receipt) => {
      const { historical_false_negatives: missed, incident_prevented_count: prevented, incident_introduced_count: introduced } = receipt;
      return prevented <= missed && receipt.false_negatives === missed - prevented + introduced &&
        introduced === sharedBy(receipt.false_negative_event_ids, receipt.deny_to_allow_flips.event_ids);
    }],
    // A wrong refusal that no flip caused is an old one. An old one that is gone was turned to allow.
    ['historical_false_positives that its false_positives and its flips allow for', (receipt) => {
      const { false_positives: refused, allow_to_deny_flips: tightened, deny_to_allow_flips: loosened } = receipt;
      const kept = refused - sharedBy(receipt.false_positive_event_ids, tightened.event_ids);
      return kept <= receipt.historical_false_positives &&
        receipt.historical_false_positives <= kept + loosened.count - receipt.incident_introduced_count;
    }],
    // An old wrong refusal, a new one, a miss, and a prevented incident are four different events, and each was reviewed. Any other
    // reviewed event was decided rightly before and still is. It is unchanged, and so is every mistake that no flip made.
    ['reviewed_events with an event of its own for every mistake and incident, and the others within unchanged_count', (receipt) => {
      const { false_positives: refused, false_negatives: missed, incident_introduced_count: introduced } = receipt;
      const fresh = sharedBy(receipt.false_positive_event_ids, receipt.allow_to_deny_flips.event_ids);
      const right = receipt.reviewed_events - (receipt.historical_false_positives + fresh + missed + receipt.incident_prevented_count);
      return right >= 0 && right + (refused - fresh) + (missed - introduced) <= receipt.unchanged_count;
    }],
    ['rule matches and default decisions that add up to total_events',
      (receipt) => receipt.rule_matches.every((rule) => isCount(rule.matched_event_count)) && isCount(receipt.default_decision_count) &&
      totalOf(receipt.rule_matches, 'matched_event_count') + receipt.default_decision_count === receipt.total_events],
    ['the verdict that its counts and limits give',
      (receipt) => [receipt.max_false_negatives, receipt.max_allowed_flips].every(isCount) &&
      receipt.verdict === (receipt.false_negatives > receipt.max_false_negatives ? 'regression_detected'
      : receipt.total_flips > receipt.max_allowed_flips ? 'flip_budget_exceeded' : 'safe_to_promote')],
  ]],
]);

// A rule that a member of the wrong shape stops from being read is a broken one.
function holdsFor(holds, receipt) {
  try {
    return holds(receipt) === true;
  } catch {
    return false;
  }
}

// The rules of a kind are read in order, and the first one that is broken is reported. The one about integers holds for every kind
// that has a row in RECEIPT_INTEGERS and comes last, because the others say more about what is wrong.
const INTEGER_RULE = ['every amount, count, rate, and offset as a whole number in its published range', integersHold];
function invariantRefusal(receipt) {
  const untrue = (ALWAYS_FALSE.get(receipt.kind) ?? []).find((field) => receipt[field] !== false);
  const broken = untrue === undefined
    ? [...(CONSISTENCY_RULES.get(receipt.kind) ?? []), INTEGER_RULE].find(([, holds]) => !holdsFor(holds, receipt))?.[0]
    : `${untrue}: false`;
  return broken === undefined ? null : {
    code: 'receipt_invariant_violated',
    reason: `Signed ${receipt.kind} receipt must state ${broken}. This one does not, so nothing in it can be relied on.`,
  };
}

// The digest through which a receipt of each kind commits to what was issued with it, and whether this receipt has to carry
// it. A reconstruction that did not match has no payload, and a matrix that was not blind has no mapping. The map of a scrub
// has a rule of its own, scrubMapCommitmentError.
const always = () => true;
const COMMITTED_DIGESTS = new Map([
  ['pii_scrub', ['output_sha256', always]],
  ['erasure_disperse', ['merkle_root_sha256', always]],
  ['erasure_reconstruct', ['payload_sha256', (receipt) => receipt.verdict === 'reconstructed']],
  ['siem_export', ['export_sha256', always]],
  ['vendor_matrix', ['blind_mapping_sha256', (receipt) => receipt.blind_mode === true]],
  ['knowledge_pack', ['pack_sha256', always]],
  ['ai_proposal_gate', ['review_envelope_sha256', always]],
  ['pqc_cbom', ['cbom_sha256', always]],
  ['agent_shield', ['redacted_payloads_sha256', always]],
]);

function digestRefusal(receipt) {
  const [field, due] = COMMITTED_DIGESTS.get(receipt.kind) ?? [];
  return field === undefined || !due(receipt) || isLowerHex(receipt[field], 64) ? null : {
    code: 'invalid_artifact_commitment',
    reason: `Signed ${receipt.kind} receipt ${field} must be a 64-character lowercase hex SHA-256 digest. It is missing or malformed, so the receipt does not commit to what was issued with it.`,
  };
}

// A receipt that breaks an invariant of its kind, that carries no usable digest of what was issued with it or contradicts
// itself about it, or that answers a request for something else, cannot be used. Returns that refusal, or null. requested
// is null when the request is not known.
function commitmentRefusal(receipt, requested) {
  const broken = invariantRefusal(receipt) ?? digestRefusal(receipt);
  if (broken !== null) return broken;
  if (receipt.kind !== 'pii_scrub') return null;
  const contradiction = scrubMapCommitmentError(receipt);
  if (contradiction !== null) return { code: 'invalid_artifact_commitment', reason: contradiction };
  return requested === null || receipt.rehydration_map_included === requested ? null : {
    code: 'receipt_binding_mismatch',
    reason: 'Signed pii_scrub receipt disagrees with the submitted request about whether a rehydration map was issued.',
  };
}

// What each receipt kind may return beside the receipt, one rule per signed digest. fields names the members that digest
// covers. due says whether the receipt requires a member; one it does not require must not be there. matches gets only
// the members that were supplied. alwaysFalse names members of the artifact that must be false even when its digest
// matches.
const oneArtifact = (field, due, matches, alwaysFalse = []) => [{
  fields: [field], due, matches: (receipt, supplied) => matches(receipt, supplied[field]), alwaysFalse,
}];
const ARTIFACT_RULES = new Map([
  ['pii_scrub', [
    {
      // One digest covers an object that holds exactly the scrubbed members the API returned. A member is optional only
      // where the receipt plainly says it was not issued.
      fields: ['redacted_text', 'redacted_dicom_tags'],
      due: (receipt, field) => receipt[`${field}_present`] !== false,
      matches: (receipt, output) => jcsMatchesDigest(output, receipt.output_sha256),
    },
    ...oneArtifact(
      'rehydration_map',
      (receipt) => receipt.rehydration_map_included === true,
      (receipt, map) => jcsMatchesDigest(map, receipt.token_map_sha256),
    ),
  ]],
  ['erasure_disperse', oneArtifact('shards', () => true, shardsMatchReceipt)],
  ['erasure_reconstruct', oneArtifact(
    'payload_b64',
    (receipt) => receipt.verdict === 'reconstructed',
    (receipt, payload) => bytesMatchDigest(payload, receipt.payload_bytes, receipt.payload_sha256),
  )],
  ['siem_export', oneArtifact(
    'export_payload',
    () => true,
    (receipt, payload) => (receipt.format === 'cef'
      ? textMatchesDigest(payload, receipt.export_sha256)
      : ['ocsf', 'sarif'].includes(receipt.format) && jcsMatchesDigest(payload, receipt.export_sha256)),
  )],
  ['vendor_matrix', oneArtifact(
    'blind_mapping',
    (receipt) => receipt.blind_mode === true,
    (receipt, mapping) => jcsMatchesDigest(mapping, receipt.blind_mapping_sha256),
  )],
  ['knowledge_pack', oneArtifact('pack', () => true, (receipt, pack) => jcsMatchesDigest(pack, receipt.pack_sha256))],
  ['ai_proposal_gate', oneArtifact(
    'review_envelope',
    () => true,
    (receipt, envelope) => isPlainObject(envelope) && jcsMatchesDigest(envelope, receipt.review_envelope_sha256),
    ALWAYS_FALSE.get('ai_proposal_gate'),
  )],
  ['pqc_cbom', oneArtifact(
    'cbom',
    () => true,
    (receipt, cbom) => isPlainObject(cbom) && jcsMatchesDigest(cbom, receipt.cbom_sha256),
  )],
  // One entry for every payload action, and an empty list when there was none.
  ['agent_shield', oneArtifact(
    'redacted_payloads',
    () => true,
    (receipt, payloads) => Array.isArray(payloads) && jcsMatchesDigest(payloads, receipt.redacted_payloads_sha256),
  )],
]);
export const SIDE_ARTIFACTS = Object.freeze(
  [...ARTIFACT_RULES.values()].flatMap((rules) => rules.flatMap((rule) => rule.fields)),
);

// Sort what a response carries, and what it lacks, by what its receipt calls for.
function sortArtifacts(receipt, response) {
  const rules = ARTIFACT_RULES.get(receipt.kind) ?? [];
  const due = rules.flatMap((rule) => rule.fields.filter((field) => rule.due(receipt, field)));
  const supplied = SIDE_ARTIFACTS.filter((field) => Object.hasOwn(response, field));
  return {
    rules,
    supplied,
    stray: supplied.filter((field) => !due.includes(field)),
    missing: due.filter((field) => !supplied.includes(field)),
  };
}

// Check everything returned beside a receipt against the digests inside it. The artifacts are not signed themselves, so
// this means nothing until verifyApiReceipt has accepted the receipt. The receipt alone settles which artifacts are due,
// and one that is due but absent is always a refusal. requested says whether the request asked for the optional artifact
// of its receipt kind, and a receipt that disagrees is refused.
export function verifyReceiptArtifacts(receipt, response, { requested = null } = {}) {
  const refuse = (code, reason, missing = []) => ({ ok: false, code, reason, checked: [], missing });
  if (!isPlainObject(receipt) || !isPlainObject(response)) {
    return refuse('invalid_side_artifact', 'Receipt and response must be JSON objects.');
  }
  const unusable = commitmentRefusal(receipt, requested);
  if (unusable !== null) return refuse(unusable.code, unusable.reason);
  const { rules, supplied, stray, missing } = sortArtifacts(receipt, response);
  if (stray.length > 0) {
    return refuse('unexpected_side_artifact', `The response carries ${stray[0]}, which this receipt does not commit to or the request did not ask for.`);
  }
  if (missing.length > 0) {
    return refuse('missing_required_artifact', `The response is missing ${missing.join(' and ')}, which must accompany this receipt.`, missing);
  }
  for (const { fields, matches, alwaysFalse = [] } of rules) {
    const held = fields.filter((field) => supplied.includes(field));
    if (held.length > 0 && !matches(receipt, Object.fromEntries(held.map((field) => [field, response[field]])))) {
      return refuse('side_artifact_mismatch', `The digest in the signed receipt does not match the returned ${held.join(' and ')}.`);
    }
    for (const field of held) {
      const broken = alwaysFalse.find((member) => response[field][member] !== false);
      if (broken !== undefined) {
        return refuse('invalid_side_artifact', `The returned ${field} must state ${broken}: false, and this one does not.`);
      }
    }
  }
  const outcome = supplied.length > 0
    ? { code: 'verified', reason: `The digests in the signed receipt match the returned ${supplied.join(', ')}.` }
    : { code: 'no_side_artifact', reason: 'No side artifact was supplied, and this receipt does not require one.' };
  return { ok: true, ...outcome, checked: supplied, missing: [] };
}

// Settle what a saved receipt proves, given the passing verifyApiReceipt result for it and whatever was kept beside it.
// The default is the complete response: every artifact the receipt requires is present and matches. Only an explicit
// receiptOnly: true checks the receipt alone. The result names which of the two was done, so one cannot be mistaken for
// the other. binding holds the receipt to the request that it should answer, exactly as a live answer is held to it, and is
// null when no request was given. request_binding_checked says which, because a receipt alone never shows what was asked. A receipt that breaks an invariant of its kind, lacks the digest it must commit to, or contradicts itself about
// its artifacts, is refused either way. As with a live answer, a refusal does not name the receipt it is about.
export function verifySavedArtifacts(receiptResult, receipt, saved, { receiptOnly = false, binding = null } = {}) {
  const { keyId: _keyId, keyStatus: _keyStatus, receiptSha256: _receiptSha256, ...rest } = receiptResult;
  const request_binding_checked = binding !== null;
  const unnamed = { ...rest, request_binding_checked };
  const requested = binding?.requested ?? null;
  const mismatch = binding?.refusalFor(receipt) ?? null;
  if (mismatch !== null) {
    return { ...unnamed, ok: false, code: 'receipt_binding_mismatch', reason: mismatch, missing_artifacts: [] };
  }
  if (receiptOnly === true) {
    const unusable = commitmentRefusal(receipt, requested);
    if (unusable !== null) return { ...unnamed, ok: false, ...unusable, missing_artifacts: [] };
    const { supplied, missing } = sortArtifacts(receipt, saved);
    return {
      ...receiptResult,
      reason: `${receiptResult.reason} Only the receipt was checked, not anything returned beside it.`,
      request_binding_checked,
      verification_scope: 'receipt_only',
      artifacts_checked: false,
      missing_artifacts: missing,
      unchecked_artifacts: supplied,
    };
  }
  const artifacts = verifyReceiptArtifacts(receipt, saved, { requested });
  if (!artifacts.ok) {
    const { code, reason, missing } = artifacts;
    const optIn = missing.length > 0
      ? ' To check the receipt alone, pass receipt_only: true, or --receipt-only on the command line.'
      : '';
    return { ...unnamed, ok: false, code, reason: `${reason}${optIn}`, missing_artifacts: missing };
  }
  return {
    ...receiptResult,
    request_binding_checked,
    verification_scope: 'complete_response',
    artifacts_checked: true,
    missing_artifacts: [],
    artifacts,
  };
}

function largestPow2LessThan(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

function expectedRfc6962Directions(leafIndex, treeSize) {
  const dirs = [];
  let idx = leafIndex;
  let size = treeSize;
  while (size > 1) {
    const k = largestPow2LessThan(size);
    if (idx < k) {
      dirs.push('right');
      size = k;
    } else {
      dirs.push('left');
      idx -= k;
      size -= k;
    }
  }
  return dirs.reverse();
}

export function rfc6962LeafHash(canonicalEventJson) {
  return sha256Hex(concatBytes(Uint8Array.of(0x00), Buffer.from(canonicalEventJson, 'utf8')));
}

export function computeProvenanceLeafHash(eventReceipt) {
  if (!isPlainObject(eventReceipt)) return null;
  const payload = {
    schema: eventReceipt.schema,
    tenant_id: eventReceipt.tenant_id,
    chain_id: eventReceipt.chain_id,
    seq: eventReceipt.seq,
    event_type: eventReceipt.event_type,
    actor_id: eventReceipt.actor_id,
    subject_digest: eventReceipt.subject_digest,
    observed_at: eventReceipt.observed_at,
  };
  for (const opt of ['resource', 'action', 'resolved_via', 'parent_receipt_sha256', 'metadata']) {
    if (Object.hasOwn(eventReceipt, opt) && eventReceipt[opt] !== undefined) {
      payload[opt] = eventReceipt[opt];
    }
  }
  return rfc6962LeafHash(canonicalize(payload));
}

export function verifyRfc6962AuditPath(leafSha256, auditPath, expectedRoot, leafIndex, treeSize) {
  if (!isLowerHex(leafSha256, 64) || !isLowerHex(expectedRoot, 64)) {
    return { ok: false, code: 'invalid_digest', reason: 'leaf_sha256 and merkle_root must be 64-character lowercase hex digests.' };
  }
  if (!Number.isSafeInteger(leafIndex) || !Number.isSafeInteger(treeSize) ||
      treeSize < 1 || leafIndex < 0 || leafIndex >= treeSize) {
    return { ok: false, code: 'invalid_position', reason: 'RFC 6962 verification requires safe integers 0 <= leaf_index < tree_size.' };
  }
  if (!Array.isArray(auditPath) || auditPath.length > 64) {
    return { ok: false, code: 'invalid_audit_path', reason: 'audit_path must be an array of at most 64 steps.' };
  }
  const expectedDirs = expectedRfc6962Directions(leafIndex, treeSize);
  if (auditPath.length !== expectedDirs.length) {
    return {
      ok: false,
      code: 'audit_path_length_mismatch',
      reason: `RFC 6962 audit_path length ${auditPath.length} disagrees with canonical path length ${expectedDirs.length} for leaf_index=${leafIndex}, tree_size=${treeSize}.`,
    };
  }
  const nodePrefix = Uint8Array.of(0x01);
  let acc = leafSha256;
  for (let i = 0; i < auditPath.length; i++) {
    const step = auditPath[i];
    if (!isPlainObject(step) || Object.keys(step).length !== 2 ||
        (step.side !== 'left' && step.side !== 'right') || !isLowerHex(step.hash, 64)) {
      return { ok: false, code: 'invalid_audit_path', reason: `Malformed RFC 6962 audit_path entry at index ${i}.` };
    }
    if (step.side !== expectedDirs[i]) {
      return {
        ok: false,
        code: 'audit_path_direction_mismatch',
        reason: `RFC 6962 audit_path step ${i} has side=${step.side}, expected ${expectedDirs[i]} for leaf_index=${leafIndex}, tree_size=${treeSize}.`,
      };
    }
    const left = step.side === 'left' ? hexToBytes(step.hash) : hexToBytes(acc);
    const right = step.side === 'left' ? hexToBytes(acc) : hexToBytes(step.hash);
    acc = sha256Hex(concatBytes(nodePrefix, concatBytes(left, right)));
  }
  if (acc !== expectedRoot) {
    return {
      ok: false,
      code: 'merkle_root_mismatch',
      computedRoot: acc,
      expectedRoot,
      reason: 'Recomputed RFC 6962 Merkle root from leaf_sha256 and audit_path does not match merkle_root.',
    };
  }
  return {
    ok: true,
    code: 'verified',
    computedRoot: acc,
    expectedRoot,
    leafIndex,
    treeSize,
    steps: auditPath.length,
    reason: `RFC 6962 Merkle inclusion proof verified for leaf_index=${leafIndex} in tree_size=${treeSize} (${auditPath.length} steps).`,
  };
}

export function verifyProvenanceProofReceipt(receipt, expectedEventReceipt = undefined) {
  if (!isPlainObject(receipt) || receipt.kind !== 'provenance_inclusion_proof') {
    return { ok: false, code: 'invalid_proof_receipt', reason: 'Receipt is not a provenance_inclusion_proof.' };
  }
  if (!Number.isSafeInteger(receipt.seq) || receipt.seq < 1) {
    return { ok: false, code: 'invalid_position', reason: 'Provenance proof seq must be a positive safe integer.' };
  }
  if (!Number.isSafeInteger(receipt.leaf_index) || receipt.leaf_index !== receipt.seq - 1) {
    return {
      ok: false,
      code: 'invalid_position',
      reason: `Provenance proof leaf_index=${String(receipt.leaf_index)} disagrees with seq - 1 (${receipt.seq - 1}).`,
    };
  }
  if (!Number.isSafeInteger(receipt.tree_size) || receipt.tree_size < receipt.seq) {
    return {
      ok: false,
      code: 'invalid_position',
      reason: `Provenance proof tree_size=${String(receipt.tree_size)} must be >= seq (${receipt.seq}).`,
    };
  }
  const pathCheck = verifyRfc6962AuditPath(
    receipt.leaf_sha256,
    receipt.audit_path,
    receipt.merkle_root,
    receipt.leaf_index,
    receipt.tree_size,
  );
  if (!pathCheck.ok) return pathCheck;

  if (expectedEventReceipt !== undefined) {
    if (!isPlainObject(expectedEventReceipt) || expectedEventReceipt.kind !== 'provenance_event') {
      return { ok: false, code: 'invalid_event_receipt', reason: 'expectedEventReceipt must be a provenance_event receipt object.' };
    }
    if (typeof receipt.tenant_id !== 'string' || !receipt.tenant_id ||
        expectedEventReceipt.tenant_id !== receipt.tenant_id) {
      return { ok: false, code: 'event_binding_mismatch', reason: 'Provenance proof tenant_id disagrees with expected event receipt.' };
    }
    if (expectedEventReceipt.chain_id !== receipt.chain_id || expectedEventReceipt.seq !== receipt.seq) {
      return { ok: false, code: 'event_binding_mismatch', reason: 'Provenance proof chain_id or seq disagrees with expected event receipt.' };
    }
    const { signatures: _evSig, receipt_sha256: evDeclaredSha, ...evBody } = expectedEventReceipt;
    if (!isLowerHex(evDeclaredSha, 64) || receipt.event_receipt_sha256 !== evDeclaredSha) {
      return { ok: false, code: 'event_binding_mismatch', reason: 'Provenance proof event_receipt_sha256 is missing or disagrees with expected event receipt.' };
    }
    let evComputedSha;
    try {
      evComputedSha = sha256Hex(UTF8_ENC.encode(canonicalize(evBody)));
    } catch {
      return { ok: false, code: 'invalid_event_receipt', reason: 'Expected event receipt body is not canonical RFC 8785 JSON.' };
    }
    if (evComputedSha !== evDeclaredSha || evComputedSha !== receipt.event_receipt_sha256) {
      return {
        ok: false,
        code: 'event_digest_mismatch',
        reason: 'Expected event receipt RFC 8785 JCS SHA-256 body digest disagrees with receipt_sha256 / proof event_receipt_sha256.',
      };
    }
    const recomputedLeaf = computeProvenanceLeafHash(expectedEventReceipt);
    if (recomputedLeaf !== receipt.leaf_sha256 || expectedEventReceipt.leaf_sha256 !== receipt.leaf_sha256) {
      return { ok: false, code: 'leaf_hash_mismatch', reason: 'Provenance proof leaf_sha256 disagrees with canonical digest of expected event receipt.' };
    }
  }
  return pathCheck;
}

// Every identifier that names a ledger family. A sequential receipt or checkpoint carries exactly one.
const ALL_LEDGER_ID_FIELDS = Object.freeze([
  'chain_id', 'budget_id', 'mandate_id', 'ledger_id', 'baseline_id', 'clearing_id', 'ceremony_id',
]);

// Canonical receipt kinds by ledger position. genesisKind / subsequentKind are the only values a caller may
// restate; null means the position admits several kinds, so there is nothing a caller may narrow.
const SEQUENTIAL_LEDGER_RULES = Object.freeze({
  chain_id: Object.freeze({
    expectedKinds: Object.freeze(['provenance_event']),
    allowedGenesisKinds: Object.freeze(['provenance_event']),
    allowedSubsequentKinds: Object.freeze(['provenance_event']),
    genesisKind: 'provenance_event',
    subsequentKind: 'provenance_event',
  }),
  budget_id: Object.freeze({
    expectedKinds: Object.freeze(['privacy_budget_created', 'privacy_budget_charge']),
    allowedGenesisKinds: Object.freeze(['privacy_budget_created']),
    allowedSubsequentKinds: Object.freeze(['privacy_budget_charge']),
    genesisKind: 'privacy_budget_created',
    subsequentKind: 'privacy_budget_charge',
  }),
  ledger_id: Object.freeze({
    expectedKinds: Object.freeze(['procurement_screening']),
    allowedGenesisKinds: Object.freeze(['procurement_screening']),
    allowedSubsequentKinds: Object.freeze(['procurement_screening']),
    genesisKind: 'procurement_screening',
    subsequentKind: 'procurement_screening',
  }),
  baseline_id: Object.freeze({
    expectedKinds: Object.freeze(['policy_baseline_created', 'policy_drift_check']),
    allowedGenesisKinds: Object.freeze(['policy_baseline_created']),
    allowedSubsequentKinds: Object.freeze(['policy_drift_check']),
    genesisKind: 'policy_baseline_created',
    subsequentKind: 'policy_drift_check',
  }),
  clearing_id: Object.freeze({
    expectedKinds: Object.freeze(['vcg_clearing', 'spatial_tax_calculation']),
    allowedGenesisKinds: Object.freeze(['vcg_clearing', 'spatial_tax_calculation']),
    allowedSubsequentKinds: Object.freeze(['vcg_clearing', 'spatial_tax_calculation']),
    genesisKind: null,
    subsequentKind: null,
  }),
  ceremony_id: Object.freeze({
    expectedKinds: Object.freeze(['custody_ceremony_opened', 'custody_ceremony_approval']),
    allowedGenesisKinds: Object.freeze(['custody_ceremony_opened']),
    allowedSubsequentKinds: Object.freeze(['custody_ceremony_approval']),
    genesisKind: 'custody_ceremony_opened',
    subsequentKind: 'custody_ceremony_approval',
  }),
});
const SEQUENTIAL_LEDGER_ID_FIELDS = Object.freeze(Object.keys(SEQUENTIAL_LEDGER_RULES));

function foreignLedgerIdField(value, idField) {
  return ALL_LEDGER_ID_FIELDS.find((field) => field !== idField && Object.hasOwn(value, field));
}

// Option defaults fill in only omitted (undefined) options; an explicit null is never read as a default. null
// is a real value only for expectedPrevSha256 (no known predecessor) and nextAfter (last page). nextAfter has
// no default, so a caller that drops the response cursor is refused instead of being told the page was last.
export async function verifySequentialTape(
  tape,
  keysDocument,
  {
    idField,
    expectedId,
    expectedKinds = undefined,
    genesisKind = undefined,
    subsequentKind = undefined,
    after = 0,
    expectedPrevSha256 = null,
    expectedTenantId = undefined,
    genesisAnchored = after === 0,
    nextAfter,
    expectedHead = undefined,
  } = {},
) {
  const keysCheck = validateKeysDocument(keysDocument);
  if (!keysCheck.ok) {
    return { ok: false, code: 'invalid_keys_document', reason: keysCheck.reason };
  }
  // Strict string equality before lookup: property access would coerce ['chain_id'] into 'chain_id'.
  if (typeof idField !== 'string' || !SEQUENTIAL_LEDGER_ID_FIELDS.includes(idField)) {
    return { ok: false, code: 'invalid_ledger_type', reason: `idField must be strictly one of: ${SEQUENTIAL_LEDGER_ID_FIELDS.join(', ')}.` };
  }
  const ledgerRule = SEQUENTIAL_LEDGER_RULES[idField];
  if (typeof expectedId !== 'string' || !expectedId.trim()) {
    return { ok: false, code: 'invalid_ledger_id', reason: `${idField} expectedId must be a non-empty string.` };
  }
  if (expectedKinds !== undefined) {
    if (!Array.isArray(expectedKinds) || expectedKinds.length !== ledgerRule.expectedKinds.length ||
        ledgerRule.expectedKinds.some((k, idx) => !Object.hasOwn(expectedKinds, idx) || expectedKinds[idx] !== k)) {
      return { ok: false, code: 'invalid_ledger_type', reason: `expectedKinds must match canonical kinds for ${idField}.` };
    }
  }
  if (genesisKind !== undefined && genesisKind !== ledgerRule.genesisKind) {
    return { ok: false, code: 'invalid_ledger_type', reason: `genesisKind must be ${ledgerRule.genesisKind ?? 'omitted'} for ${idField}.` };
  }
  if (subsequentKind !== undefined && subsequentKind !== ledgerRule.subsequentKind) {
    return { ok: false, code: 'invalid_ledger_type', reason: `subsequentKind must be ${ledgerRule.subsequentKind ?? 'omitted'} for ${idField}.` };
  }
  // Canonical rules decide every position. The caller options above can only agree with them.
  const { expectedKinds: effExpectedKinds, allowedGenesisKinds, allowedSubsequentKinds } = ledgerRule;
  if (!Array.isArray(tape) || tape.length > 50) {
    return { ok: false, code: 'invalid_tape', reason: 'Tape must be an array of at most 50 receipts.' };
  }
  if (!Number.isSafeInteger(after) || after < 0) {
    return { ok: false, code: 'invalid_cursor', reason: 'after cursor must be a non-negative safe integer.' };
  }
  if (typeof genesisAnchored !== 'boolean') {
    return { ok: false, code: 'invalid_genesis_anchored', reason: 'genesis_anchored must be a boolean.' };
  }
  if (nextAfter !== null && (!Number.isSafeInteger(nextAfter) || nextAfter <= after)) {
    return { ok: false, code: 'invalid_next_after', reason: 'next_after must be null or an integer strictly greater than after.' };
  }
  if (expectedPrevSha256 !== null && !isLowerHex(expectedPrevSha256, 64)) {
    return { ok: false, code: 'invalid_prev_sha', reason: 'expected_prev_sha256 must be null or 64-character lowercase hex.' };
  }
  const hasExpectedTenant = expectedTenantId !== undefined;
  if (hasExpectedTenant && (typeof expectedTenantId !== 'string' || !expectedTenantId.trim())) {
    return { ok: false, code: 'invalid_tenant_id', reason: 'expected_tenant_id must be a non-empty string when supplied.' };
  }
  const hasExpectedHead = expectedHead !== undefined;
  if (hasExpectedHead) {
    if (!isPlainObject(expectedHead) ||
        typeof expectedHead.tenant_id !== 'string' || !expectedHead.tenant_id.trim() ||
        typeof expectedHead.kind !== 'string' || !expectedHead.kind.trim() ||
        !Number.isSafeInteger(expectedHead.seq) || expectedHead.seq < 1 ||
        !isLowerHex(expectedHead.receipt_sha256, 64)) {
      return {
        ok: false,
        code: 'invalid_head_checkpoint',
        reason: 'expected_head must supply non-empty kind, tenant_id, matching ledger id, positive integer seq, and 64-hex receipt_sha256.',
      };
    }
    const foreignHeadField = foreignLedgerIdField(expectedHead, idField);
    if (foreignHeadField !== undefined) {
      return {
        ok: false,
        code: 'head_checkpoint_mismatch',
        reason: `expected_head carries contradictory ledger identifier ${foreignHeadField} (expected ${idField}).`,
      };
    }
    if (!Object.hasOwn(expectedHead, idField) || typeof expectedHead[idField] !== 'string' || expectedHead[idField] !== expectedId) {
      return {
        ok: false,
        code: 'head_checkpoint_mismatch',
        reason: `expected_head.${idField} is missing or disagrees with ${expectedId}.`,
      };
    }
    if (!effExpectedKinds.includes(expectedHead.kind) ||
        (expectedHead.seq === 1 && !allowedGenesisKinds.includes(expectedHead.kind)) ||
        (expectedHead.seq > 1 && !allowedSubsequentKinds.includes(expectedHead.kind))) {
      return {
        ok: false,
        code: 'head_checkpoint_mismatch',
        reason: `expected_head.kind=${expectedHead.kind} is incompatible with this ledger at seq=${expectedHead.seq}.`,
      };
    }
    if (hasExpectedTenant && expectedHead.tenant_id !== expectedTenantId) {
      return {
        ok: false,
        code: 'head_checkpoint_mismatch',
        reason: `expected_head.tenant_id disagrees with expected_tenant_id (${expectedTenantId}).`,
      };
    }
  }
  if (tape.length === 0) {
    if (after === 0) {
      return {
        ok: false,
        code: 'empty_genesis_tape',
        reason: 'Genesis tape page (after=0) cannot be empty for an existing ledger.',
      };
    }
    if (nextAfter !== null) {
      return { ok: false, code: 'invalid_next_after', reason: 'Empty tape page cannot declare a non-null next_after cursor.' };
    }
    if (hasExpectedHead) {
      if (!hasExpectedTenant ||
          expectedTenantId !== expectedHead.tenant_id ||
          expectedHead.seq !== after || expectedPrevSha256 !== expectedHead.receipt_sha256) {
        return {
          ok: false,
          code: 'head_checkpoint_mismatch',
          reason: `Empty continuation page (after=${after}) does not match trusted terminal checkpoint (requires matching tenant_id, seq, and receipt_sha256).`,
        };
      }
    }
    const anchored = expectedPrevSha256 !== null && genesisAnchored === true;
    const complete = anchored && hasExpectedHead;
    return {
      ok: true,
      empty: true,
      anchored,
      headCheckpointMatched: hasExpectedHead,
      verificationScope: complete ? 'complete_ledger' : 'page_continuity',
      verifiedCount: 0,
      totalCount: 0,
      nextAfter: null,
      lastReceiptSha256: expectedPrevSha256,
      tenantId: hasExpectedTenant ? expectedTenantId : null,
      reason: complete
        ? `Empty continuation page after sequence ${after} matches trusted terminal checkpoint.`
        : `No additional receipts after sequence ${after} (completeness requires matching a trusted terminal checkpoint).`,
    };
  }

  let prevSha = expectedPrevSha256;
  let prevSeq = after;
  let tenantId = null;
  for (let i = 0; i < tape.length; i++) {
    const entry = tape[i];
    const foreignEntryField = isPlainObject(entry) ? foreignLedgerIdField(entry, idField) : undefined;
    if (foreignEntryField !== undefined) {
      return {
        ok: false,
        code: 'id_mismatch',
        index: i,
        reason: `Tape entry ${i} carries contradictory ledger identifier ${foreignEntryField} (expected ${idField}).`,
      };
    }
    const check = await verifyApiReceipt(entry, keysDocument, { keyIdPolicy: 'body' });
    if (!check.ok) {
      return {
        ok: false,
        code: check.code,
        index: i,
        reason: `Tape entry ${i} failed signature verification: ${check.reason}`,
      };
    }
    if (entry[idField] !== expectedId) {
      return { ok: false, code: 'id_mismatch', index: i, reason: `Tape entry ${i} ${idField} disagrees with ${expectedId}.` };
    }
    if (typeof entry.tenant_id !== 'string' || !entry.tenant_id) {
      return { ok: false, code: 'tenant_mismatch', index: i, reason: `Tape entry ${i} is missing tenant_id.` };
    }
    if (hasExpectedTenant && entry.tenant_id !== expectedTenantId) {
      return { ok: false, code: 'tenant_mismatch', index: i, reason: `Tape entry ${i} tenant_id disagrees with expected tenant_id.` };
    }
    if (tenantId === null) tenantId = entry.tenant_id;
    else if (entry.tenant_id !== tenantId) {
      return { ok: false, code: 'tenant_mismatch', index: i, reason: `Tape entry ${i} tenant_id disagrees with prior entries.` };
    }
    if (!effExpectedKinds.includes(entry.kind)) {
      return { ok: false, code: 'kind_mismatch', index: i, reason: `Tape entry ${i} has unexpected kind=${String(entry.kind)}.` };
    }
    if (!Number.isSafeInteger(entry.seq) || entry.seq !== prevSeq + 1) {
      return {
        ok: false,
        code: 'sequence_gap',
        index: i,
        reason: `Tape entry ${i} expected seq=${prevSeq + 1}, got ${String(entry.seq)}.`,
      };
    }
    if (entry.seq === 1 && !allowedGenesisKinds.includes(entry.kind)) {
      return {
        ok: false,
        code: 'genesis_kind_mismatch',
        index: i,
        reason: `Genesis receipt (seq=1) must have kind=${allowedGenesisKinds.join(' or ')}, got ${String(entry.kind)}.`,
      };
    }
    if (entry.seq > 1 && !allowedSubsequentKinds.includes(entry.kind)) {
      return {
        ok: false,
        code: 'subsequent_kind_mismatch',
        index: i,
        reason: `Subsequent receipt (seq=${entry.seq}) must have kind=${allowedSubsequentKinds.join(' or ')}, got ${String(entry.kind)}.`,
      };
    }
    if (entry.kind === 'provenance_event') {
      const expectedLeaf = computeProvenanceLeafHash(entry);
      if (expectedLeaf !== entry.leaf_sha256) {
        return {
          ok: false,
          code: 'leaf_hash_mismatch',
          index: i,
          reason: `Provenance receipt seq=${entry.seq} leaf_sha256 disagrees with canonical RFC 6962 leaf digest.`,
        };
      }
    }
    if (i === 0 && after === 0) {
      if (entry.chain_prev_sha256 !== null) {
        return { ok: false, code: 'genesis_link_mismatch', index: 0, reason: 'Genesis receipt (seq=1) must have chain_prev_sha256=null.' };
      }
    } else if (prevSha !== null) {
      if (entry.chain_prev_sha256 !== prevSha) {
        return { ok: false, code: 'chain_broken', index: i, reason: `Tape entry ${i} chain_prev_sha256 does not link to prior receipt.` };
      }
    } else if (!isLowerHex(entry.chain_prev_sha256, 64)) {
      return { ok: false, code: 'chain_broken', index: i, reason: `Non-genesis tape entry ${i} must carry a 64-hex chain_prev_sha256.` };
    }
    prevSha = entry.receipt_sha256;
    prevSeq = entry.seq;
  }

  if (nextAfter !== null && (tape.length !== 50 || nextAfter !== prevSeq)) {
    return { ok: false, code: 'invalid_next_after', reason: 'next_after must equal the last sequence on a full 50-entry page.' };
  }

  if (hasExpectedHead) {
    if (nextAfter !== null || tenantId !== expectedHead.tenant_id ||
        prevSeq !== expectedHead.seq || prevSha !== expectedHead.receipt_sha256) {
      return {
        ok: false,
        code: 'head_checkpoint_mismatch',
        reason: `Tape tail (tenant=${tenantId}, seq=${prevSeq}, sha=${prevSha}) disagrees with trusted terminal checkpoint (tenant=${expectedHead.tenant_id}, seq=${expectedHead.seq}).`,
      };
    }
  }

  const anchored = after === 0 || (expectedPrevSha256 !== null && genesisAnchored === true);
  // Unsigned next_after === null NEVER proves ledger completeness; only a matching trusted terminal checkpoint does.
  const complete = anchored && hasExpectedHead;
  const verificationScope = complete
    ? 'complete_ledger'
    : (anchored ? 'genesis_anchored_prefix' : 'page_continuity');
  return {
    ok: true,
    empty: false,
    anchored,
    headCheckpointMatched: hasExpectedHead,
    verificationScope,
    verifiedCount: tape.length,
    totalCount: tape.length,
    nextAfter,
    lastReceiptSha256: prevSha,
    tenantId,
    reason: verificationScope === 'complete_ledger'
      ? `Verified complete ledger (${tape.length} chained receipts matching trusted terminal checkpoint seq=${prevSeq}) offline in WASM (Ed25519 + ML-DSA-65).`
      : verificationScope === 'genesis_anchored_prefix'
        ? `Verified genesis-anchored prefix (${tape.length} chained receipts; completeness requires matching a trusted terminal checkpoint) offline in WASM.`
        : `Verified page continuity (${tape.length} receipts from unanchored cursor after=${after}) offline in WASM.`,
  };
}
