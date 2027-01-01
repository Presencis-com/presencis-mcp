import { canonicalize, parseJsonStrict, sha256Hex } from './verifier.mjs';

const bindings = new WeakMap();

export function validateIdempotencyKey(key) {
  if (typeof key !== 'string' || !/^[A-Za-z0-9._:-]{1,128}$/.test(key) || /[^A-Za-z0-9._:-]/.test(key)) {
    throw new TypeError('invalid_idempotency_key');
  }
  return key;
}

export function createSubmissionState() {
  const state = Object.freeze({});
  bindings.set(state, new Map());
  return state;
}

export function bindSubmission(state, key, fingerprint, route) {
  validateIdempotencyKey(key);
  const map = bindings.get(state);
  if (map.has(key)) return map.get(key).fingerprint === fingerprint;
  map.set(key, { fingerprint, route });
  return true;
}

export function hasIdempotencyRouteConflict(state, key, method, path) {
  const map = bindings.get(state);
  return map.has(key) && map.get(key).route !== `${method} ${path}`;
}

export function submissionFingerprint(method, path, serialized, { bindBytes = false } = {}) {
  const body = serialized === undefined ? null : parseJsonStrict(serialized);
  const identity = [method, path, body];
  if (bindBytes) identity.push(sha256Hex(serialized));
  return sha256Hex(canonicalize(identity));
}
