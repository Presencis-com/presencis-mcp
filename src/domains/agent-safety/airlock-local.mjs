import { createHash, createHmac, randomBytes } from 'node:crypto';
import { Buffer } from 'node:buffer';
import { BOUNDS, INVALID, LIMIT, requireAirlock, size } from './airlock-contract.mjs';
import { canonicalJson, parseAirlockJson } from './airlock-json.mjs';
import { analyzeAirlock, renderAirlock } from './airlock-engine.mjs';

export const sha256 = text => createHash('sha256').update(text, 'utf8').digest('hex');
export const digestAirlock = value => sha256(canonicalJson(value));
export const localPrimitives = Object.freeze({
  canonicalize: canonicalJson, hash: sha256, random: randomBytes, decodeHex: hex => Buffer.from(hex, 'hex'),
  hmac: (key, text) => createHmac('sha256', key).update(text, 'utf8').digest('hex'),
});

export function readAirlockJson(text, { max = LIMIT.request, strict = false, code = INVALID } = {}) {
  let nodes = 0;
  const budget = {
    take(depth) { requireAirlock(++nodes <= 2048 && depth <= LIMIT.depth + 2, BOUNDS); },
    width(length, limit) { requireAirlock(length <= limit, BOUNDS); },
  };
  return parseAirlockJson(text, { budget, maxBytes: max, strictNumbers: strict, code }).value;
}

export function scrubAirlockLocal(document) {
  const analysis = analyzeAirlock(document, canonicalJson);
  return renderAirlock(analysis, document.vault_key_hex, localPrimitives);
}

// Bound work before canonicalizing an untrusted artifact passed as a JavaScript value.
export function boundArtifact(value, max, code) {
  let bytes = 0;
  let nodes = 0;
  function walk(item, depth) {
    requireAirlock(++nodes <= 2048 && depth <= LIMIT.depth + 2, code);
    if (typeof item === 'string') {
      requireAirlock(item.length <= max, code);
      bytes += size(item);
    } else if (item && typeof item === 'object') {
      if (Array.isArray(item)) requireAirlock(item.length <= LIMIT.array, code);
      for (const key of Object.keys(item)) {
        bytes += size(key);
        walk(item[key], depth + 1);
      }
    }
    requireAirlock(bytes <= max, code);
  }
  walk(value, 0);
}
