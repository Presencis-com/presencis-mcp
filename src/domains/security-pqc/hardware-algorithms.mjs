import { bits, children, der, embedded, equalBytes, natural, oid, unsigned } from './hardware-der.mjs';

const RSA = '1.2.840.113549.1.1.';
const EC = '1.2.840.10045.';
const ED = '1.3.101.112';
const SHA2 = '2.16.840.1.101.3.4.2.';
const hashes = new Map([
  [`${SHA2}1`, 'sha256'], [`${SHA2}2`, 'sha384'], [`${SHA2}3`, 'sha512'],
]);
const rsaHashes = new Map([
  [`${RSA}11`, 'sha256'], [`${RSA}12`, 'sha384'], [`${RSA}13`, 'sha512'],
]);
export const hashWidths = Object.freeze({ sha256: 32, sha384: 48, sha512: 64 });
const curves = new Map([
  [`${EC}3.1.7`, 'p256'], ['1.3.132.0.34', 'p384'],
]);
const ecHashes = new Map([
  [`${EC}4.3.2`, { type: 'p256', hash: 'sha256' }],
  [`${EC}4.3.3`, { type: 'p384', hash: 'sha384' }],
]);
const nullParam = parameter => parameter?.tag === 0x05;

function alg(node) {
  const [id, parameter] = children(node, 1, 2);
  return [oid(id), parameter];
}

function hashProfile(node) {
  const [id, parameter] = alg(node);
  return !parameter || nullParam(parameter) ? hashes.get(id) : undefined;
}

function pss(parameter) {
  if (!parameter) return null;
  const fields = children(parameter, 0, 4);
  let last = 0x9f, hash, mgfHash, salt, trailer = 1n;
  for (const field of fields) {
    der(field.tag > last && field.tag <= 0xa3);
    last = field.tag;
    const [value] = children(field, 1, 1, field.tag);
    if (field.tag === 0xa0) {
      hash = hashProfile(value);
      const [id, parameter] = alg(value);
      der(id !== '1.3.14.3.2.26' || !nullParam(parameter));
    } else if (field.tag === 0xa1) {
      const [id, maskHash] = alg(value);
      if (id === `${RSA}8` && maskHash) {
        mgfHash = hashProfile(maskHash);
        const [innerId, innerParameter] = alg(maskHash);
        der(innerId !== '1.3.14.3.2.26' || !nullParam(innerParameter));
      }
    } else if (field.tag === 0xa2) {
      salt = natural(value);
      der(salt !== 20n);
    } else {
      trailer = natural(value);
      der(trailer !== 1n);
    }
  }
  return hash && hash === mgfHash && salt === BigInt(hashWidths[hash]) && trailer === 1n
    ? { type: 'rsa', padding: 'pss', hash } : null;
}

export function signatureProfile(inner, outer, value) {
  der(equalBytes(inner.raw, outer.raw));
  const [id, parameter] = alg(inner);
  const bytes = bits(value);
  if (rsaHashes.has(id) && nullParam(parameter)) {
    return { type: 'rsa', padding: 'pkcs1', hash: rsaHashes.get(id), bytes };
  }
  if (id === `${RSA}10`) {
    const profile = pss(parameter);
    return profile && { ...profile, bytes };
  }
  if (id === ED && !parameter) return { type: 'ed25519', bytes };
  const ec = ecHashes.get(id);
  if (ec && !parameter) {
    const scalars = children(embedded(value, bytes), 2);
    const pair = scalars.map(scalar => {
      der(scalar.tag === 0x02 && scalar.value[0] < 128);
      return scalar.value.length <= hashWidths[ec.hash] + 1 ? unsigned(scalar.value) : 0n;
    });
    return { ...ec, bytes, pair };
  }
  return null;
}

export function keyProfile(node) {
  const [algorithm, keyBits] = children(node, 2);
  const [id, parameter] = alg(algorithm);
  const bytes = bits(keyBits);
  if (id === `${RSA}1` && nullParam(parameter)) {
    const integers = children(embedded(keyBits, bytes), 2);
    der(integers.every(value => value.tag === 0x02));
    const [modulus, exponent] = integers.map(value => value.value);
    if (modulus[0] >= 128 || modulus.length > 513 || exponent[0] >= 128 || exponent.length > 5) return null;
    const n = unsigned(modulus), e = unsigned(exponent);
    const bitLength = n.toString(2).length;
    if (bitLength < 2048 || bitLength > 4096 || !(n & 1n) || e < 3n || !(e & 1n) ||
        e > 4294967295n || e >= n) return null;
    return { type: 'rsa', n, e, bitLength, raw: node.raw };
  }
  if (id === `${EC}2.1` && parameter?.tag === 0x06) {
    const type = curves.get(oid(parameter));
    const width = type === 'p256' ? 65 : type === 'p384' ? 97 : 0;
    if (bytes.length !== width || bytes[0] !== 4) return null;
    return { type, bytes, raw: node.raw };
  }
  if (id === ED && !parameter && bytes.length === 32) return { type: 'ed25519', bytes, raw: node.raw };
  return null;
}
