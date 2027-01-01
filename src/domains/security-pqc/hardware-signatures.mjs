import { constants, createHash, createPublicKey, verify as verifySignature } from 'node:crypto';
import { modPow, unsigned } from './hardware-der.mjs';
import { hashWidths } from './hardware-algorithms.mjs';

const ec = {
  p256: {
    p: 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,
    b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn,
    order: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
  },
  p384: {
    p: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn,
    b: 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn,
    order: 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n,
  },
};
const prime = (1n << 255n) - 19n;
const edOrder = (1n << 252n) + 27742317777372353535851937790883648493n;
const mod = n => (n % prime + prime) % prime;
const inverse = n => modPow(mod(n), prime - 2n, prime);
const d = mod(-121665n * inverse(121666n));
const littleEndian = bytes => unsigned(Uint8Array.from(bytes).reverse());

export const digest = bytes => createHash('sha256').update(bytes).digest('hex');

function edPoint(bytes, rejectSmallOrder) {
  const yAndSign = littleEndian(bytes);
  const y = yAndSign & ((1n << 255n) - 1n);
  if (y >= prime) return false;
  let yy = mod(y * y);
  const denominator = mod(d * yy + 1n);
  if (denominator === 0n) return false;
  let xx = mod((yy - 1n) * inverse(denominator));
  if (xx === 0n && yAndSign !== y) return false;
  if (xx !== 0n && modPow(xx, (prime - 1n) / 2n, prime) !== 1n) return false;
  if (!rejectSmallOrder) return true;
  // Two doublings put a small-order point at y = ±1, the identity or the point of order two.
  for (let i = 0; i < 2; i++) {
    const cross = mod(d * xx * yy);
    const nextX = inverse(1n + cross);
    const nextY = mod((yy + xx) * inverse(1n - cross));
    xx = mod(4n * xx * yy * nextX * nextX);
    yy = mod(nextY * nextY);
  }
  return yy !== 1n;
}

export function validKey(key) {
  if (!key) return false;
  if (key.type === 'ed25519' && !edPoint(key.bytes, true)) return false;
  const curve = ec[key.type];
  if (curve) {
    const { bytes } = key;
    const split = (bytes.length + 1) / 2;
    const x = unsigned(bytes.subarray(1, split)), y = unsigned(bytes.subarray(split));
    // Both curves have a = -3. SPKI parsing has already checked the point format and width.
    if (x >= curve.p || y >= curve.p || (y * y - (x * x - 3n) * x - curve.b) % curve.p !== 0n) return false;
  }
  key.native = createPublicKey({ key: key.raw, format: 'der', type: 'spki' });
  return key.native.asymmetricKeyType === (curve ? 'ec' : key.type);
}

export function verify(signature, message, key) {
  if (signature.type !== key.type || !key.native) return false;
  const options = { key: key.native };
  if (key.type === 'rsa') {
    if (signature.bytes.length !== Math.ceil(key.bitLength / 8) || unsigned(signature.bytes) >= key.n) return false;
    options.padding = signature.padding === 'pss' ? constants.RSA_PKCS1_PSS_PADDING : constants.RSA_PKCS1_PADDING;
    if (signature.padding === 'pss') options.saltLength = hashWidths[signature.hash];
  } else if (key.type === 'ed25519') {
    if (signature.bytes.length !== 64 || !edPoint(signature.bytes.subarray(0, 32), false) ||
        littleEndian(signature.bytes.subarray(32)) >= edOrder) return false;
  } else {
    const order = ec[key.type].order;
    if (signature.pair.some(value => value <= 0n || value >= order)) return false;
    options.dsaEncoding = 'der';
  }
  return verifySignature(signature.hash ?? null, message, options, signature.bytes);
}
