import { insist } from './excel-model-compile-input.mjs';
import { LIMIT } from './excel-model-compile-schema.mjs';

export class NumericError extends Error {}
const bounded = condition => {
  if (!condition) throw new Error(LIMIT);
};
const magnitude = x => x < 0n ? -x : x;
const scale = places => 10n ** BigInt(places);
const wireBound = scale(36);
const scratchBound = scale(80) - 1n;
export const ZERO = { p: 0n, q: 1n };
export const ONE = { p: 1n, q: 1n };

function common(dividend, divisor) {
  let remainderCount = 0;
  dividend = magnitude(dividend);
  divisor = magnitude(divisor);
  while (divisor) {
    bounded(++remainderCount <= 512);
    const remainder = dividend % divisor;
    dividend = divisor;
    divisor = remainder;
  }
  return dividend;
}
function fraction(p, q) {
  insist(q !== 0n);
  if (!p) return ZERO;
  const factor = common(p, q) * (q < 0n ? -1n : 1n);
  p /= factor;
  q /= factor;
  bounded(magnitude(p) < wireBound && q < wireBound);
  return { p, q };
}
function times(x, y) {
  const mag = magnitude(y);
  bounded(mag === 0n || magnitude(x) <= scratchBound / mag);
  return x * y;
}
function plus(x, y) {
  bounded((x < 0n) !== (y < 0n) || magnitude(x) + magnitude(y) <= scratchBound);
  return x + y;
}
function cross(a, b) {
  return [times(a.p, b.q), times(b.p, a.q)];
}
export function read(text) {
  const dot = text.indexOf('.');
  return dot < 0 ? fraction(BigInt(text), 1n) :
    fraction(BigInt(text.slice(0, dot) + text.slice(dot + 1)), scale(text.length - dot - 1));
}
export function add(a, b) {
  const [left, right] = cross(a, b);
  return fraction(plus(left, right), times(a.q, b.q));
}
export const minus = (a, b) => add(a, { p: -b.p, q: b.q });
export function timesValue(a, b) {
  const left = common(a.p, b.q), right = common(b.p, a.q);
  return fraction(times(a.p / left, b.p / right), times(a.q / right, b.q / left));
}
export function quotient(a, b) {
  if (!b.p) throw new NumericError('division_by_zero');
  return timesValue(a, { p: b.q, q: b.p });
}
export function order(a, b) {
  const [left, right] = cross(a, b);
  return left === right ? 0 : left > right ? 1 : -1;
}
function roundInteger(numerator, denominator, mode) {
  const n = magnitude(numerator);
  let q = n / denominator;
  const r = n % denominator;
  if (mode === 'ROUNDUP' ? r > 0n : mode !== 'ROUNDDOWN' && r >= denominator - r) q++;
  return numerator < 0n ? -q : q;
}
function digits(count, places, keep) {
  const sign = count < 0n ? '-' : '';
  const decimal = String(magnitude(count)).padStart(places + 1, '0');
  if (!places) return sign + decimal;
  const parts = decimal.slice(-places).replace(/0+$/u, '').padEnd(keep, '0');
  return sign + decimal.slice(0, -places) + (parts ? '.' + parts : '');
}
export function rounded(value, places, mode) {
  if (places >= 0) {
    const factor = scale(places);
    return fraction(roundInteger(times(value.p, factor), value.q, mode), factor);
  }
  const factor = scale(-places);
  return fraction(times(roundInteger(value.p, times(value.q, factor), mode), factor), 1n);
}
export const text = (value, places, keep) => digits(roundInteger(times(value.p, scale(places)), value.q), places, keep);
export const encoded = (value, places, keep) => ({ numerator: String(value.p), denominator: String(value.q), display: text(value, places, keep) });
export function shortestDiffers(value, shortest) {
  const scaled = value.p * scale(8);
  if (scaled % value.q !== 0n) return false;
  const exact = digits(scaled / value.q, 8, 0);
  if (!shortest.includes('e')) return shortest !== exact;
  const [integer, fraction = ''] = exact.replace(/^-/u, '').split('.');
  const significant = (integer + fraction).replace(/^0+|0+$/gu, '');
  if (!significant) return true;
  const exponent = integer === '0' ? -(fraction.search(/[1-9]/u) + 1) : integer.length - 1;
  const leading = significant[0] + (significant.length > 1 ? '.' + significant.slice(1) : '');
  return shortest !== (value.p < 0n ? '-' : '') + leading + 'e' + (exponent >= 0 ? '+' : '') + exponent;
}
export function proofSides(kind, a, b, basis) {
  const [left, right] = cross(a, b);
  return kind === 'min_balance' ? [left, right] : [times(10000n, plus(left, -right)), times(BigInt(basis), left)];
}

export function binaryText(value, places, keep) {
  if (!Number.isFinite(value)) return null;
  const raw = new DataView(new ArrayBuffer(8));
  raw.setFloat64(0, value, true);
  const low = raw.getUint32(0, true), high = raw.getUint32(4, true);
  const exponent = (high >>> 20) & 2047;
  const head = (high & 0xfffff) | (exponent ? 0x100000 : 0);
  const mantissa = (BigInt(head) << 32n) + BigInt(low);
  const shift = (exponent || 1) - 1075;
  const scaled = mantissa * scale(places);
  if (shift < -82) return digits(0n, places, keep);
  if (shift > 0 && scaled > scratchBound >> BigInt(shift)) return null;
  const signed = high >>> 31 ? -scaled : scaled;
  return digits(shift >= 0 ? signed << BigInt(shift) : roundInteger(signed, 1n << BigInt(-shift)), places, keep);
}
