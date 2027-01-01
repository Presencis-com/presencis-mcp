export const IDENTIFIER_PATTERN = '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$';
export const SHA256_PATTERN = '^[a-f0-9]{64}$';
export const INSTANT_PATTERN = '^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\\.[0-9]{1,3})?Z$';

const instant = new RegExp(INSTANT_PATTERN, 'u');

export function strictInstantMs(value) {
  if (typeof value !== 'string' || !instant.test(value)) return NaN;
  const [seconds, fraction = ''] = value.slice(0, -1).split('.');
  const full = `${seconds}.${fraction.padEnd(3, '0')}Z`;
  const ms = Date.parse(full);
  return Number.isFinite(ms) && new Date(ms).toISOString() === full ? ms : NaN;
}

export function byteReader(bytes, short) {
  let at = 0;
  const claim = count => {
    if (count > bytes.length - at) throw new RangeError(short);
    const start = at;
    at += count;
    return start;
  };
  return {
    position: () => at,
    left: () => bytes.length - at,
    u8: () => bytes[claim(1)],
    take: count => bytes.subarray(claim(count), at),
  };
}
