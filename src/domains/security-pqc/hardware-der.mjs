import { byteReader, strictInstantMs } from './hardware-platform.mjs';

export class DerError extends Error {}
export function der(condition) {
  if (!condition) throw new DerError('Invalid DER evidence.');
}

export function compareBytes(a, b) {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

export const equalBytes = (a, b) => a.length === b.length && compareBytes(a, b) === 0;
export const hex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');

export function unsigned(bytes) {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
}

export function modPow(base, exponent, modulus) {
  let value = 1n;
  while (exponent > 0n) {
    if (exponent & 1n) value = value * base % modulus;
    base = base * base % modulus;
    exponent >>= 1n;
  }
  return value;
}

export function integerEncoding(bytes) {
  der(bytes.length > 0);
  if (bytes.length > 1) {
    der(!(bytes[0] === 0 && bytes[1] < 128) && !(bytes[0] === 255 && bytes[1] >= 128));
  }
}

export function natural(node, maxBytes = 20, tag = 0x02) {
  const bytes = expect(node, tag).value;
  der(bytes.length <= maxBytes && bytes[0] < 128);
  return unsigned(bytes);
}

export function serial(bytes) {
  integerEncoding(bytes);
  der(bytes.length <= 20 && bytes[0] < 128 && !(bytes.length === 1 && bytes[0] === 0));
  return hex(bytes);
}

export function oidValue(bytes) {
  der(bytes.length > 0 && bytes.length <= 64);
  const arcs = [];
  let arc = 0n;
  let start = true;
  for (const byte of bytes) {
    der(!start || byte !== 128);
    arc = (arc << 7n) | BigInt(byte & 127);
    start = byte < 128;
    if (start) {
      arcs.push(arc);
      arc = 0n;
    }
  }
  der(start);
  const first = arcs.shift();
  const prefix = first < 40n ? 0n : first < 80n ? 1n : 2n;
  return [prefix, first - 40n * prefix, ...arcs].join('.');
}

export const oid = node => oidValue(expect(node, 0x06).value);

function bitPadding(bytes) {
  der(bytes.length > 0 && bytes[0] <= 7);
  const unused = bytes[0];
  der(bytes.length === 1 ? unused === 0 : (bytes.at(-1) & ((1 << unused) - 1)) === 0);
}

export function bits(node) {
  const bytes = expect(node, 0x03).value;
  der(bytes.length > 1 && bytes[0] === 0);
  return bytes.subarray(1);
}

const ascii = (bytes, min, max) => bytes.every(byte => byte >= min && byte <= max);
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export function textValue(bytes, tag) {
  switch (tag) {
    case 0x0c:
      try { return utf8.decode(bytes); } catch { throw new DerError('Invalid UTF-8 in DER.'); }
    case 0x12:
      der(bytes.every(byte => byte === 32 || (byte >= 48 && byte <= 57)));
      break;
    case 0x13:
      der(ascii(bytes, 32, 122) && /^[A-Za-z0-9 '()+,./:=?-]*$/u.test(String.fromCharCode(...bytes)));
      break;
    case 0x16:
      der(ascii(bytes, 0, 127));
      break;
    case 0x1a:
      der(ascii(bytes, 32, 126));
      break;
    case 0x1c:
    case 0x1e: {
      const width = tag === 0x1c ? 4 : 2;
      der(bytes.length % width === 0);
      const chars = [];
      for (let i = 0; i < bytes.length; i += width) {
        let scalar = 0;
        for (let j = 0; j < width; j++) scalar = scalar * 256 + bytes[i + j];
        der(scalar <= 0x10ffff && !(scalar >= 0xd800 && scalar <= 0xdfff));
        chars.push(String.fromCodePoint(scalar));
      }
      return chars.join('');
    }
    default:
      der(false);
  }
  return String.fromCharCode(...bytes);
}

export function derTime(node, choice = true) {
  der(node?.tag === 0x18 || (choice && node?.tag === 0x17));
  const value = node.value;
  const utc = node.tag === 0x17;
  const width = utc ? 2 : 4;
  der(value.length === width + 11 && value.at(-1) === 90 && ascii(value.subarray(0, -1), 48, 57));
  const digits = String.fromCharCode(...value);
  const year = utc ? Number(digits.slice(0, 2)) : Number(digits.slice(0, 4));
  der(year !== 0 || utc);
  der(!choice || utc || year < 1950 || year >= 2050);
  const fullYear = utc ? (year < 50 ? '20' : '19') + digits.slice(0, 2) : digits.slice(0, 4);
  const rest = digits.slice(width);
  const ms = strictInstantMs(`${fullYear}-${rest.slice(0, 2)}-${rest.slice(2, 4)}T${rest.slice(4, 6)}:${rest.slice(6, 8)}:${rest.slice(8)}`);
  der(Number.isFinite(ms));
  return ms;
}

function primitive(node) {
  const { tag, value } = node;
  switch (tag) {
    case 0x01: der(value.length === 1 && (value[0] === 0 || value[0] === 255)); break;
    case 0x02:
    case 0x0a: integerEncoding(value); break;
    case 0x03: bitPadding(value); break;
    case 0x04: break;
    case 0x05: der(value.length === 0); break;
    case 0x06: oidValue(value); break;
    case 0x17:
    case 0x18: derTime(node, tag === 0x17); break;
    default: textValue(value, tag);
  }
}

function readNodes(bytes, budget, level, single = false) {
  const reader = byteReader(bytes, 'malformed_der');
  const nodes = [];
  while (reader.left() > 0) {
    der(budget.remaining > 0 && reader.left() >= 2);
    budget.remaining--;
    const start = reader.position();
    const tag = reader.u8();
    der((tag & 31) !== 31 && tag !== 0 && (tag & 0xc0) !== 0x40 && (tag & 0xc0) !== 0xc0);
    let length = reader.u8();
    if (length >= 128) {
      const count = length & 127;
      der(count >= 1 && count <= 3 && reader.left() >= count);
      length = reader.u8();
      der(length !== 0);
      for (let i = 1; i < count; i++) length = length * 256 + reader.u8();
      der(length >= 128);
    }
    der(length <= reader.left());
    const value = reader.take(length);
    const node = { tag, value, raw: bytes.subarray(start, reader.position()), budget, level };
    if (tag & 0x20) {
      der(level < 16 && (tag === 0x30 || tag === 0x31 || (tag & 0xc0) === 0x80));
      node.children = readNodes(value, budget, level + 1);
      if (tag === 0x31) {
        der(node.children.every((child, i, children) => i === 0 || compareBytes(children[i - 1].raw, child.raw) <= 0));
      }
    } else if ((tag & 0xc0) === 0) {
      primitive(node);
    }
    nodes.push(node);
    if (single) {
      der(reader.left() === 0);
      break;
    }
  }
  return nodes;
}

export function tree(bytes, limit) {
  const [root] = readNodes(bytes, { remaining: limit }, 0, true);
  der(root !== undefined);
  return root;
}

export function embedded(node, bytes = node.value) {
  const [root] = readNodes(bytes, node.budget, node.level + 1, true);
  der(root !== undefined);
  return root;
}

export function expect(node, tag) {
  der(node?.tag === tag);
  return node;
}

export function children(node, minimum, maximum = minimum, tag = 0x30) {
  const items = expect(node, tag).children;
  der(items.length >= minimum && items.length <= maximum);
  return items;
}
