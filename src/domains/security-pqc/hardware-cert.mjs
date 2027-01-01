import {
  children, der, DerError, derTime, embedded, equalBytes, expect, natural, oid, oidValue, serial, textValue, tree,
} from './hardware-der.mjs';
import { keyProfile, signatureProfile } from './hardware-algorithms.mjs';

export const ku = Object.freeze({
  digitalSignature: 0x80, keyEncipherment: 0x20, keyAgreement: 0x08, keyCertSign: 0x04, crlSign: 0x02,
});
const basicId = '2.5.29.19', usageId = '2.5.29.15', ekuId = '2.5.29.37';
const skiId = '2.5.29.14', akiId = '2.5.29.35', sanId = '2.5.29.17';
const known = new Set([basicId, usageId, ekuId, skiId, akiId, sanId]);
const unsupportedRestrictions = new Set(['2.5.29.16', '2.5.29.30', '2.5.29.33', '2.5.29.36', '2.5.29.54']);
const directoryStrings = new Set([0x0c, 0x13, 0x1c, 0x1e]);
const ia5Names = new Set(['0.9.2342.19200300.100.1.25', '1.2.840.113549.1.9.1']);

export function name(node) {
  const rdns = children(node, 0, 64);
  const attributes = [];
  for (const rdn of rdns) {
    for (const entry of children(rdn, 1, 64, 0x31)) {
      der(attributes.length < 64);
      const [type, value] = children(entry, 2);
      const id = oid(type);
      der(value.value.length > 0 &&
        (ia5Names.has(id) ? value.tag === 0x16 : directoryStrings.has(value.tag)));
      der(!/[\u0000-\u001f\u007f]/u.test(textValue(value.value, value.tag)));
      attributes.push({ id, value });
    }
  }
  return { raw: node.raw, attributes };
}

const dns = /^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.?$/iu;
const uriChars = "-a-z0-9._~!$&'()*+,;=";
const ipLiteral = String.raw`\[(?:[a-f0-9:.]+|v[0-9a-f]+\.[${uriChars}:]+)\]`;
const authoritySyntax = `(?:[${uriChars}%:]*@)?(?:[${uriChars}%]*|${ipLiteral})(?::[0-9]*)?`;
const pathChars = `${uriChars}%:@/`;
const uri = new RegExp(`^[a-z][a-z0-9+.-]*:(?://${authoritySyntax}(?=[/?#]|$)|(?!//))` +
  `[${pathChars}]*(?:\\?[${pathChars}?]*)?(?:#[${pathChars}?]*)?$`, 'iu');

function generalName(node) {
  const { tag, value } = node;
  if (tag === 0xa4) {
    const directory = name(children(node, 1, 1, 0xa4)[0]);
    der(directory.attributes.length > 0);
    return { tag, directory };
  }
  if (tag === 0x87) {
    der(value.length === 4 || value.length === 16);
    return { tag };
  }
  if (tag === 0x88) {
    oidValue(value);
    return { tag };
  }
  if (tag === 0xa0 || tag === 0xa3 || tag === 0xa5) throw new UnsupportedName('Unsupported general name.');
  der(tag === 0x81 || tag === 0x82 || tag === 0x86);
  der(value.length > 0 && value.every(byte => byte >= 33 && byte <= 126));
  const text = textValue(value, 0x16);
  if (tag === 0x82) der(text.length <= 254 && dns.test(text));
  if (tag === 0x81) {
    const at = text.lastIndexOf('@');
    der(at > 0 && /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$/u.test(text.slice(0, at)) &&
      !text.slice(at + 1).startsWith('*') && dns.test(text.slice(at + 1)));
  }
  if (tag === 0x86) {
    der(uri.test(text) && !/%(?![a-f0-9]{2})/iu.test(text) && !/^https?:(?!\/\/[^/?#])/iu.test(text));
    try { new URL(text); } catch (error) {
      if (!(error instanceof TypeError)) throw error;
      der(false);
    }
  }
  return { tag };
}

export function extensions(node, max) {
  const table = new Map();
  for (const entry of children(node, 1, max)) {
    const fields = children(entry, 2, 3);
    const id = oid(fields[0]);
    const critical = fields.length === 3;
    if (critical) der(expect(fields[1], 0x01).value[0] === 255);
    const data = expect(fields.at(-1), 0x04);
    der(!table.has(id));
    table.set(id, { critical, data });
  }
  return table;
}

export function authority(node) {
  let last = -1, key, names, serialNumber;
  for (const field of children(node, 1, 3)) {
    const order = field.tag & 31;
    der(order > last);
    last = order;
    if (field.tag === 0x80) {
      der(field.value.length > 0);
      key = field.value;
    } else if (field.tag === 0xa1) {
      der(field.children.length > 0);
      names = field.children.map(generalName);
    } else {
      serialNumber = serial(expect(field, 0x82).value);
    }
  }
  der(Boolean(names) === Boolean(serialNumber));
  return { key, names, serialNumber };
}

export function authorityMatches(aki, parent) {
  return !aki || ((!aki.key || (parent.ski && equalBytes(aki.key, parent.ski))) &&
    (!aki.names || (aki.serialNumber === parent.serial &&
      aki.names.some(entry => entry.tag === 0xa4 && equalBytes(entry.directory.raw, parent.issuer.raw)))));
}

function basicConstraints(node, critical) {
  const fields = children(node, 0, 2);
  if (fields.length === 0) return { ca: false, pathLen: null, critical };
  der(expect(fields[0], 0x01).value[0] === 255);
  return { ca: true, pathLen: fields[1] ? natural(fields[1]) : null, critical };
}

function keyUsage(node) {
  const bytes = expect(node, 0x03).value;
  der(bytes.length === 2 || (bytes.length === 3 && bytes[0] === 7 && bytes[2] === 128));
  const last = bytes.at(-1);
  der((last & (1 << bytes[0])) !== 0);
  der(!((bytes[1] & 1) || bytes.length === 3) || Boolean(bytes[1] & ku.keyAgreement));
  return bytes[1];
}

function purposes(node) {
  const ids = children(node, 1, 4096).map(oid);
  der(new Set(ids).size === ids.length);
  return ids;
}

function certificateExtensions(table) {
  const decode = (id, read) => {
    const extension = table.get(id);
    return extension ? read(embedded(extension.data), extension.critical) : null;
  };
  return {
    basic: decode(basicId, basicConstraints),
    usage: decode(usageId, keyUsage),
    eku: decode(ekuId, purposes),
    ski: decode(skiId, node => {
      const value = expect(node, 0x04).value;
      der(value.length > 0);
      return value;
    }),
    aki: decode(akiId, authority),
    san: decode(sanId, (node, critical) => {
      try {
        return { critical, names: children(node, 1, 4096).map(generalName), unsupported: false };
      } catch (error) {
        if (error instanceof UnsupportedName) return { critical, names: [], unsupported: true };
        throw error;
      }
    }),
  };
}

class UnsupportedName extends DerError {}

export function hasUnsupportedConstraint(cert, admitted = []) {
  return [...cert.extensions].some(([id, extension]) => unsupportedRestrictions.has(id) ||
    (extension.critical && !known.has(id) && !admitted.includes(id))) ||
    Boolean(cert.san?.unsupported) ||
    (cert.subject.attributes.length === 0 && !(cert.san?.critical && cert.san.names.length > 0)) ||
    Boolean(cert.extensions.get(skiId)?.critical || cert.extensions.get(akiId)?.critical);
}

export function parseCertificate(bytes) {
  const [tbs, outer, signatureValue] = children(tree(bytes, 4096), 3);
  const fields = [...children(tbs, 6, 8)];
  const v3 = fields[0].tag === 0xa0;
  if (v3) der(natural(children(fields.shift(), 1, 1, 0xa0)[0], 1) === 2n);
  const [serialNode, inner, issuerNode, validity, subjectNode, spki, extensionNode] = fields;
  der(fields.length === 6 || (fields.length === 7 && v3));
  const serialNumber = serial(expect(serialNode, 0x02).value);
  const issuer = name(issuerNode), subject = name(subjectNode);
  der(issuer.attributes.length > 0);
  const [since, until] = children(validity, 2).map(node => derTime(node));
  der(since <= until);
  const table = extensionNode ? extensions(children(extensionNode, 1, 1, 0xa3)[0], 64) : new Map();
  const decoded = certificateExtensions(table);
  const key = keyProfile(spki);
  const signature = signatureProfile(inner, outer, signatureValue);
  return {
    bytes, tbs: tbs.raw, v3, serial: serialNumber, issuer, subject, since, until,
    spki: spki.raw, key, signature, extensions: table, ...decoded,
  };
}
