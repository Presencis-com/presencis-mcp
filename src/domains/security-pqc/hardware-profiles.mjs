import { embedded, hex, oid, textValue, unsigned } from './hardware-der.mjs';
import { ku } from './hardware-cert.mjs';

const sgx = '1.2.840.113741.1.13.1';
const amd = '1.3.6.1.4.1.3704.1';
const ek = '2.23.133.8.1';
const amdTcb = { '3.1': 'bootloader', '3.2': 'tee', '3.3': 'snp', '3.8': 'microcode' };
const intelProfile = profile => profile === 'intel_sgx_pck' || profile === 'intel_tdx_pck';

export function profileExtensions(profile) {
  if (intelProfile(profile)) return [sgx];
  if (profile === 'amd_sev_snp_vcek') return [1, 2, 4, ...Array.from({ length: 8 }, (_, i) => `3.${i + 1}`)]
    .map(suffix => `${amd}.${suffix}`);
  return [];
}

export const purposeAllowed = (eku, profile) => eku === null ||
  (profile === 'tpm2_ek' && eku.length === 1 && eku[0] === ek);

class ProfileMismatch extends Error {}
const need = condition => {
  if (!condition) throw new ProfileMismatch();
};

function typedChildren(node, base, count) {
  need(node?.tag === 0x30 && node.children.length > 0 && node.children.length <= count);
  const values = new Map();
  for (const field of node.children) {
    need(field.tag === 0x30 && field.children.length === 2);
    const [idNode, value] = field.children;
    need(idNode.tag === 0x06);
    const id = oid(idNode);
    need(id.startsWith(`${base}.`) && !values.has(id));
    values.set(id, value);
  }
  return values;
}

function integer(node, maximum, tag = 0x02) {
  need(node?.tag === tag && node.value.length <= 3 && node.value[0] < 128);
  const value = unsigned(node.value);
  need(value <= BigInt(maximum));
  return Number(value);
}

function octets(node, length) {
  need(node?.tag === 0x04 && node.value.length === length);
  return hex(node.value);
}

function intelEvidence(cert, extension) {
  need(cert.key?.type === 'p256' && (cert.usage & ku.digitalSignature));
  const fields = typedChildren(extension, sgx, 7);
  const tcbId = `${sgx}.2`;
  const tcb = typedChildren(fields.get(tcbId), tcbId, 18);
  need(tcb.size === 18);
  const result = {
    component_svns: Array.from({ length: 16 }, (_, i) => integer(tcb.get(`${tcbId}.${i + 1}`), 255)),
    pce_svn: integer(tcb.get(`${tcbId}.17`), 65535),
    cpu_svn: octets(tcb.get(`${tcbId}.18`), 16),
  };
  for (const [id, value] of fields) {
    switch (id.slice(sgx.length + 1)) {
      case '1': octets(value, 16); break;
      case '2': break;
      case '3': result.pce_id = octets(value, 2); break;
      case '4': result.fmspc = octets(value, 6); break;
      case '5': result.sgx_type = integer(value, 1, 0x0a); break;
      case '6': octets(value, 16); break;
      case '7':
        for (const [setting, definition] of typedChildren(value, id, 3)) {
          need([1, 2, 3].some(index => setting === `${id}.${index}`));
          need(definition.tag === 0x01);
        }
        break;
      default: need(false);
    }
  }
  return result;
}

function amdEvidence(cert, fields) {
  need(cert.key?.type === 'p384' && (cert.usage & ku.digitalSignature));
  const result = {};
  for (const [suffix, value] of fields) {
    if (value === null) continue;
    if (Object.hasOwn(amdTcb, suffix)) result[amdTcb[suffix]] = integer(value, 255);
    else if (suffix === '1') integer(value, 0);
    else if (suffix === '2') {
      need(value.tag === 0x16 && /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/u.test(textValue(value.value, 0x16)));
    } else if (['3.4', '3.5', '3.6', '3.7'].includes(suffix)) integer(value, 0);
    else if (suffix === '4') octets(value, 64);
    else need(false);
  }
  need(Object.keys(result).length === 4);
  return result;
}

function tpmEvidence(cert) {
  need(cert.eku?.includes(ek));
  const type = cert.key?.type;
  need(type === 'rsa' ? (cert.usage & ku.keyEncipherment) :
    (type === 'p256' || type === 'p384') && (cert.usage & ku.keyAgreement));
  if (cert.san?.critical) {
    const identityOids = ['2.23.133.2.1', '2.23.133.2.2', '2.23.133.2.3'];
    const directories = cert.san.names.filter(entry => entry.tag === 0xa4);
    if (directories.length > 0 || cert.subject.attributes.length === 0) {
      need(directories.length === 1);
      const attrs = directories[0].directory.attributes;
      need(attrs.length === identityOids.length);
      for (const [index, id] of identityOids.entries()) {
        const matches = attrs.filter(attribute => attribute.id === id);
        need(matches.length === 1);
        need(matches[0].value.tag === 0x0c);
        const value = textValue(matches[0].value.value, 0x0c);
        need(index === 1 ? value.length > 0 : /^id:[0-9A-Fa-f]{8}$/u.test(value));
      }
    }
  }
  return {};
}

export function evidenceFor(cert, profile) {
  if (profile === 'custom_hardware_root') return {};
  const intel = cert.extensions.get(sgx);
  const intelValue = intel && embedded(intel.data);
  const amdValues = new Map();
  for (const [id, { data }] of cert.extensions) {
    if (!id.startsWith(`${amd}.`)) continue;
    const suffix = id.slice(amd.length + 1);
    // A legacy VCEK hardware ID is 64 raw bytes.
    amdValues.set(suffix, suffix === '4' && data.value.length === 64 ? null : embedded(data));
  }
  try {
    if (intelProfile(profile)) return amdValues.size ? null : intelEvidence(cert, intelValue);
    if (profile === 'amd_sev_snp_vcek') return intel ? null : amdEvidence(cert, amdValues);
    return intel || amdValues.size ? null : tpmEvidence(cert);
  } catch (error) {
    if (error instanceof ProfileMismatch) return null;
    throw error;
  }
}
