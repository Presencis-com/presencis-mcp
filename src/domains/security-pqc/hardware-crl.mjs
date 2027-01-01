import { children, der, DerError, derTime, embedded, equalBytes, expect, natural, serial, tree } from './hardware-der.mjs';
import { authority, authorityMatches, extensions, ku, name } from './hardware-cert.mjs';
import { signatureProfile } from './hardware-algorithms.mjs';

const numberId = '2.5.29.20', akiId = '2.5.29.35', reasonId = '2.5.29.21', invalidityId = '2.5.29.24';
const unsupportedCrl = new Set(['2.5.29.27', '2.5.29.28', '2.5.29.46']);
const unsupportedEntry = new Set(['2.5.29.23', '2.5.29.29']);

function revokedEntries(node, thisUpdate) {
  const revoked = new Set();
  for (const item of children(node, 1, 2048)) {
    const [number, date, extensionNode] = children(item, 2, 3);
    const id = serial(expect(number, 0x02).value);
    der(!revoked.has(id) && derTime(date) <= thisUpdate);
    revoked.add(id);
    if (!extensionNode) continue;
    for (const [extensionId, { critical, data }] of extensions(extensionNode, 16)) {
      der(!critical && !unsupportedEntry.has(extensionId));
      if (extensionId === reasonId) {
        const reason = natural(embedded(data), 1, 0x0a);
        der(reason <= 10n && reason !== 7n && reason !== 8n);
      }
      if (extensionId === invalidityId) derTime(embedded(data), false);
    }
  }
  return revoked;
}

export function parseCrl(bytes) {
  const [tbs, outer, value] = children(tree(bytes, 32768), 3);
  const fields = [...children(tbs, 5, 7)];
  der(natural(fields.shift(), 1) === 1n);
  const inner = fields.shift();
  const issuer = name(fields.shift());
  der(issuer.attributes.length > 0);
  const thisUpdate = derTime(fields.shift());
  const nextUpdate = fields[0]?.tag === 0x17 || fields[0]?.tag === 0x18 ? derTime(fields.shift()) : null;
  der(nextUpdate === null || thisUpdate <= nextUpdate);
  const revoked = fields[0]?.tag === 0x30 ? revokedEntries(fields.shift(), thisUpdate) : new Set();
  der(fields.length === 1);
  const table = extensions(children(fields[0], 1, 1, 0xa0)[0], 32);
  der([...table].every(([id, extension]) => !extension.critical && !unsupportedCrl.has(id)));
  der(table.has(numberId) && table.has(akiId));
  natural(embedded(table.get(numberId).data));
  const aki = authority(embedded(table.get(akiId).data));
  der(aki.key);
  const signature = signatureProfile(inner, outer, value);
  der(signature !== null);
  return { issuer, thisUpdate, nextUpdate, revoked, aki, signature, tbs: tbs.raw };
}

export function checkCrls(snapshots, path, evaluatedMs, required, verify) {
  const issuers = path.slice(1);
  const byIssuer = new Map();
  let invalid = false, badSignature = false, stale = false, revoked = false, covered = 0;
  for (const bytes of snapshots) {
    let crl;
    try {
      crl = parseCrl(bytes);
    } catch (error) {
      if (!(error instanceof DerError)) throw error;
      invalid = true;
      continue;
    }
    const candidates = issuers.filter(issuer => equalBytes(crl.issuer.raw, issuer.subject.raw) &&
      authorityMatches(crl.aki, issuer));
    if (candidates.length !== 1 || !(candidates[0].usage & ku.crlSign)) {
      invalid = true;
      continue;
    }
    const issuer = candidates[0];
    if (!byIssuer.has(issuer)) byIssuer.set(issuer, []);
    byIssuer.get(issuer).push(crl);
  }
  for (const [issuer, list] of byIssuer) {
    if (list.length !== 1) {
      invalid = true;
      continue;
    }
    const [crl] = list;
    if (!verify(crl.signature, crl.tbs, issuer.key)) {
      badSignature = true;
      continue;
    }
    if (crl.nextUpdate === null || evaluatedMs < crl.thisUpdate || evaluatedMs > crl.nextUpdate) {
      stale = true;
      continue;
    }
    covered++;
    if (crl.revoked.has(path[path.indexOf(issuer) - 1].serial)) revoked = true;
  }
  const coverage = covered === 0 ? 'none' : covered === issuers.length ? 'complete' : 'partial';
  let code = null;
  if (invalid) code = 'crl_invalid';
  else if (badSignature) code = 'crl_signature_invalid';
  else if (revoked) code = 'cert_revoked';
  else if (stale || (required && coverage !== 'complete')) code = 'crl_missing_or_stale';
  return { code, crl_checked: covered > 0, crl_coverage: coverage, crl_revoked_match: covered > 0 ? revoked : null };
}
