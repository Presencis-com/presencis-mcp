// The certificate subset accepts v3 certificates and custom v1 end entities. Names use exact DER
// matching, with UTF-8, PrintableString, BMPString and UniversalString directory values plus IA5
// domain and mail attributes. SAN supports mail, DNS, URI, IP, directoryName and registeredID.
// Other name forms, unique identifiers, name and policy constraints, and restricted key profiles
// fail closed. Noncritical unknown extensions are opaque. The only modeled restrictive EKU is
// the TPM endorsement purpose. Keys use RSA, named P-256/P-384 points or Ed25519.
// Revocation accepts complete, direct, signed v2 issuer snapshots. Indirect, delta, scoped and
// partitioned snapshots, unsupported critical or entry extensions, and removeFromCRL are refused.
import { inputSchema, invalidRequest, kind, schema } from './hardware-request.mjs';
import { honesty } from './hardware-result.mjs';
import { hardwareCli } from './hardware-cli.mjs';
import { bindHardwareChain, hardwareVerifier, maxResponseBytes } from './hardware-verify.mjs';

export {
  inputSchema, invalidRequest, kind, schema,
} from './hardware-request.mjs';
export { receiptProperties, responseSchema } from './hardware-schema.mjs';
export {
  bindHardwareChain, hardwareVerifier, maxResponseBytes, verifyHardwareChainOffline,
} from './hardware-verify.mjs';

export const route = '/v1/attestation/hardware-chain';
const summary = 'Verify a hardware certificate path and supplied revocation snapshots.';
const boundary = honesty('custom_hardware_root');

export const hardwareChain = {
  type: 'stateless', api: kind, units: 3,
  catalog: {
    name: 'Hardware certificate chain verification', domain: 'Security', note: summary,
    limit: 'Up to six intermediate certificates, four caller roots and four revocation snapshots.',
  },
  release: { keywords: ['hardware-chain'], scopeNote: boundary, capabilityDomain: 'Security' },
  operations: [{
    path: route, kind, schema, method: 'verifyHardwareChain', tool: 'verify_hardware_chain', command: 'verify-hardware-chain',
    label: 'Hardware certificate chain', toolDescription: summary + ' ' + boundary +
      ' Vendor root pin sets are empty. Submit caller roots under a mode that permits them.',
    documentDescription: 'Certificate profile, evaluation time, public leaf certificate and optional chain, roots and CRLs.',
    documentSchema: inputSchema,
    parse: { exactNumbers: true, exactIntCode: invalidRequest, receiptExactNumbers: true },
    echoes: ['verify_id', 'hardware_profile', 'evaluated_at'], maxResponseBytes,
    bind: bindHardwareChain, verifier: hardwareVerifier, cli: hardwareCli,
    release: { exampleFile: 'hardware-chain-example.json', boundary, fixedStatements: [...hardwareVerifier.alwaysFalse] },
  }],
};
