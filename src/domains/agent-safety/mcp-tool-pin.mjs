import {
  ARTIFACTS, FALSE_FIELDS, HONESTY, INVALID, KIND, LIMIT, PATH, SCHEMA, budget,
  enforcementSchema, exampleCandidate, manifestSchema, publishDocumentSchema,
} from './mcp-pin-contract.mjs';
import { projectInventory } from './mcp-pin-manifest.mjs';
import { localPrimitives } from './mcp-pin-replay.mjs';
import { flags, runMcpPin } from './mcp-pin-cli.mjs';
import { bindMcpToolPin, integersHold, manifestMatches, policyMatches, receiptHolds } from './mcp-pin-verify.mjs';

const work = budget(localPrimitives.canonicalize, localPrimitives.sha256Hex);
const manifest = projectInventory(exampleCandidate, () => [], work);
export const { sample, caughtSample, documentSchema } =
  publishDocumentSchema({ manifest, approved_sha256: work.wire(manifest) });

const note = 'Sign an assessment of drift and hidden tool instructions.';
export default {
  type: 'stateless', api: KIND, units: 3,
  catalog: { name: 'MCP Tool Pinning', domain: 'agent-safety', note,
    limit: '8 tools, 49,152 canonical UTF-8 bytes per request' },
  release: { keywords: ['mcp-tool-pin', 'tool-integrity', 'supply-chain'], scopeNote: HONESTY, capabilityDomain: 'Agent safety' },
  operations: [{
    method: 'pinMcpTools', tool: 'pin_mcp_tools', command: 'pin-mcp-tools', path: PATH, kind: KIND, schema: SCHEMA,
    label: 'MCP tool pin', parse: { exactNumbers: true, exactIntCode: INVALID, responseExactNumbers: true },
    maxResponseBytes: LIMIT.response, documentSchema, echoes: ['mode'], bind: bindMcpToolPin,
    toolDescription: note + ' Sends inventory to the remote verification service. Local command: pin-mcp-tools.',
    documentDescription: documentSchema.description,
    verifier: {
      graded: true, alwaysFalse: FALSE_FIELDS,
      invariants: [{ description: 'consistent assessment', holds: receiptHolds }],
      integers: [{ description: 'bounded integer counts', holds: integersHold }],
      artifacts: [[manifestSchema, manifestMatches], [enforcementSchema, policyMatches]].map(([shape, matches], i) => {
        const field = ARTIFACTS[i];
        return { fields: { [field]: shape }, digestField: field + '_sha256', due: () => true, matches };
      }),
    },
    cli: {
      help: 'Pin or verify local MCP tools.', flags, run: runMcpPin,
      usage: '<file> --out <file> [--offline] [--pin-file <file> --approved-sha256 <digest>] ' +
        '[--server-id <id> --identity-sha256 <digest>] [--ci]',
    },
    release: { exampleFile: 'mcp-tool-pin.json', boundary: HONESTY },
  }],
};
