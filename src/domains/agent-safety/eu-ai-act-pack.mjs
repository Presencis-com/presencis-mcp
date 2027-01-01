import {
  INVALID, KIND, LIMIT, SCHEMA, documentDescription, fixedFalseFields, honestyBoundary, summary,
} from './eu-ai-act-pack-contract.mjs';
import { documentSchema, evidenceSchema, remediationSchema } from './eu-ai-act-pack-schema.mjs';
import {
  bindEuAiActPack, evidenceDue, evidenceMatches, integersHold, receiptHolds, remediationDue, remediationMatches,
} from './eu-ai-act-pack-verify.mjs';

export default {
  type: 'stateless',
  api: KIND,
  units: 3,
  catalog: {
    name: 'EU AI Act Evidence Pack',
    domain: 'agent-safety',
    note: summary,
    limit: '24,576 canonical request bytes, 16 session events',
  },
  release: {
    keywords: ['eu-ai-act-pack', 'ai-audit-evidence'],
    scopeNote: honestyBoundary,
    capabilityDomain: 'Agent safety',
  },
  operations: [{
    path: '/v1/agent/eu-ai-act-pack',
    kind: KIND,
    schema: SCHEMA,
    method: 'buildEuAiActPack',
    tool: 'build_eu_ai_act_pack',
    command: 'build-eu-ai-act-pack',
    label: 'EU AI Act evidence pack',
    parse: { exactNumbers: true, exactIntCode: INVALID, responseExactNumbers: true },
    maxResponseBytes: LIMIT.response,
    documentSchema,
    toolDescription: summary,
    documentDescription,
    echoes: ['profile', 'system_sha256', 'evaluated_at'],
    bind: bindEuAiActPack,
    verifier: {
      graded: true,
      alwaysFalse: fixedFalseFields,
      invariants: [{ description: 'reproduce the signed evidence assessment', holds: receiptHolds }],
      integers: [{ description: 'carry exact bounded counts and scores', holds: integersHold }],
      artifacts: [
        {
          fields: { eu_ai_act_evidence_pack: evidenceSchema },
          digestField: 'eu_ai_act_evidence_pack_sha256',
          due: evidenceDue,
          matches: evidenceMatches,
        },
        {
          fields: { eu_ai_act_remediation_plan: remediationSchema },
          digestField: 'eu_ai_act_remediation_plan_sha256',
          due: remediationDue,
          matches: remediationMatches,
        },
      ],
    },
    cli: { help: summary },
    release: { exampleFile: 'eu-ai-act-pack.json', boundary: honestyBoundary },
  }],
};
