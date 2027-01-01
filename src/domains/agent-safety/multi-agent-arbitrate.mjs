import { FIXED_FLAGS, HONESTY, INVALID, KIND, LIMIT, PATH, SCHEMA } from './multi-agent-arbitrate-contract.mjs';
import { documentSchema, graphSchema, inputDescription, planSchema, summary } from './multi-agent-arbitrate-schema.mjs';
import { bindMultiAgentArbitrate, graphDue, graphMatches, integersHold, planDue, planMatches, receiptHolds }
  from './multi-agent-arbitrate-verify.mjs';

export default {
  type: 'stateless', api: KIND, units: 3,
  catalog: {
    name: 'Multi-Agent Action Arbitrator', domain: 'agent-safety', note: summary,
    limit: '8 actions, 6,144 canonical request bytes',
  },
  release: { keywords: ['agent-arbitration', 'deadlock-detection'], scopeNote: summary, capabilityDomain: 'Agent safety' },
  operations: [{
    method: 'arbitrateAgentActions', tool: 'arbitrate_agent_actions', command: 'arbitrate-agent-actions',
    path: PATH, kind: KIND, schema: SCHEMA, label: 'Multi-agent arbitration',
    parse: { exactNumbers: true, exactIntCode: INVALID, responseExactNumbers: true },
    maxResponseBytes: LIMIT.response, documentSchema,
    toolDescription: summary, documentDescription: inputDescription,
    echoes: ['batch_id'], bind: bindMultiAgentArbitrate,
    verifier: {
      graded: true,
      invariants: [{ description: 'carry a reproducible arbitration result', holds: receiptHolds }],
      integers: [{ description: 'carry exact bounded arbitration values', holds: integersHold }],
      alwaysFalse: FIXED_FLAGS,
      artifacts: [
        { fields: { arbitration_graph: graphSchema }, digestField: 'arbitration_graph_sha256', due: graphDue, matches: graphMatches },
        { fields: { arbitration_plan: planSchema }, digestField: 'arbitration_plan_sha256', due: planDue, matches: planMatches },
      ],
    },
    cli: { help: summary },
    release: { exampleFile: 'multi-agent-arbitrate.json', boundary: HONESTY },
  }],
};
