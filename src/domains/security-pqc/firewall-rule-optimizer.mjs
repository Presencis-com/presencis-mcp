import {
  API, ARTIFACT, COMMITMENT, HONESTY, INPUT_DESCRIPTION, INVALID, PATH, SCHEMA, SUMMARY, fixedStatements,
  input as documentSchema, patchBundleSchema, patched,
} from './firewall-schema.mjs';
import { bindFirewallRequest } from './firewall-bind.mjs';
import { matchesFirewallPatch, receiptIntegersHold, receiptReplays } from './firewall-verify.mjs';

export const firewallRuleOptimizer = {
  type: 'stateless', api: API, units: 4,
  catalog: {
    name: 'Optimize firewall rules', domain: 'Security', note: SUMMARY,
    limit: 'Up to 64 rules, 16 exposures and 16 required flows',
  },
  release: { keywords: ['firewall-rule-optimizer'], scopeNote: HONESTY, capabilityDomain: 'Security' },
  operations: [{
    path: PATH, kind: API, schema: SCHEMA, method: 'optimizeFirewallRules', tool: 'optimize_firewall_rules',
    command: 'optimize-firewall-rules', label: 'Firewall rule optimization', toolDescription: SUMMARY,
    documentDescription: INPUT_DESCRIPTION, documentSchema,
    parse: { exactNumbers: true, exactIntCode: INVALID, responseExactNumbers: true },
    echoes: ['request_id'], bind: bindFirewallRequest,
    verifier: {
      graded: true, alwaysFalse: fixedStatements,
      integers: [{ description: 'Every count and index is within its published range', holds: receiptIntegersHold }],
      invariants: [{ description: 'The declared policy reproduces the signed minimum, diagnostics, and patch', holds: receiptReplays }],
      artifacts: [{
        fields: { [ARTIFACT]: patchBundleSchema }, digestField: COMMITMENT,
        due: receipt => patched(receipt.verdict), matches: matchesFirewallPatch, alwaysFalse: fixedStatements,
      }],
    },
    cli: { help: SUMMARY },
    release: { exampleFile: 'firewall-rule-optimizer.json', boundary: HONESTY, fixedStatements },
  }],
};
