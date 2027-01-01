import {
  artifacts, bindRequest, boundary, inputSchema, invalidRequest, kind, matchesArtifact, receiptProperties, responseProperties,
  route, schema, validAssessment, validIntegers,
} from './pqc-migrate.mjs';
import { scanFlags, scanUsage, runScan } from './scan-pqc.mjs';
import { iamLeastPrivilege } from './iam-least-privilege.mjs';

const falseFields = ['keys_custodied', 'code_executed'];
const description = 'Prioritize post-quantum cryptography migration from a declared inventory. Return a signed assessment, a remediation plan, and a CycloneDX 1.6 cryptographic bill of materials.';

const plugins = [{
  type: 'stateless', api: kind, units: 3,
  catalog: { name: 'Post-quantum migration planner', domain: 'Security',
    note: 'Plans remediation and dependency order from declared cryptographic assets.',
    limit: '≤ 64 cryptographic assets · 512 KiB per request' },
  release: { keywords: ['pqc-migration'], scopeNote: boundary, capabilityDomain: 'Security' },
  operations: [{
    path: route, kind, schema, method: 'planPqcMigration', tool: 'plan_pqc_migration', command: 'scan-pqc',
    label: 'Post-quantum migration', toolDescription: description,
    documentDescription: 'Cryptographic assets, policy profile, migration horizon, and optional dependency and host evidence.',
    documentSchema: inputSchema,
    parse: { exactNumbers: true, exactIntCode: invalidRequest, responseExactNumbers: true },
    bind: bindRequest,
    verifier: {
      graded: true, alwaysFalse: falseFields,
      integers: [{ description: 'assessment integers fall within their published ranges', holds: validIntegers }],
      invariants: [
        { description: 'the closed receipt matches the declared inventory and grading rules', holds: validAssessment },
      ],
      artifacts: artifacts.map(({ field, digestField }) => ({
        fields: { [field]: responseProperties[field] }, digestField, due: () => true,
        matches: (receipt, response, helpers) => matchesArtifact(field, digestField, receipt, response, helpers),
        ...(field === 'remediation_plan' ? { alwaysFalse: falseFields } : {}),
      })),
    },
    cli: {
      help: 'Scan a directory for cryptographic declarations and produce a bill of materials and migration plan.',
      flags: scanFlags, usage: scanUsage, run: runScan,
    },
    release: { exampleFile: 'pqc-migrate.json', boundary,
      fixedStatements: Object.entries(receiptProperties).filter(([, field]) => field.const === false).map(([name]) => name) },
  }],
}, iamLeastPrivilege];

export default plugins;

import { firewallRuleOptimizer } from './firewall-rule-optimizer.mjs';
plugins.push(firewallRuleOptimizer);
import { hardwareChain } from './hardware-chain.mjs';
plugins.push(hardwareChain);
import { complianceEvidencePackMcp } from './compliance-evidence-pack.mjs';
plugins.push(complianceEvidencePackMcp);
import { dataResidencyEnforce } from './data-residency-enforce.mjs';
plugins.push(dataResidencyEnforce);
import { sbomPatchPrioritize } from './sbom-patch-prioritize.mjs';
plugins.push(sbomPatchPrioritize);
import { docQuarantineAirlock } from './doc-quarantine-airlock.mjs';
plugins.push(docQuarantineAirlock);
