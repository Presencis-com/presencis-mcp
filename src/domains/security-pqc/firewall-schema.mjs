export const API = 'firewall_rule_optimizer';
export const PATH = '/v1/security/firewall-rule-optimizer';
export const SCHEMA = 'presencis-firewall-rule-optimizer-v1';
export const INVALID = 'invalid_firewall_rule_optimizer_request';
export const ARTIFACT = 'firewall_patch_bundle';
export const COMMITMENT = 'firewall_patch_bundle_sha256';
export const FORMAT = 'presencis-firewall-patch-v1';
export const SUMMARY = 'Minimize a declared firewall policy and remove exactly the forbidden traffic.';
export const INPUT_DESCRIPTION = 'Submit one IPv4 policy for one direction and scope, with forbidden exposures and required flows.';
export const HONESTY = 'Calculations use only the submitted policy, which the receipt includes for independent replay. No network access, credentials, or policy changes.';
export const fixedStatements = Object.freeze(['network_accessed', 'policy_applied', 'credentials_accessed']);
export const limits = Object.freeze({
  raw: 524288, request: 65536, rules: 64, declarations: 16, rectangles: 96,
  analysis: 4096, audit: 4096, synthesis: 2048, candidates: 2048, candidateCells: 1048576,
  states: 4096, probes: 131072, words: 1048576, depth: 64, overlaps: 1024,
  instructions: 129, artifact: 131072, unsigned: 393216, response: 524288,
});
export const codes = Object.freeze({
  partition: 'firewall_partition_limit', native: 'firewall_native_unrepresentable',
  proof: 'firewall_proof_limit', output: 'firewall_output_limit', inconsistent: 'firewall_optimizer_inconsistent',
});

export const ACL = 'canonical_acl';
export const NACL = 'cloud_nacl_json';
export const GROUP = 'cloud_security_group_json';
export const K8S = 'k8s_network_policy';
export const protocols = Object.freeze(['tcp', 'udp', 'icmp', 'any']);
export const already = 'already_optimal';
export const optimized = 'ruleset_optimized';
export const hardened = 'ruleset_hardened';
export const workloadBlocked = 'workload_conflict_blocked';
export const requiredBlocked = 'required_flow_blocked';
export const patched = verdict => verdict === optimized || verdict === hardened;

export const has = Object.hasOwn;
export const plain = value => value !== null && typeof value === 'object' &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
export const bytes = value => new TextEncoder().encode(value).length;
export const compare = (left, right) => left < right ? -1 : left > right ? 1 : 0;

export class FirewallError extends Error {}
export function ensure(value, code = INVALID) {
  if (!value) throw new FirewallError(code);
}

export const record = (properties, optional = []) => ({
  type: 'object', properties, required: Object.keys(properties).filter(key => !optional.includes(key)),
  additionalProperties: false,
});
const list = (items, minItems, maxItems) => ({ type: 'array', items, minItems, maxItems });
const integer = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const eq = value => ({ const: value });
const one = (...values) => ({ enum: values });
const either = (...oneOf) => ({ oneOf });
const nil = { type: 'null' };
const nullable = schema => ({ anyOf: [schema, nil] });
const bool = { type: 'boolean' };
const pattern = (source, maxLength) => ({ type: 'string', pattern: '^' + source + '(?![\\s\\S])', maxLength });
const id = pattern('[A-Za-z0-9][A-Za-z0-9._-]{0,63}', 64);
const tenantManaged = pattern('dev_[A-Za-z0-9_.-]{1,120}', 124);
const tenantStandalone = pattern('(?!pub[_:]|dev_)[A-Za-z0-9_.-]{1,128}', 128);
export const digest = pattern('[0-9a-f]{64}', 64);
const decimal = pattern('(?:0|[1-9][0-9]{0,29})', 30);
const action = one('allow', 'deny');
const dialect = one(ACL, NACL, GROUP, K8S);
const octet = '(?:0|[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-5])';
const address = octet + '(?:\\.' + octet + '){3}';
const ip = pattern(address, 15);
const cidr = pattern(address + '/(?:[0-9]|[12][0-9]|3[0-2])', 18);
const port = integer(0, 65535);
const range = list(port, 2, 2);
const packetFields = { src_cidr: cidr, dst_cidr: cidr, protocol: one(...protocols), src_ports: range, dst_ports: range };
const declaration = record({ id, ...packetFields });
const rule = record({ action, ...packetFields });
const acl = record({ default_action: action, rules: list(rule, 0, limits.rules) });
const priority = integer(1, 32766);
const naclFields = { RuleNumber: priority, RuleAction: action, Egress: bool, CidrBlock: cidr };
const naclRule = either(
  record({ ...naclFields, Protocol: one('6', '17'), PortRange: record({ From: port, To: port }) }),
  record({ ...naclFields, Protocol: eq('1'), IcmpTypeCode: record({ Type: eq(-1), Code: eq(-1) }) }),
  record({ ...naclFields, Protocol: eq('-1') }),
);
const nacl = record({ Entries: list(naclRule, 0, limits.rules) });
const ipRanges = list(record({ CidrIp: cidr }), 1, 1);
const groupRule = either(
  record({ IpProtocol: one('tcp', 'udp'), FromPort: port, ToPort: port, IpRanges: ipRanges }),
  record({ IpProtocol: eq('icmp'), FromPort: eq(-1), ToPort: eq(-1), IpRanges: ipRanges }),
  record({ IpProtocol: eq('-1'), IpRanges: ipRanges }),
);
const groupIngress = record({ IpPermissions: list(groupRule, 0, limits.rules) });
const groupEgress = record({ IpPermissionsEgress: list(groupRule, 0, limits.rules) });

const dnsLabel = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const name = pattern(dnsLabel + '(?:\\.' + dnsLabel + ')*', 253);
const labelToken = '[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?';
const labelKey = {
  ...pattern('(?:(?=[^/]{1,253}/)' + dnsLabel + '(?:\\.' + dnsLabel + ')*/)?' + labelToken, 317),
  not: one('constructor', 'hasOwnProperty', 'isPrototypeOf', 'propertyIsEnumerable',
    'prototype', 'toLocaleString', 'toString', 'valueOf'),
};
const labels = { type: 'object', maxProperties: 192,
  propertyNames: labelKey,
  additionalProperties: pattern('(?:' + labelToken + ')?', 63) };
const podSelector = record({ matchLabels: labels }, ['matchLabels']);
const metadata = record({ name, namespace: pattern(dnsLabel, 63) });
const peer = list(record({ ipBlock: record({ cidr }) }), 1, 1);
const transportPort = integer(1, 65535);
const ports = list(record({ protocol: one('TCP', 'UDP'), port: transportPort, endPort: transportPort }, ['endPort']), 1, 1);
const ingressRule = record({ from: peer, ports });
const egressRule = record({ to: peer, ports });
function networkPolicy(direction, directionTitle, nativeRule) {
  return record({
    apiVersion: eq('networking.k8s.io/v1'), kind: eq('NetworkPolicy'), metadata,
    spec: record({ podSelector, policyTypes: list(eq(directionTitle), 1, 1),
      [direction]: list(nativeRule, 0, limits.rules) }),
  });
}
const networkIngress = networkPolicy('ingress', 'Ingress', ingressRule);
const networkEgress = networkPolicy('egress', 'Egress', egressRule);
const scoped = (name, direction, document) => record({ dialect: eq(name), direction, local_cidr: cidr, document });
const policy = either(
  record({ dialect: eq(ACL), document: acl }),
  scoped(NACL, one('ingress', 'egress'), nacl),
  scoped(GROUP, eq('ingress'), groupIngress), scoped(GROUP, eq('egress'), groupEgress),
  scoped(K8S, eq('ingress'), networkIngress), scoped(K8S, eq('egress'), networkEgress),
);

export const sample = {
  request_id: 'edge-policy-01',
  policy: { dialect: ACL, document: { default_action: 'deny', rules: [{
    action: 'allow', src_cidr: '198.51.100.0/24', dst_cidr: '192.0.2.10/32', protocol: 'tcp',
    src_ports: [0, 65535], dst_ports: [22, 22],
  }] } },
  forbidden_exposures: [{
    id: 'untrusted-admin', src_cidr: '198.51.100.0/25', dst_cidr: '192.0.2.10/32', protocol: 'tcp',
    src_ports: [0, 65535], dst_ports: [22, 22],
  }],
  required_flows: [{
    id: 'operations-admin', src_cidr: '198.51.100.128/25', dst_cidr: '192.0.2.10/32', protocol: 'tcp',
    src_ports: [49152, 65535], dst_ports: [22, 22],
  }],
};
export const caughtSample = {
  ...sample, request_id: 'edge-policy-blocked',
  required_flows: [{ ...sample.required_flows[0], src_cidr: '198.51.100.0/25' }],
};
export const input = {
  ...record({ request_id: id, policy, forbidden_exposures: list(declaration, 0, limits.declarations),
    required_flows: list(declaration, 0, limits.declarations) }),
  examples: [sample, caughtSample],
};

const ruleCount = integer(0, limits.rules);
const ruleIndex = integer(0, limits.rules - 1);
const count = integer(0, limits.analysis);
const packet = record({ src_ip: ip, dst_ip: ip, protocol: one('tcp', 'udp', 'icmp', 0), src_port: port, dst_port: port });
const diagnostic = record({
  rule_index: ruleIndex, matched_cells: count, effective_cells: count, delete_delta_cells: count,
  shadowed: bool, redundant: bool, partially_shadowed: bool, covering_rule_indices: list(ruleIndex, 0, limits.rules - 1),
  first_effective_packet: nullable(packet), first_delete_counterexample: nullable(packet),
});
const overlap = record({
  earlier_rule_index: ruleIndex, later_rule_index: ruleIndex, affects_original_decisions: bool, packet,
});
const conflict = record({ required_flow_id: id, forbidden_exposure_id: nullable(id), packet });
const certificate = record({
  method: one('ordered_exact_v1', 'additive_exact_v1'),
  synthesis_cell_count: integer(0, limits.synthesis), candidate_count: integer(0, limits.candidates),
  minimum_rule_count: ruleCount, selected_candidate_indices: list(integer(0, limits.candidates - 1), 0, limits.rules),
  explored_states: integer(1, limits.states), transition_probes: integer(0, limits.probes), mask_word_visits: integer(0, limits.words),
});
export const statements = Object.freeze(Object.fromEntries(fixedStatements.map(field => [field, false])));
const statementSchemas = Object.fromEntries(fixedStatements.map(field => [field, eq(false)]));
const afterFields = ['allowed_after', 'forbidden_allowed_after', 'required_points_preserved', 'widened_points', 'unintended_removed_points'];
const after = spec => Object.fromEntries(afterFields.map(field => [field, spec]));
export const receiptProperties = {
  request_id: id, dialect, replay_input: input, verdict: one(already, optimized, hardened, workloadBlocked, requiredBlocked),
  input_rule_count: ruleCount, output_rule_count: nullable(ruleCount), partition_cell_count: integer(1, limits.analysis),
  rule_analysis: list(diagnostic, 0, limits.rules), opposite_action_overlaps: list(overlap, 0, limits.overlaps),
  required_flow_count: integer(0, 16), forbidden_exposure_count: integer(0, 16),
  allowed_before: decimal, forbidden_allowed_before: decimal, required_points: decimal, ...after(nullable(decimal)),
  required_flows_preserved: nullable(bool), minimum_proven: bool, optimality_certificate: nullable(certificate),
  conflict: nullable(conflict), patched_document_sha256: nullable(digest), [COMMITMENT]: nullable(digest),
  ...statementSchemas, honesty_boundary: eq(HONESTY),
};

const successful = { ...after(decimal), forbidden_allowed_after: eq('0'), widened_points: eq('0'),
  unintended_removed_points: eq('0'), output_rule_count: ruleCount, required_flows_preserved: eq(true),
  minimum_proven: eq(true), optimality_certificate: certificate, conflict: nil, patched_document_sha256: digest };
const blocked = { ...after(nil), output_rule_count: nil, required_flows_preserved: nil, minimum_proven: eq(false),
  optimality_certificate: nil, patched_document_sha256: nil, [COMMITMENT]: nil };
const branch = properties => ({ type: 'object', properties });
export const receiptAllOf = [
  either(
    branch({ ...successful, verdict: eq(already), forbidden_allowed_before: eq('0'), [COMMITMENT]: nil }),
    branch({ ...successful, verdict: eq(optimized), forbidden_allowed_before: eq('0'), [COMMITMENT]: digest }),
    branch({ ...successful, verdict: eq(hardened), forbidden_allowed_before: pattern('[1-9][0-9]{0,29}', 30), [COMMITMENT]: digest }),
    branch({ ...blocked, verdict: eq(workloadBlocked), conflict: record({ required_flow_id: id, forbidden_exposure_id: id, packet }) }),
    branch({ ...blocked, verdict: eq(requiredBlocked), conflict: record({ required_flow_id: id, forbidden_exposure_id: nil, packet }) }),
  ),
  either(
    { ...branch({ attestation_tier: eq('public_sandbox'), production_audit_eligible: eq(false) }), not: { required: ['tenant_id'] } },
    { ...branch({ attestation_tier: one('sandbox_key', 'test_billing_sandbox'), production_audit_eligible: eq(false),
      tenant_id: tenantManaged }), required: ['tenant_id'] },
    { ...branch({ attestation_tier: eq('licensed_tier1'), production_audit_eligible: eq(true),
      tenant_id: either(tenantManaged, tenantStandalone) }), required: ['tenant_id'] },
  ),
];

const native = { anyOf: [acl, nacl, groupIngress, groupEgress, networkIngress, networkEgress] };
const instruction = either(
  record({ op: eq('test'), path: eq(''), value: native }),
  ...[
    ['rules', rule], ['Entries', naclRule], ['IpPermissions', groupRule], ['IpPermissionsEgress', groupRule],
    ['spec/ingress', ingressRule], ['spec/egress', egressRule],
  ].flatMap(([collection, item]) => {
    const path = pattern('/' + collection + '/(?:[0-9]|[1-5][0-9]|6[0-3])', 24);
    return [record({ op: eq('remove'), path }), record({ op: one('replace', 'add'), path, value: item })];
  }),
);
export const patchBundleSchema = record({
  format: eq(FORMAT), dialect, doc_sha256: digest, before_sha256: digest, after_sha256: digest,
  optimized_document: native, json_patch: list(instruction, 2, limits.instructions), ...statementSchemas,
});

const expressions = new Map();
function stringHolds(value, schema) {
  if (typeof value !== 'string' || value.length > schema.maxLength) return false;
  if (!expressions.has(schema.pattern)) expressions.set(schema.pattern, new RegExp(schema.pattern, 'u'));
  return expressions.get(schema.pattern).test(value);
}

// Return 2 for missing or foreign members, 1 for value errors, 0 for a match.
export function shape(value, schema) {
  if (schema.oneOf || schema.anyOf) {
    const variants = schema.oneOf ?? schema.anyOf;
    let selected = variants;
    if (plain(value)) {
      for (const key of ['dialect', 'direction', 'Protocol', 'IpProtocol', 'op']) {
        const known = selected.filter(child => {
          const field = child.properties?.[key];
          return field && has(value, key) && (has(field, 'const') ? field.const === value[key] : field.enum?.includes(value[key]));
        });
        if (known.length) selected = known;
      }
    }
    const results = selected.map(child => shape(value, child));
    const matches = results.filter(result => result === 0).length;
    return matches ? Number(Boolean(schema.oneOf && matches > 1)) : Math.min(...results);
  }
  if (has(schema, 'const')) return Number(!Object.is(value, schema.const));
  if (schema.enum) return Number(Object.is(value, -0) || !schema.enum.includes(value));
  switch (schema.type) {
    case 'object': {
      if (!plain(value)) return 1;
      if (schema === labels) {
        const keys = Object.keys(value);
        if (keys.length > schema.maxProperties) return 1;
        return Number(keys.some(key => key === 'prototype' || has(Object.prototype, key) ||
          !stringHolds(key, schema.propertyNames) || !stringHolds(value[key], schema.additionalProperties)));
      }
      if (Object.keys(value).some(key => !has(schema.properties, key)) || schema.required.some(key => !has(value, key))) return 2;
      return Math.max(0, ...Object.keys(value).map(key => shape(value[key], schema.properties[key])));
    }
    case 'array': {
      if (!Array.isArray(value) || value.length < schema.minItems || value.length > schema.maxItems) return 1;
      let result = 0;
      for (let i = 0; i < value.length; i++) result = Math.max(result, has(value, i) ? shape(value[i], schema.items) : 1);
      return result;
    }
    case 'integer': return Number(!(Number.isSafeInteger(value) && !Object.is(value, -0) &&
      value >= schema.minimum && value <= schema.maximum));
    case 'string': return Number(!stringHolds(value, schema));
    case 'boolean': return Number(typeof value !== 'boolean');
    case 'null': return Number(value !== null);
    default: return 1;
  }
}

export function gradeHolds(receipt) {
  const { attestation_tier: tier, production_audit_eligible: eligible, tenant_id: tenant } = receipt;
  if (tier === 'public_sandbox') return eligible === false && !has(receipt, 'tenant_id');
  if (!has(receipt, 'tenant_id')) return false;
  const managed = stringHolds(tenant, tenantManaged);
  if (tier === 'licensed_tier1') return eligible === true && (managed || stringHolds(tenant, tenantStandalone));
  return (tier === 'sandbox_key' || tier === 'test_billing_sandbox') && eligible === false && managed;
}
