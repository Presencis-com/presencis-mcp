export const API = 'iam_least_privilege_fix';
export const PATH = '/v1/security/iam-least-privilege-fix';
export const SCHEMA = 'presencis-iam-least-privilege-fix-v1';
export const INVALID = 'invalid_iam_least_privilege_fix_request';
export const SUMMARY = 'Propose the smallest policy change that protects the listed resources and keeps every listed workload allowed.';
export const INPUT_DESCRIPTION = 'Declared identities, permission vocabulary, protected targets, required work and normalized access policy.';
export const HONESTY = 'This check covers only the rules, identities, actions, resources and workloads you supplied. The receipt contains your submitted policy. Smallest means the fewest changes under the published rules. We do not read cloud credentials, check a live account or apply changes. A blocked result has no patch.';
export const limits = Object.freeze({
  body: 524288, sources: 512, facts: 4096, candidates: 16384, work: 8388608, edits: 4608,
  files: 512, instructions: 8193, bundle: 2097152, response: 3145728,
});
export const codes = Object.freeze({
  expansion: 'iam_fix_expansion_limit', workload: 'iam_fix_workload_not_allowed',
  native: 'iam_fix_unrepresentable', proof: 'iam_fix_proof_limit',
  output: 'iam_fix_output_limit', inconsistent: 'iam_fix_inconsistent',
});
export class IamError extends Error {
  constructor(code = INVALID) { super(code); }
}
export function requireIam(condition, code) {
  if (!condition) throw new IamError(code);
}
export const has = Object.hasOwn;
export const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
export const bytes = text => new TextEncoder().encode(text).length;
export const record = (properties, optional = []) => ({
  type: 'object', properties, required: Object.keys(properties).filter(key => !optional.includes(key)),
  additionalProperties: false,
});
const list = (items, minItems, maxItems, uniqueItems = false) => ({
  type: 'array', items, minItems, maxItems, ...(uniqueItems && { uniqueItems }),
});
const set = (items, min, max) => list(items, min, max, true);
const integer = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const fixed = value => ({ const: value });
const choices = (...values) => ({ enum: values });
const either = (...oneOf) => ({ oneOf });
const nil = { type: 'null' };
const nullable = schema => ({ anyOf: [schema, nil] });
const flag = { type: 'boolean' };
const pattern = (source, minLength, maxLength) => ({
  type: 'string', pattern: '^' + source + '(?![\\s\\S])', minLength, maxLength,
});
const id = pattern('[A-Za-z0-9][A-Za-z0-9._:-]{0,63}', 1, 64);
const action = pattern('[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}', 1, 128);
const resource = pattern('[A-Za-z0-9][A-Za-z0-9._:/@+=,-]{0,255}', 1, 256);
const dns = pattern('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', 1, 63);
const digest = pattern('[0-9a-f]{64}', 64, 64);
const selector = vocabulary => either(set(vocabulary, 1, 256), list(fixed('*'), 1, 1));
const access = fixed('access');
const transition = choices('assume_role', 'impersonate');
const target = either(record({ type: access, action, resource }), record({ type: fixed('identity'), identity: id }));
const need = either(record({ type: access, subject: id, action, resource }), record({ type: transition, subject: id, to: id }));
const workload = record({ workload_id: id, needs: set(need, 1, 16) });

export const CLOUD = 'cloud_iam_json';
export const KUBE = 'kubernetes_rbac';
export const GENERIC = 'generic_rbac';
const dialect = choices(CLOUD, KUBE, GENERIC);
const cloudRule = record({
  Sid: pattern('[A-Za-z0-9]{1,64}', 1, 64), Effect: choices('Allow', 'Deny'),
  Action: selector(action), Resource: selector(resource),
}, ['Sid']);
const cloudNative = record({ Version: fixed('2012-10-17'), Statement: list(cloudRule, 1, 512) });
const cloudPolicy = record({ dialect: fixed(CLOUD), documents: set(record({ subject: id, document: cloudNative }), 1, 128) });
const group = 'rbac.authorization.k8s.io';
const apiVersion = fixed(group + '/v1');
const metadata = record({ name: dns, namespace: dns });
const kubeRule = record({ apiGroups: list(fixed(''), 1, 1), resources: selector(resource), verbs: selector(action) });
const kubeSubject = record({ kind: fixed('ServiceAccount'), name: dns, namespace: dns });
const kubeRole = record({ apiVersion, kind: fixed('Role'), metadata, rules: list(kubeRule, 0, 512) });
const kubeBinding = record({
  apiVersion, kind: fixed('RoleBinding'), metadata,
  roleRef: record({ apiGroup: fixed(group), kind: fixed('Role'), name: dns }),
  subjects: set(kubeSubject, 1, 128),
});
const kubePolicy = record({ dialect: fixed(KUBE), namespace: dns, roles: set(kubeRole, 1, 127), role_bindings: set(kubeBinding, 0, 512) });
const binding = record({ principal: id, role: id });
const effect = choices('allow', 'deny');
const genericRule = either(
  record({ type: access, subject: id, effect, actions: selector(action), resources: selector(resource) }),
  record({ type: transition, subject: id, effect, to: id }),
);
const genericPolicy = record({ dialect: fixed(GENERIC), bindings: set(binding, 0, 512), rules: list(genericRule, 0, 512) });
const policies = { [CLOUD]: cloudPolicy, [KUBE]: kubePolicy, [GENERIC]: genericPolicy };
const input = record({
  request_id: id, principals: set(id, 1, 128), roles: set(id, 0, 127), actions: set(action, 1, 256),
  resources: set(resource, 1, 256), untrusted_principals: set(id, 1, 128),
  crown_jewels: set(target, 1, 32), required_workloads: set(workload, 1, 128),
  policy: either(...Object.values(policies)),
});

export const sample = {
  request_id: 'repair-1', principals: ['guest'], roles: [], actions: ['read'], resources: ['private', 'shared'],
  untrusted_principals: ['guest'], crown_jewels: [{ type: 'access', action: 'read', resource: 'private' }],
  required_workloads: [{ workload_id: 'daily', needs: [{ type: 'access', subject: 'guest', action: 'read', resource: 'shared' }] }],
  policy: { dialect: GENERIC, bindings: [], rules: [
    { type: 'access', subject: 'guest', effect: 'allow', actions: ['read'], resources: ['*'] },
  ] },
};
export const caughtSample = {
  ...sample, request_id: 'blocked-1',
  required_workloads: [{ workload_id: 'daily', needs: [{ type: 'access', subject: 'guest', action: 'read', resource: 'private' }] }],
};

export const documentSchema = { ...input, examples: [sample, caughtSample] };

export const already = 'already_least_privilege';
export const patched = 'patch_synthesized';
export const blocked = 'workload_conflict_blocked';
const certificate = record({ identity_ids: set(id, 1, 128) });
const conflict = record({
  workload_ids: set(id, 1, 128),
  required_edges: set(record({ workload_id: id, need_index: integer(0, 15) }), 1, 512),
});
export const receiptProperties = {
  request_id: id, dialect, replay_input: input,
  identity_count: integer(1, 128), action_count: integer(1, 256), resource_count: integer(1, 256),
  source_count: integer(0, 512), target_count: integer(1, 32), workload_count: integer(1, 128),
  expanded_permission_count: integer(0, 4096),
  isolated_before: flag, isolated_after: nullable(flag), all_workloads_preserved: nullable(flag),
  preserved_workload_count: nullable(integer(0, 128)), edit_count: integer(0, 4608),
  lost_permission_count: nullable(integer(0, 4096)), isolation_certificate: nullable(certificate),
  conflict: nullable(conflict), patched_policy_sha256: nullable(digest), patch_bundle_sha256: nullable(digest),
  verdict: choices(already, patched, blocked), cloud_api_mutated: fixed(false), credentials_accessed: fixed(false),
  honesty_boundary: fixed(HONESTY),
};
const native = either(cloudNative, kubeRole, kubeBinding, genericPolicy);
const rule = either(cloudRule, kubeRule, genericRule);
const collections = '/(?:Statement|rules|subjects|bindings)/';
const existing = pattern(collections + '(?:0|[1-9][0-9]{0,2})', 8, 14);
const append = pattern('/(?:Statement|rules)/-', 8, 12);
const instruction = either(
  record({ op: fixed('test'), path: fixed(''), value: native }),
  record({ op: fixed('remove'), path: existing }),
  record({ op: fixed('replace'), path: existing, value: rule }),
  record({ op: fixed('add'), path: append, value: rule }),
);
const file = pattern('(?:a[w]s/policy-[0-9]{3}|kubernetes/(?:role|binding)-[0-9]{3}|generic/policy)\\.json', 17, 27);
export const patchBundleSchema = record({
  format: fixed('presencis-iam-patch-v1'), dialect, doc_sha256: digest, patched_policy_sha256: digest,
  files: list(record({
    file, before_sha256: digest, after_sha256: digest, json_patch: list(instruction, 2, limits.instructions),
    unified_diff: { type: 'string', minLength: 1, maxLength: limits.bundle },
  }), 1, limits.files),
  cloud_api_mutated: fixed(false), credentials_accessed: fixed(false),
});

export const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value) &&
  [null, Object.prototype].includes(Object.getPrototypeOf(value));
const expressions = new Map();

export function matches(value, spec, canonicalize) {
  if (spec.oneOf) return spec.oneOf.filter(branch => matches(value, branch, canonicalize)).length === 1;
  if (spec.anyOf) return spec.anyOf.some(branch => matches(value, branch, canonicalize));
  if (has(spec, 'const')) return value === spec.const;
  if (spec.enum) return spec.enum.includes(value);
  if (spec.type === 'object') return plain(value) &&
    spec.required.every(name => has(value, name)) &&
    Object.keys(value).every(name => has(spec.properties, name) && matches(value[name], spec.properties[name], canonicalize));
  if (spec.type === 'array') {
    if (!Array.isArray(value) || value.length < spec.minItems || value.length > spec.maxItems ||
        Object.keys(value).length !== value.length) return false;
    for (let i = 0; i < value.length; i++) if (!has(value, i) || !matches(value[i], spec.items, canonicalize)) return false;
    return !spec.uniqueItems || new Set(value.map(canonicalize)).size === value.length;
  }
  if (spec.type === 'integer') return Number.isSafeInteger(value) && !Object.is(value, -0) &&
    spec.minimum <= value && value <= spec.maximum;
  if (spec.type === 'null') return value === null;
  if (spec.type === 'boolean') return typeof value === 'boolean';
  if (spec.type !== 'string' || typeof value !== 'string' || value.length < spec.minLength || value.length > spec.maxLength) return false;
  if (!spec.pattern) return true;
  if (!expressions.has(spec.pattern)) expressions.set(spec.pattern, new RegExp(spec.pattern, 'u'));
  return expressions.get(spec.pattern).test(value);
}

export function validateInput(doc, canonicalize, resulting = false) {
  requireIam(matches(doc, input, canonicalize));
  if (!resulting) requireIam(bytes(canonicalize(doc)) <= limits.body);
}

export function gradeHolds(receipt) {
  const { attestation_tier: tier, production_audit_eligible: eligible, tenant_id: tenant } = receipt;
  if (tier === 'public_sandbox') return eligible === false && !has(receipt, 'tenant_id');
  if (typeof tenant !== 'string') return false;
  if (tier === 'licensed_tier1') return eligible === true && (/^dev_[A-Za-z0-9_.-]{1,120}(?![\s\S])/u.test(tenant) ||
    (/^[A-Za-z0-9_.-]{1,128}(?![\s\S])/u.test(tenant) && !/^(?:pub[_:]|dev_)/u.test(tenant)));
  return (tier === 'sandbox_key' || tier === 'test_billing_sandbox') && eligible === false &&
    /^dev_[A-Za-z0-9_.-]{1,120}(?![\s\S])/u.test(tenant);
}
