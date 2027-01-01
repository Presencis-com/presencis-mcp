const { freeze, hasOwn } = Object;

export const NATIVE_COMPUTE_CLASSES = freeze(['class_c', 'class_d']);
export const NATIVE_POOL_PROFILES = freeze({
  eu_native_cpu: freeze({
    pool_profile: 'eu_native_cpu', compute_class: 'class_c', min_units: 15, max_units: 150,
    attestation_policy: 'explicit', max_runtime_ms: 60_000, max_input_bytes: 8 * 1024 * 1024,
    max_output_bytes: 16 * 1024 * 1024, enabled: false,
  }),
  eu_dedicated_gpu: freeze({
    pool_profile: 'eu_dedicated_gpu', compute_class: 'class_d', min_units: 150, max_units: 2000,
    attestation_policy: 'required', max_runtime_ms: 300_000, max_input_bytes: 32 * 1024 * 1024,
    max_output_bytes: 64 * 1024 * 1024, enabled: false,
  }),
  dedicated_hardware_enclave: freeze({
    pool_profile: 'dedicated_hardware_enclave', compute_class: 'class_d', min_units: 150, max_units: 2000,
    attestation_policy: 'required', max_runtime_ms: 30_000, max_input_bytes: 4 * 1024 * 1024,
    max_output_bytes: 4 * 1024 * 1024, enabled: false,
  }),
});

export const NATIVE_JOB_FIELDS = freeze([
  'type', 'api', 'kind', 'schema', 'engine_id', 'engine_version', 'compute_class', 'pool_profile',
  'hardware_attestation_required', 'max_runtime_ms', 'max_input_bytes', 'max_output_bytes',
  'input_schema_sha256', 'output_schema_sha256', 'units',
]);

const slug = /^[a-z][a-z0-9_]{0,63}$/;
const schema = /^presencis-[a-z0-9-]+-v[1-9][0-9]*$/;
const engine = /^[a-z][a-z0-9-]{1,63}$/;
const version = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.-]+)?$/;
const digest = /^[a-f0-9]{64}$/;
const limits = ['max_runtime_ms', 'max_input_bytes', 'max_output_bytes'];
const match = (pattern, value) => typeof value === 'string' && pattern.exec(value)?.[0] === value;
const named = value => match(slug, value) && value !== 'prototype' && value !== 'proof_tile' && !hasOwn(Object.prototype, value);
const boundedInteger = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;

export function validateNativeJobDescriptor(descriptor, context = 'native_job') {
  const require = (condition, field, reason = 'invalid or missing value') => {
    if (!condition) throw new TypeError(`Domain registry: ${context} ${field}: ${reason}`);
  };
  require(descriptor !== null && typeof descriptor === 'object' &&
    [null, Object.prototype].includes(Object.getPrototypeOf(descriptor)), 'descriptor', 'expected a plain object');
  const keys = Reflect.ownKeys(descriptor);
  require(keys.every(key => NATIVE_JOB_FIELDS.includes(key)), 'descriptor', 'unknown field');
  const job = Object.fromEntries(NATIVE_JOB_FIELDS.map(field => {
    const slot = Object.getOwnPropertyDescriptor(descriptor, field);
    require(slot?.enumerable && hasOwn(slot, 'value'), field, 'expected an own enumerable data property');
    return [field, slot.value];
  }));
  require(keys.length === NATIVE_JOB_FIELDS.length, 'descriptor', 'unexpected key count');

  require(job.type === 'native_job', 'type');
  require(named(job.api), 'api');
  require(named(job.kind), 'kind');
  require(match(schema, job.schema), 'schema');
  require(match(engine, job.engine_id), 'engine_id');
  require(match(version, job.engine_version), 'engine_version');
  require(NATIVE_COMPUTE_CLASSES.includes(job.compute_class), 'compute_class');
  require(typeof job.pool_profile === 'string' && hasOwn(NATIVE_POOL_PROFILES, job.pool_profile), 'pool_profile');
  const profile = NATIVE_POOL_PROFILES[job.pool_profile];
  require(job.compute_class === profile.compute_class, 'compute_class', 'does not match pool_profile');
  require(typeof job.hardware_attestation_required === 'boolean' &&
    (profile.attestation_policy === 'explicit' || job.hardware_attestation_required), 'hardware_attestation_required');
  for (const field of limits) require(boundedInteger(job[field], 1, profile[field]), field);
  require(match(digest, job.input_schema_sha256), 'input_schema_sha256');
  require(match(digest, job.output_schema_sha256), 'output_schema_sha256');
  require(boundedInteger(job.units, profile.min_units, profile.max_units), 'units');
  return freeze(job);
}

export function canonicalNativeJobMetadata(descriptor) {
  return validateNativeJobDescriptor(descriptor);
}

export function assertNativeMetadataParity(service, mcp) {
  for (const field of ['REGISTRY_DOMAINS', 'NATIVE_POOL_PROFILES', 'DOMAIN_NATIVE_JOBS', 'DOMAIN_NATIVE_JOBS_BY_LANE']) {
    if (service[field] === undefined || mcp[field] === undefined ||
      JSON.stringify(service[field]) !== JSON.stringify(mcp[field])) {
      throw new Error(`Service/MCP native metadata mismatch: ${field}`);
    }
  }
}
