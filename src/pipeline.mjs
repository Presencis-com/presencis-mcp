import {
  WASM_SHA256, SIGNING_DOMAIN, canonicalize, compareTime, getWasmCore, isLowerHex as isHex,
  isPlainObject as object, parseJsonStrict, sha256Bytes, sha256Hex, timestamp,
} from './verifier.mjs';

export const PIPELINE_PATH = '/v1/pipelines/run';
export const PIPELINE_LIMIT = 256 * 1024;
export const PIPELINE_TOOL = Object.freeze({
  name: 'run_pipeline',
  description: 'Run a bounded signed pipeline or preset.',
  inputSchema: {
    type: 'object', additionalProperties: false, required: ['request_json', 'idempotency_key'],
    properties: { request_json: { type: 'string' }, idempotency_key: { type: 'string' },
      max_credits: { type: 'integer', minimum: 0 } },
  },
});

const UPSTREAM_BRAND = 'presencis';
const PIPELINE_SCHEMA = UPSTREAM_BRAND + '-pipeline-v1';
const WITNESSED_MODE = 'verified_by_' + UPSTREAM_BRAND;
const PURE_MLDSA_CONTEXT = Uint8Array.of(0, 0);
const STAGE_ID = /^[a-z][a-z0-9_]{0,31}$/;
const utf8ToBytes = value => Buffer.from(value, 'utf8');
const hexToBytes = value => Buffer.from(value, 'hex');
const bytesToHex = value => Buffer.from(value).toString('hex');
const concatBytes = (...parts) => Buffer.concat(parts);
const canonicalBytes = value => utf8ToBytes(canonicalize(value));
const documentDigestHex = value => sha256Hex(canonicalBytes(value));

function fields(value, required, optional = []) {
  return object(value) && required.every(name => Object.hasOwn(value, name)) &&
    Object.keys(value).every(name => required.includes(name) || optional.includes(name));
}

const keyFields = ['key_id', 'valid_from', 'valid_until', 'algorithms', 'ed25519_pk_hex', 'mldsa65_pk_hex'];
function requireTrust(condition, message) {
  if (!condition) throw new TypeError(message);
}

function requireDigest(pin, document) {
  requireTrust(isHex(pin, 64) && documentDigestHex(document) === pin, 'Invalid pipeline trust digest.');
}

function validateKeySet(document, invisible, seen) {
  requireTrust(fields(document, ['keys'], ['active_key_id', ...keyFields, 'signing_domain']) &&
    Array.isArray(document.keys) && document.keys.length > 0 && document.keys.length <= 64,
  'The public-key snapshot has an invalid format.');
  const [active] = document.keys;
  for (const [index, key] of document.keys.entries()) {
    requireTrust(fields(key, ['status', ...keyFields], ['signing_domain']), 'A public-key record has unexpected fields.');
    requireTrust((invisible && !Object.hasOwn(key, 'signing_domain')) || (!invisible && key.signing_domain === SIGNING_DOMAIN),
      'A public-key record has an invalid signing domain.');
    requireTrust(isHex(key.ed25519_pk_hex, 64) && isHex(key.mldsa65_pk_hex, 3904) &&
      isHex(key.key_id, 64) && sha256Hex(hexToBytes(key.ed25519_pk_hex + key.mldsa65_pk_hex)) === key.key_id &&
      Array.isArray(key.algorithms) && key.algorithms.length === 2 &&
      key.algorithms.includes('Ed25519') && key.algorithms.includes('ML-DSA-65'),
    'A public-key pair does not match its identifier or algorithm declaration.');
    requireTrust(Number.isFinite(timestamp(key.valid_from)) &&
      (index === 0 ? key.status === 'active' && key.valid_until === null :
        key.status === 'retired' && compareTime(key.valid_until, key.valid_from) > 0 &&
        compareTime(active.valid_from, key.valid_until) >= 0),
    'The public-key validity window is invalid.');
    for (const identity of ['id:' + key.key_id, 'ed:' + key.ed25519_pk_hex, 'ml:' + key.mldsa65_pk_hex]) {
      requireTrust(!seen.has(identity), 'The public-key snapshots reuse signing material.');
      seen.add(identity);
    }
  }
  if (Object.hasOwn(document, 'active_key_id')) {
    requireTrust(document.active_key_id === active.key_id, 'The active key identifier disagrees with the key record.');
  }
  for (const field of [...keyFields, 'signing_domain']) {
    if (Object.hasOwn(document, field)) {
      requireTrust(Object.hasOwn(active, field) && canonicalize(document[field]) === canonicalize(active[field]),
        'The discovery fields disagree with the active key record.');
    }
  }
  return document.keys;
}

function validatePipelineCatalog(catalog, invisible) {
  requireTrust(fields(catalog, ['schema', 'revision', 'operations', 'presets']) && catalog.schema === 'pipeline-catalog-v1' &&
    catalog.revision === 1 && Array.isArray(catalog.operations) && catalog.operations.length <= 256 &&
    catalog.operations.length > 0 && fields(catalog.presets, [], Object.keys(catalog.presets ?? {})),
  'The committed catalog has an invalid format.');
  const operations = Object.create(null);
  const name = /^[a-z][a-z0-9_]{0,79}$/;
  for (const op of catalog.operations) {
    requireTrust(fields(op, ['api', 'operation', 'method', 'path', 'credits', 'effect_class', 'disclosure', 'exports',
      'allow', 'refusal_statuses', 'sanitizes', 'kind', 'invisible', 'compensation', 'reverses_with',
      'sensitive_exports', 'approved_destinations', 'max_export_bytes']) &&
      typeof op.api === 'string' && name.test(op.api) && typeof op.operation === 'string' && name.test(op.operation) &&
      op.method === 'POST' && typeof op.path === 'string' && /^\/v1\/[a-z0-9_/{}/-]+$/.test(op.path) &&
      Number.isSafeInteger(op.credits) && op.credits > 0 && op.credits <= 100 &&
      Number.isSafeInteger(op.max_export_bytes) && op.max_export_bytes > 0 &&
      ['none', 'ledger_write'].includes(op.effect_class) && fields(op.disclosure, [], Object.keys(op.disclosure ?? {})) &&
      fields(op.exports, [], Object.keys(op.exports ?? {})) && fields(op.allow, [], Object.keys(op.allow ?? {})) &&
      Object.entries(op.disclosure).every(([key, values]) => name.test(key) && Array.isArray(values) && values.length > 0 &&
        new Set(values).size === values.length && values.every(value =>
          typeof value === 'boolean' || typeof value === 'string' && name.test(value))) &&
      Object.entries(op.allow).every(([key, values]) => Object.hasOwn(op.disclosure, key) &&
        Array.isArray(values) && values.length > 0 && values.every(value => op.disclosure[key].includes(value))) &&
      Object.values(op.exports).every(type => ['object', 'array', 'integer', 'string', 'boolean'].includes(type)) &&
      Array.isArray(op.sensitive_exports) && new Set(op.sensitive_exports).size === op.sensitive_exports.length &&
      fields(op.approved_destinations, op.sensitive_exports) &&
      op.sensitive_exports.every(field => Object.hasOwn(op.exports, field) &&
        object(op.approved_destinations[field]) && Object.entries(op.approved_destinations[field]).every(([op, paths]) =>
          name.test(op) && Array.isArray(paths) && paths.every(path => typeof path === 'string' && path.length > 0))) &&
      Array.isArray(op.refusal_statuses) && new Set(op.refusal_statuses).size === op.refusal_statuses.length &&
      op.refusal_statuses.every(status => [400, 404, 409, 413, 422].includes(status)) &&
      [op.sanitizes, op.invisible, op.compensation].every(value => typeof value === 'boolean') &&
      (op.kind === null || typeof op.kind === 'string' && name.test(op.kind)) &&
      (op.reverses_with === null || op.reverses_with === 'mandate_abort' && op.operation === 'mandate_reserve') &&
      (!invisible || op.invisible) && !Object.hasOwn(operations, op.operation),
    'The committed catalog has an invalid operation.');
    operations[op.operation] = op;
  }
  for (const [id, preset] of Object.entries(catalog.presets)) {
    requireTrust(STAGE_ID.test(id) && fields(preset, ['revision', 'stages']) && preset.revision === 1 &&
      Array.isArray(preset.stages) && preset.stages.length >= 2 && preset.stages.length <= 8 &&
      preset.stages.every(stage => fields(stage, ['id', 'operation', 'after', 'document', 'bind', 'assert']) &&
        Object.hasOwn(operations, stage.operation)), 'The committed catalog has an invalid preset.');
  }
  return operations;
}

// Provision these release assets in client configuration. Responses cannot introduce a trust pin.
export function loadPipelineTrust(input, origin) {
  const { profile, pipelinePin, pipelineCatalog, issuerJwks, witnessJwks = null } =
    parseJsonStrict(canonicalize(input));
  requireTrust(input.origin === origin && profile.wasm_sha256 === WASM_SHA256 &&
    STAGE_ID.test(profile.brand_id) && typeof profile.issuer_name === 'string' &&
    Number.isSafeInteger(profile.revision) && profile.revision >= 1 &&
    ['first_party', 'invisible_oem', WITNESSED_MODE].includes(profile.mode) &&
    Number.isFinite(timestamp(profile.snapshot_created_at)), 'Invalid pipeline issuer profile.');
  requireTrust(fields(pipelinePin, ['schema', 'profile_sha256', 'catalog_sha256']) &&
    pipelinePin.schema === 'pipeline-catalog-pin-v1', 'Invalid pipeline catalog pin.');
  requireDigest(pipelinePin.profile_sha256, profile);
  requireDigest(pipelinePin.catalog_sha256, pipelineCatalog);
  requireDigest(profile.issuer_keys_sha256, issuerJwks);
  const invisible = profile.mode === 'invisible_oem';
  const seen = new Set();
  const issuerKeys = validateKeySet(issuerJwks, invisible, seen);
  let witnessKeys = null;
  if (profile.mode === WITNESSED_MODE) {
    requireDigest(profile.witness_keys_sha256, witnessJwks);
    witnessKeys = validateKeySet(witnessJwks, false, seen);
  } else requireTrust(witnessJwks === null && profile.witness_keys_sha256 === null, 'Unexpected witness keys.');
  requireTrust([...issuerKeys, ...(witnessKeys ?? [])].every(key => compareTime(profile.snapshot_created_at, key.valid_from) >= 0),
    'The release predates a signing key.');
  if (invisible) requireTrust(!canonicalize({ profile, pipelineCatalog, issuerJwks }).toLowerCase().includes(UPSTREAM_BRAND),
    'Invalid neutral release material.');
  return { origin, profile, pipelinePin, pipelineCatalog, issuerKeys, witnessKeys,
    pipelineOperations: validatePipelineCatalog(pipelineCatalog, invisible) };
}

export function validPipelineCreditToken(token, value) {
  return typeof token === 'string' && /^(?:0|[1-9][0-9]*)$/.test(token) && Number.isSafeInteger(value) && value >= 0;
}

function strictPipelineJson(raw, onMember) {
  if (typeof raw !== 'string' || Buffer.byteLength(raw) > PIPELINE_LIMIT) throw new TypeError('invalid_pipeline_json');
  return parseJsonStrict(raw, { onMember, onNumber({ depth, field, rawToken, value }) {
    if (depth === 1 && field === 'max_credits' && !validPipelineCreditToken(rawToken, value)) {
      throw new TypeError('invalid_credit_limit');
    }
    if (Object.is(value, -0) || (Number.isInteger(value) && !Number.isSafeInteger(value)) ||
        rawToken !== JSON.stringify(value)) throw new TypeError('invalid_exact_integer');
  } });
}

export function preparePipelineRequest(raw, maximum, trust) {
  let ceilingSpan;
  const request = strictPipelineJson(raw, ({ field, depth, start, end }) => {
    if (depth === 1 && field === 'max_credits') ceilingSpan = [start, end];
  });
  const schema = trust.profile.mode === 'invisible_oem' ? 'pipeline-v1' : PIPELINE_SCHEMA;
  if (!fields(request, ['schema', 'input'], ['stages', 'preset_id', 'compensation', 'max_credits']) ||
      request.schema !== schema || !object(request.input) ||
      Object.hasOwn(request, 'stages') === Object.hasOwn(request, 'preset_id')) throw new TypeError('invalid_pipeline_request');
  if (maximum !== undefined && Object.hasOwn(request, 'max_credits')) throw new TypeError('duplicate_credit_limit');
  const requestedCeiling = maximum ?? request.max_credits;
  if ((maximum !== undefined || Object.hasOwn(request, 'max_credits')) &&
      (!Number.isSafeInteger(requestedCeiling) || requestedCeiling < 0)) throw new TypeError('invalid_credit_limit');
  const preset = typeof request.preset_id === 'string' && Object.hasOwn(trust.pipelineCatalog.presets, request.preset_id)
    ? trust.pipelineCatalog.presets[request.preset_id] : null;
  const stages = preset?.stages ?? request.stages;
  if (!Array.isArray(stages) || stages.length < 2 || stages.length > 8) throw new TypeError('pricing_unavailable');
  const chargeable = Object.hasOwn(request, 'compensation') ? [...stages, request.compensation] : stages;
  const worst = chargeable.reduce((sum, stage) => {
    const operation = object(stage) && typeof stage.operation === 'string' && trust.pipelineOperations[stage.operation];
    if (!operation) throw new TypeError('pricing_unavailable');
    return sum + operation.credits;
  }, 0);
  if (requestedCeiling !== undefined && requestedCeiling < worst) throw new TypeError('credit_limit_exceeded');
  // Fence hosted charges to the locally reserved amount, including after a catalog change.
  const body = ceilingSpan && requestedCeiling !== worst
    ? raw.slice(0, ceilingSpan[0]) + worst + raw.slice(ceilingSpan[1]) : raw;
  return { request, stages, worst, ceiling: requestedCeiling ?? worst, body,
    headerCeiling: ceilingSpan ? undefined : worst };
}

const grades = ['licensed_tier1', 'public_sandbox', 'sandbox_key', 'test_billing_sandbox'];

class ProofFailure extends Error {
  constructor(check, expected, actual, message) {
    super(message);
    this.detail = { ordinal: null, stage_id: null, check, expected: expected ?? null, actual: actual ?? null, message };
  }
}

function requireCheck(condition, check, expected, actual, message) {
  if (!condition) throw new ProofFailure(check, expected, actual, message);
}

function checkGrade(receipt, required = true) {
  const hasGrade = Object.hasOwn(receipt, 'attestation_tier') || Object.hasOwn(receipt, 'production_audit_eligible');
  if (!required && !hasGrade) return { grade: null, production_audit_eligible: null };
  const { attestation_tier: tier, production_audit_eligible: eligible } = receipt;
  requireCheck(grades.includes(tier) && eligible === (tier === 'licensed_tier1'),
    'grade', 'Only licensed_tier1 carries production audit eligibility.', { tier: tier ?? null, eligible: eligible ?? null },
    'The signed grade is missing or inconsistent.');
  return { grade: tier, production_audit_eligible: eligible };
}

function verifySeal(receipt, keys, core, checks) {
  const { receipt_sha256: declared, signatures, ...body } = receipt;
  check(Number.isFinite(timestamp(body.observed_at)) && isHex(body.key_id, 64) &&
    isHex(declared, 64) && fields(signatures, ['ed25519', 'ml_dsa_65']) &&
    isHex(signatures.ed25519, 128) && isHex(signatures.ml_dsa_65, 6618), 'seal_fields');
  const digest = sha256Bytes(canonicalBytes(body));
  check(bytesToHex(digest) === declared, 'receipt_sha256');
  const key = keys.find(key => key.key_id === body.key_id && compareTime(body.observed_at, key.valid_from) >= 0 &&
    (key.valid_until === null || compareTime(body.observed_at, key.valid_until) <= 0));
  check(key !== undefined, 'key_window');
  const message = concatBytes(utf8ToBytes(SIGNING_DOMAIN), digest);
  checks.ed25519 = core.verifyEd25519(hexToBytes(key.ed25519_pk_hex), message, hexToBytes(signatures.ed25519));
  checks.mldsa65 = core.verifyMlDsa65(hexToBytes(key.mldsa65_pk_hex), message, PURE_MLDSA_CONTEXT, hexToBytes(signatures.ml_dsa_65));
  check(checks.ed25519 && checks.mldsa65, 'signatures');
}

// This committed chain verifier is also shipped in the offline Passport.
const COMMITTED_PROFILE = 'committed-v1';
const COMMITTED_FIELDS = ['schema', 'chain_profile', 'brand_id', 'profile_revision', 'issuer_name', 'mode',
  'run_id', 'pipeline_spec', 'spec_sha256', 'input_sha256', 'input_commitments', 'initial_hash', 'stages', 'terminal_hash',
  'outcome', 'executed_count', 'halted_stage_id', 'halt_reason', 'failure', 'skipped_stage_ids', 'compensation', 'credits',
  'observed_at', 'attestation_tier', 'production_audit_eligible', 'key_id', 'receipt_sha256', 'signatures'];

const stageFields = ['schema', 'chain_profile', 'run_id', 'brand_id', 'profile_revision', 'spec_sha256', 'ordinal',
  'stage_id', 'api', 'operation', 'previous_hash', 'input_sha256', 'output_sha256', 'native_receipt_sha256', 'native_status',
  'bindings', 'exports', 'facts', 'outcome', 'finding_code', 'effect', 'credits', 'observed_at', 'attestation_tier',
  'production_audit_eligible', 'key_id', 'receipt_sha256', 'signatures'];
const specFields = ['version', 'chain_profile', 'catalog_sha256', 'preset_id', 'preset_revision', 'jurisdiction', 'stages', 'compensation'];
const stageSpecFields = ['id', 'api', 'operation', 'method', 'path', 'after', 'document', 'bindings', 'guard', 'effect'];
const presetChecks = {
  zero_bec_wire_ap: ['s1', 's2'],
  hospital_safe_discharge: ['s1', 's3'],
  zero_breakage_release_gate: ['s4'],
  continuous_board_regulator_audit: ['s2'],
  global_ops_margin_optimizer: ['s2', 's3'],
};
const postStage = ['stage_output_too_large', 'intermediate_limit', 'disclosure_refused'];
const RETAINED_LIMIT = 512 * 1024;
const INPUT_DEPTH_LIMIT = 24;
const D0 = utf8ToBytes(UPSTREAM_BRAND + '-pipeline-v1\0initial\0');
const D1 = utf8ToBytes(UPSTREAM_BRAND + '-pipeline-v1\0stage\0');
const DC = utf8ToBytes(UPSTREAM_BRAND + '-pipeline-v1\0compensation\0');
const issuanceFlags = new Set(['include_vault', 'include_rehydration_map']);
const privateKeys = new Set(['__proto__', 'prototype', 'constructor', 'airlock_vault', 'rehydration_map',
  'vault_key_hex', 'token_key_hex', 'authorization', 'credentials', 'api_key']);

function check(condition, name) {
  requireCheck(condition, name, null, null, 'The signed pipeline contract failed this check.');
}

function same(left, right) {
  return canonicalize(left) === canonicalize(right);
}

function lp(text) {
  const bytes = utf8ToBytes(text);
  const prefix = new Uint8Array(4);
  new DataView(prefix.buffer).setUint32(0, bytes.length, false);
  return concatBytes(prefix, bytes);
}

function committedInitialHash(spec, digest) {
  return bytesToHex(sha256Bytes(concatBytes(D0, canonicalBytes(spec), hexToBytes(digest))));
}

function committedStageHash(previous, stage, receiptDigest, compensation = false) {
  return bytesToHex(sha256Bytes(concatBytes(compensation ? DC : D1, hexToBytes(previous),
    lp(stage.id), lp(stage.operation), hexToBytes(receiptDigest))));
}

function validPath(path) {
  return typeof path === 'string' && path.length <= 256 && path.split('.').length <= 16 &&
    path.split('.').every(part => (/^[a-z_][a-z0-9_-]*$/i.test(part) || /^(?:0|[1-9][0-9]{0,5})$/.test(part)) &&
      !privateKeys.has(part.toLowerCase()));
}

function reference(source) {
  check(typeof source === 'string' && source.length <= 256, 'binding_source');
  if (source.startsWith('$input.') && validPath(source.slice(7))) return { id: null, path: source.slice(7) };
  if (source.startsWith('$stages.') && validPath(source.slice(8))) {
    const dot = source.indexOf('.', 8);
    if (dot !== -1 && STAGE_ID.test(source.slice(8, dot))) return { id: source.slice(8, dot), path: source.slice(dot + 1) };
  }
  throw new ProofFailure('binding_source', null, null, 'The binding source is outside the supported grammar.');
}

function prefix(parent, child) {
  return child === parent || child.startsWith(parent + '.');
}

function validGuard(guard, disclosure) {
  if (!fields(guard, ['assert', 'halt_on']) || !object(guard.assert) || !object(guard.halt_on) ||
      new Set([...Object.keys(guard.assert), ...Object.keys(guard.halt_on)]).size > 8) return false;
  return [guard.assert, guard.halt_on].every(rule => Object.entries(rule).every(([field, values]) =>
    Object.hasOwn(disclosure, field) && Array.isArray(values) && values.length > 0 && values.length <= 16 &&
    new Set(values).size === values.length && values.every(value => disclosure[field].includes(value))));
}

function validatePlan(proof, trust) {
  const spec = proof.pipeline_spec;
  check(fields(spec, specFields) && spec.version === 1 && spec.chain_profile === COMMITTED_PROFILE &&
    isHex(spec.catalog_sha256, 64) && spec.catalog_sha256 === trust.pipelinePin?.catalog_sha256 &&
    ['eu', 'us'].includes(spec.jurisdiction) && Array.isArray(spec.stages) && spec.stages.length >= 2 &&
    spec.stages.length + Number(spec.compensation !== null) <= 8 && canonicalBytes(spec).length <= 32 * 1024, 'pipeline_spec');
  const preset = spec.preset_id === null ? null : trust.pipelineCatalog.presets[spec.preset_id];
  check(spec.preset_id === null ? spec.preset_revision === null :
    preset && preset.revision === spec.preset_revision && spec.compensation === null &&
    preset.stages.length === spec.stages.length, 'preset');
  const seen = new Map();
  const consumed = new Set();
  const initial = new Set();
  const barriers = [];
  let writes = 0;
  let totalBindings = 0;
  function declaration(stage, compensation) {
    check(fields(stage, stageSpecFields) && typeof stage.id === 'string' && STAGE_ID.test(stage.id) && !seen.has(stage.id) &&
      Array.isArray(stage.after) && stage.after.length <= 7 && new Set(stage.after).size === stage.after.length &&
      stage.after.every(id => seen.has(id)) && Array.isArray(stage.bindings) && stage.bindings.length <= 32, 'stage_spec');
    const op = trust.pipelineOperations[stage.operation];
    check(op && op.api === stage.api && op.method === stage.method && op.path === stage.path &&
      op.effect_class === stage.effect && (trust.profile.mode !== 'invisible_oem' || op.invisible) &&
      validGuard(stage.guard, op.disclosure), 'stage_catalog');
    if (stage.effect === 'ledger_write') writes++;
    check(writes <= 2 && (totalBindings += stage.bindings.length) <= 128, 'stage_bounds');
    if (compensation) {
      check(op.compensation && stage.after.length === 1 &&
        (stage.operation !== 'mandate_abort' || stage.bindings.length === 0 &&
          seen.get(stage.after[0]).reverses_with === 'mandate_abort'), 'compensation_spec');
    } else check(stage.operation !== 'mandate_abort', 'compensation_spec');
    const doc = reference(stage.document);
    check(doc.id === null, 'document_source');
    initial.add(stage.document);
    function checkBoundary(path) {
      check(!barriers.some(prior => prefix(prior, path) || prefix(path, prior)), 'sanitization_boundary');
    }
    checkBoundary(doc.path);
    const privateSources = [doc.path];
    const destinations = [];
    for (const binding of stage.bindings) {
      check(fields(binding, ['source', 'destination']) && validPath(binding.destination) &&
        destinations.every(destination => !prefix(destination, binding.destination) && !prefix(binding.destination, destination)),
      'binding_destination');
      destinations.push(binding.destination);
      const { id, path } = reference(binding.source);
      if (id === null) {
        checkBoundary(path);
        initial.add(binding.source);
        privateSources.push(path);
      } else {
        const source = seen.get(id);
        check(stage.after.includes(id) && source && Object.hasOwn(source.exports, path), 'binding_dependency');
        if (source.sensitive_exports.includes(path)) {
          check(source.approved_destinations[path][stage.operation]?.includes(binding.destination), 'private_binding');
        }
      }
    }
    if (!compensation) {
      stage.after.forEach(id => consumed.add(id));
      seen.set(stage.id, op);
    }
    if (op.sanitizes) barriers.push(...privateSources);
  }
  for (const [index, stage] of spec.stages.entries()) {
    declaration(stage, false);
    if (preset) {
      const expected = preset.stages[index];
      const bindings = Object.fromEntries(stage.bindings.map(binding => [binding.destination, binding.source]));
      check(stage.id === expected.id && stage.operation === expected.operation && stage.document === expected.document &&
        same(stage.after, expected.after) && same(bindings, expected.bind) &&
        same(stage.guard, { assert: expected.assert, halt_on: {} }), 'preset_expansion');
    }
  }
  check(spec.stages.filter(stage => !consumed.has(stage.id)).length === 1, 'pipeline_sink');
  if (spec.compensation !== null) declaration(spec.compensation, true);
  check(fields(proof.input_commitments, [...initial]) &&
    Object.values(proof.input_commitments).every(value => isHex(value, 64)), 'input_commitments');
  return spec;
}

function canFailBeforeDispatch(code, stage, spec, prior, operations) {
  const bindings = stage.bindings.map(({ source, destination }) => ({ ...reference(source), destination: destination.split('.') }));
  const canIntroduceStructure = ({ id, path }) => id === null ||
    ['object', 'array'].includes(operations[spec.stages.find(producer => producer.id === id).operation].exports[path]);
  switch (code) {
    case 'missing_binding':
      return bindings.some(({ id, path }) => id !== null && path !== 'receipt_sha256' && !Object.hasOwn(prior.get(id)?.exports ?? {}, path));
    case 'private_input_forbidden':
      return bindings.some(binding => {
        if (canIntroduceStructure(binding)) return true;
        const flag = binding.destination.findIndex(part => issuanceFlags.has(part.toLowerCase()));
        if (flag === -1) return false;
        const source = prior.get(binding.id);
        if (binding.path === 'receipt_sha256') return Boolean(source);
        const digest = source?.exports[binding.path];
        return digest !== undefined && (flag < binding.destination.length - 1 || digest !== documentDigestHex(false));
      });
    case 'input_depth':
      return bindings.some(binding => canIntroduceStructure(binding) || binding.destination.length > INPUT_DEPTH_LIMIT);
    case 'stage_input_too_large':
      return true;
    case 'preset_input_mismatch':
      return presetChecks[spec.preset_id]?.includes(stage.id) === true;
    case 'invalid_ledger_target':
      return stage.effect === 'ledger_write' && (stage.path.includes('{') || stage.operation === 'mandate_open');
    case 'invalid_ledger_input':
      return stage.effect === 'ledger_write';
    default:
      return false;
  }
}

function canFailAfterStage(code, operation, stage, spec, ordinal, operations) {
  switch (code) {
    case 'stage_output_too_large':
      return operation.effect_class === 'none';
    case 'intermediate_limit': {
      const declared = [...spec.stages, ...(spec.compensation ? [spec.compensation] : [])];
      // Execution drops exports used for the last time at this ordinal before counting retained bytes.
      const retained = new Set(declared.slice(ordinal).flatMap(next => next.bindings.map(binding => reference(binding.source).id)));
      return retained.has(stage.id) && declared.slice(0, ordinal).reduce((bytes, prior) =>
        bytes + (retained.has(prior.id) ? operations[prior.operation].max_export_bytes : 0), 0) > RETAINED_LIMIT;
    }
    case 'disclosure_refused':
      return operation.sanitizes ||
        spec.preset_id === 'zero_bec_wire_ap' && stage.operation === 'reconcile_three_way';
    default:
      return false;
  }
}

function refusalCode(operation, stage, receipt, spec, ordinal, operations) {
  if (receipt.native_receipt_sha256 === null) {
    check(operation.refusal_statuses.includes(receipt.native_status) && Object.keys(receipt.facts).length === 0, 'native_refusal');
    return 'native_refusal';
  }
  check(isHex(receipt.native_receipt_sha256, 64) && receipt.native_status === 200, 'native_receipt');
  const facts = receipt.facts;
  if (Object.keys(operation.disclosure).some(key => !Object.hasOwn(facts, key))) return 'invalid_output';
  if (Object.entries(operation.allow).some(([key, values]) => !values.includes(facts[key]))) return 'domain_refusal';
  if (Object.entries(stage.guard.halt_on).some(([key, values]) => values.includes(facts[key]))) return 'halt_on';
  if (Object.entries(stage.guard.assert).some(([key, values]) => !values.includes(facts[key]))) return 'guard_failed';
  return canFailAfterStage(receipt.finding_code, operation, stage, spec, ordinal, operations) ? receipt.finding_code : null;
}

function verifyStage(proof, stage, operation, entry, ordinal, previous, priorReceipts, trust, core, compensation = false) {
  check(fields(entry, ['receipt', 'chain_hash']) && fields(entry.receipt, stageFields), 'stage_fields');
  const { receipt } = entry;
  check(receipt.schema === 'pipeline-stage-v1' && receipt.chain_profile === COMMITTED_PROFILE &&
    receipt.run_id === proof.run_id && receipt.brand_id === proof.brand_id && receipt.profile_revision === proof.profile_revision &&
    receipt.spec_sha256 === proof.spec_sha256 && receipt.ordinal === ordinal && receipt.stage_id === stage.id &&
    receipt.api === stage.api && receipt.operation === stage.operation && receipt.previous_hash === previous &&
    receipt.credits === operation.credits && receipt.key_id === proof.key_id &&
    receipt.attestation_tier === proof.attestation_tier && receipt.production_audit_eligible === proof.production_audit_eligible &&
    isHex(receipt.input_sha256, 64) && isHex(receipt.output_sha256, 64) &&
    timestamp(receipt.observed_at) <= timestamp(proof.observed_at), 'stage_context');
  checkGrade(receipt);
  if (stage.bindings.length === 0) {
    check(receipt.input_sha256 === proof.input_commitments[stage.document], 'stage_input_commitment');
  }
  check(object(receipt.facts) && Object.entries(receipt.facts).every(([key, value]) =>
    Object.hasOwn(operation.disclosure, key) && operation.disclosure[key].includes(value)), 'stage_facts');
  check(object(receipt.exports) && Object.entries(receipt.exports).every(([key, value]) =>
    key !== 'receipt_sha256' && Object.hasOwn(operation.exports, key) && isHex(value, 64)), 'stage_exports');

  check(Array.isArray(receipt.bindings) && receipt.bindings.length === stage.bindings.length, 'stage_bindings');
  for (const [index, binding] of receipt.bindings.entries()) {
    const declaration = stage.bindings[index];
    check(fields(binding, ['source', 'destination', 'value_sha256']) && binding.source === declaration.source &&
      binding.destination === declaration.destination, 'binding_declaration');
    const { id, path } = reference(binding.source);
    const source = priorReceipts.get(id);
    const digest = id === null ? proof.input_commitments[binding.source] : path === 'receipt_sha256' && source
      ? documentDigestHex(source.receipt_sha256) : source?.exports[path];
    check(isHex(digest, 64) && binding.value_sha256 === digest, 'binding_digest');
    if (issuanceFlags.has(binding.destination.split('.').at(-1).toLowerCase())) {
      check(digest === documentDigestHex(false), 'private_binding');
    }
  }

  const code = refusalCode(operation, stage, receipt, proof.pipeline_spec, ordinal, trust.pipelineOperations);
  check(receipt.finding_code === code && receipt.outcome === (code === null ? 'accepted' : 'halted'), 'stage_outcome');
  if (code === null) {
    check(receipt.exports.observed_at === documentDigestHex(receipt.observed_at) &&
      receipt.exports.native_receipt_sha256 === documentDigestHex(receipt.native_receipt_sha256) &&
      Object.entries(receipt.facts).every(([key, value]) => receipt.exports[key] === documentDigestHex(value)) &&
      (operation.kind === null || receipt.exports.kind === documentDigestHex(operation.kind)), 'export_commitment');
  } else check(Object.keys(receipt.exports).length === 0, 'refusal_exports');

  const effect = receipt.effect;
  if (operation.effect_class === 'ledger_write') {
    check(fields(effect, ['command_id', 'target_sha256', 'state']) &&
      effect.command_id === documentDigestHex(['pipeline-effect-v1', proof.run_id, ordinal, stage.operation]) &&
      isHex(effect.target_sha256, 64) && (receipt.native_receipt_sha256 === null ? effect.state === 'failed' :
        effect.state === 'applied' || effect.state === 'existing' && !['mandate_reserve', 'mandate_abort'].includes(stage.operation) ||
        effect.state === 'already_aborted' && stage.operation === 'mandate_abort'), 'effect');
  } else check(effect === null, 'effect');

  const checks = {};
  verifySeal(receipt, trust.issuerKeys, core, checks);
  const hash = committedStageHash(previous, stage, receipt.receipt_sha256, compensation);
  check(entry.chain_hash === hash, 'stage_hash');
  return { checks, hash, receipt };
}

function checkOutcome(proof, spec, last, prior, operations) {
  const count = proof.executed_count;
  check(same(proof.skipped_stage_ids, spec.stages.slice(count).map(stage => stage.id)), 'skipped_suffix');
  if (proof.outcome === 'accepted') {
    check(count === spec.stages.length && last?.outcome === 'accepted' && proof.failure === null &&
      proof.halted_stage_id === null && proof.halt_reason === null && proof.compensation === null, 'pipeline_outcome');
    return;
  }
  const failure = proof.failure;
  check(proof.outcome === 'halted' && fields(failure, ['ordinal', 'stage_id', 'phase', 'code']) &&
    failure.stage_id === proof.halted_stage_id && failure.code === proof.halt_reason, 'pipeline_outcome');
  if (failure.phase === 'pre_dispatch') {
    check(failure.ordinal === count + 1 && spec.stages[count]?.id === failure.stage_id &&
      (last === undefined || last.outcome === 'accepted') &&
      canFailBeforeDispatch(failure.code, spec.stages[count], spec, prior, operations), 'failure_prefix');
  } else {
    check(count > 0 && failure.ordinal === count && last.stage_id === failure.stage_id &&
      last.finding_code === failure.code && last.outcome === 'halted' &&
      failure.phase === (postStage.includes(failure.code) ? 'post_stage' : 'stage'), 'failure_stage');
  }
}

function verifyCompensation(proof, spec, previous, priorReceipts, trust, core) {
  const declared = spec.compensation;
  const target = declared && priorReceipts.get(declared.after[0]);
  if (!target || proof.outcome !== 'halted') {
    check(proof.compensation === null, 'unexpected_compensation');
    return 0;
  }
  const compensation = proof.compensation;
  check(fields(compensation, ['state', 'entry']), 'compensation');
  if (compensation.entry === null) {
    check(declared.operation === 'mandate_abort' ? compensation.state === 'retained' :
      compensation.state === 'failed', 'compensation_state');
    return 0;
  }
  const op = trust.pipelineOperations[declared.operation];
  const { receipt } = verifyStage(proof, declared, op, compensation.entry, proof.executed_count + 1,
    previous, priorReceipts, trust, core, true);
  if (declared.operation === 'mandate_abort') {
    check(target.operation === 'mandate_reserve' && target.effect?.state === 'applied' &&
      target.effect.target_sha256 === receipt.effect.target_sha256, 'compensation_target');
  }
  const predecessor = proof.stages.at(-1).receipt;
  check(timestamp(receipt.observed_at) >= timestamp(predecessor.observed_at), 'stage_order_time');
  const state = declared.operation === 'mandate_abort'
    ? receipt.effect.state === 'applied' ? 'confirmed' : receipt.effect.state === 'already_aborted' ? 'retained' : 'failed'
    : receipt.native_receipt_sha256 === null ? 'failed' : 'planned';
  check(compensation.state === state, 'compensation_state');
  return receipt.credits;
}

function verifyCommittedProof(proof, trust, core, result, fractionalTokens) {
  check(trust.pipelinePin && trust.pipelineOperations && isHex(proof.run_id, 32) &&
    isHex(proof.input_sha256, 64) && fractionalTokens.size === 0 && canonicalBytes(proof).length <= 256 * 1024,
  'committed_profile');
  const { grade } = checkGrade(proof);
  check(['licensed_tier1', 'sandbox_key', 'test_billing_sandbox'].includes(grade), 'pipeline_grade');
  const spec = validatePlan(proof, trust);
  check(grade !== 'sandbox_key' || [...spec.stages, spec.compensation].every(stage => stage?.effect !== 'ledger_write'), 'ledger_grade');
  check(proof.spec_sha256 === documentDigestHex(spec), 'spec_sha256');
  const initial = committedInitialHash(spec, proof.input_sha256);
  check(proof.initial_hash === initial, 'initial_hash');
  check(Array.isArray(proof.stages) && proof.stages.length === proof.executed_count &&
    proof.executed_count <= spec.stages.length, 'executed_prefix');
  result.chain_profile = COMMITTED_PROFILE;
  result.snapshot_info.pipeline_catalog_sha256 = trust.pipelinePin.catalog_sha256;
  result.stages = spec.stages.map((stage, index) => ({ ordinal: index + 1, stage_id: stage.id, api: stage.api,
    operation: stage.operation, after: stage.after, jurisdiction: stage.effect === 'ledger_write' ? spec.jurisdiction : null,
    status: 'unexecuted', checks: {}, credits: 0 }));
  let previous = initial;
  let sum = 0;
  const prior = new Map();
  for (const [index, entry] of proof.stages.entries()) {
    const stage = spec.stages[index];
    try {
      const { receipt, hash, checks } = verifyStage(proof, stage, trust.pipelineOperations[stage.operation],
        entry, index + 1, previous, prior, trust, core);
      check(index + 1 === proof.executed_count || receipt.outcome === 'accepted', 'executed_after_refusal');
      if (index > 0) {
        check(timestamp(receipt.observed_at) >= timestamp(proof.stages[index - 1].receipt.observed_at), 'stage_order_time');
      }
      prior.set(stage.id, receipt);
      previous = hash;
      sum += receipt.credits;
      Object.assign(result.stages[index], { ...receipt, checks, hash, status: receipt.outcome === 'halted' ? 'refused' : 'accepted' });
    } catch (error) {
      if (error instanceof ProofFailure) Object.assign(error.detail, { ordinal: index + 1, stage_id: stage.id });
      throw error;
    }
  }
  checkOutcome(proof, spec, proof.stages.at(-1)?.receipt, prior, trust.pipelineOperations);
  const undo = verifyCompensation(proof, spec, previous, prior, trust, core);
  check(fields(proof.credits, ['stages', 'compensation', 'total']) &&
    proof.credits.stages === sum && proof.credits.compensation === undo && proof.credits.total === sum + undo, 'pipeline_credits');
  check(proof.terminal_hash === previous, 'terminal_hash');
  Object.assign(result, { initial_hash: initial, terminal_hash: previous, credits: proof.credits });
}

function requestMatches(proof, { request, stages }) {
  const spec = proof.pipeline_spec;
  const matches = (left, right) => left.id === right.id && left.operation === right.operation &&
    left.document === right.document && same(left.after, right.after) &&
    same(left.guard, { assert: right.assert ?? {}, halt_on: right.halt_on ?? {} }) &&
    same(Object.fromEntries(left.bindings.map(({ destination, source }) => [destination, source])), right.bind ?? {});
  const commitmentsMatch = Object.entries(proof.input_commitments).every(([source, digest]) => {
    const { path } = reference(source);
    const value = path.split('.').reduce((parent, key) =>
      parent && typeof parent === 'object' && Object.hasOwn(parent, key) ? parent[key] : undefined, request.input);
    return value !== undefined && documentDigestHex(value) === digest;
  });
  return proof.input_sha256 === documentDigestHex(request.input) && commitmentsMatch &&
    spec.preset_id === (request.preset_id ?? null) && spec.stages.length === stages.length &&
    spec.stages.every((stage, index) => matches(stage, stages[index])) &&
    (spec.compensation === null ? !Object.hasOwn(request, 'compensation') : matches(spec.compensation, request.compensation));
}

export async function verifyPipelineResponse(raw, status, trust, submitted) {
  const result = { checks: {}, stages: [], snapshot_info: {} };
  try {
    const core = await getWasmCore();
    const document = strictPipelineJson(raw);
    const { profile } = trust;
    const invisible = profile.mode === 'invisible_oem';
    const single = profile.mode === 'first_party';
    check(single || fields(document, ['receipt', 'witness']), 'envelope');
    if (invisible) check(!canonicalize(document).toLowerCase().includes(UPSTREAM_BRAND), 'oem_branding');
    const proof = single ? document : document.receipt;
    const witness = single ? null : document.witness;
    check(fields(proof, COMMITTED_FIELDS, ['witness_key_id']) &&
      proof.schema === (invisible ? 'pipeline-v1' : PIPELINE_SCHEMA) && proof.chain_profile === COMMITTED_PROFILE &&
      proof.mode === profile.mode && proof.brand_id === profile.brand_id &&
      proof.issuer_name === profile.issuer_name && proof.profile_revision === profile.revision, 'pipeline_context');
    verifySeal(proof, trust.issuerKeys, core, result.checks);
    if (profile.mode === WITNESSED_MODE) {
      const binds = {
        schema: UPSTREAM_BRAND + '-witness-v1', brand_id: proof.brand_id, profile_revision: proof.profile_revision,
        primary_key_id: proof.key_id, primary_sha256: documentDigestHex(proof),
        observed_at: proof.observed_at, key_id: proof.witness_key_id,
      };
      check(fields(witness, [...Object.keys(binds), 'receipt_sha256', 'signatures']) &&
        Object.entries(binds).every(([name, value]) => witness[name] === value), 'witness');
      verifySeal(witness, trust.witnessKeys, core, result.checks.witness = {});
    } else check(witness === null && (proof.witness_key_id ?? null) === null, 'unexpected_witness');
    verifyCommittedProof(proof, trust, core, result, new Set());
    check((proof.outcome === 'accepted' ? status === 200 : status === 422) &&
      proof.credits.total <= submitted.worst && requestMatches(proof, submitted), 'submission_binding');
    return { ok: true, ...result, outcome: proof.outcome, wasm_sha256: WASM_SHA256 };
  } catch (error) {
    return { ok: false, code: 'invalid_pipeline_proof', check: error instanceof ProofFailure ? error.detail.check : 'verification' };
  }
}
