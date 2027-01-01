// Zero-dependency Model Context Protocol (MCP) stdio JSON-RPC 2.0 server for @presencis/mcp.
// Supports protocol versions 2025-03-26 (including JSON-RPC batches) and 2024-11-05 over
// newline-delimited JSON on stdin/stdout.
import { PIPELINE_TOOL, validPipelineCreditToken } from './pipeline.mjs';
import { resolveAgentOptions } from './agent-options.mjs';
import { createAgentView, discoverApis, prepareApiCall } from './agent-view.mjs';
import { budgetStateSnapshot } from './credit-budget.mjs';
import { validateIdempotencyKey } from './submission.mjs';
import { DOMAIN_LEDGER_WRITES, DOMAIN_LEDGERS, MCP_PLUGINS } from './domains/index.mjs';
import {
  ATTESTATION_EXACT_INT_FIELDS,
  ATTESTATION_EXACT_INT_OBJECTS,
  COMMERCE_EXACT_INT_FIELDS,
  COMPUTE_OPERATIONS,
  CUSTODY_EXACT_INT_FIELDS,
  LEDGER_INTEGER_POLICIES,
  LIVE_APIS,
  OPERATION_CATALOG,
  PRIVACY_EXACT_INT_FIELDS,
  PresencisApiClient,
  computeOperationFor,
  documentIntegerRefusal,
  exactIntegerRefusal,
  deriveClientView, getClientAgentOptions,
} from './client.mjs';
import { createStreamGuard } from './stream-guard.mjs';
import { PROMPTS, RESOURCES, TOOLS, dispatchTool, getPrompt, readResource } from './tools.mjs';
import {
  PACKAGE_VERSION,
  isExactNonNegSafeIntegerToken,
  isExactSafeIntegerToken,
  isPlainObject,
  parseJsonStrict,
} from './verifier.mjs';

export const SERVER_NAME = 'presencis-verification-mcp';
export { PACKAGE_VERSION };
export const SUPPORTED_PROTOCOL_VERSIONS = Object.freeze(['2025-03-26', '2024-11-05']);
export const MAX_LINE_BYTES = 16 * 1024 * 1024; // 16 MiB per JSON-RPC message line
export const MAX_BATCH_SIZE = 100;
const OVERFLOW_MESSAGE = 'Invalid params: numeric value overflows finite IEEE-754 range.';

const DOCUMENT_OPERATIONS = Object.freeze([...COMPUTE_OPERATIONS, ...DOMAIN_LEDGER_WRITES]);
const COMPUTE_BY_TOOL = new Map(DOCUMENT_OPERATIONS.map((operation) => [operation.tool, operation]));
// The compute tools whose exact-integer policy covers a member called field inside an object called parent, or a value
// held directly by an array called array.
const computeToolsCovering = (field, parent, array) => DOCUMENT_OPERATIONS
  .filter(({ exactIntFields, exactIntObjects, exactIntArrays }) => exactIntFields.has(field) ||
    exactIntObjects.has(parent) || exactIntArrays.has(array))
  .map(({ tool }) => tool);
// The compute tools that take only exact integers, of either sign, for the numbers inside an object called parent.
const computeToolsCoveringSigned = (parent) => DOCUMENT_OPERATIONS
  .filter(({ exactSignedIntOrBoolObjects }) => exactSignedIntOrBoolObjects.has(parent))
  .map(({ tool }) => tool);
// The compute tools that take only exact integers, of either sign, for every number in the document.
const EXACT_NUMBER_TOOLS = DOCUMENT_OPERATIONS.filter(({ exactNumbers }) => exactNumbers).map(({ tool }) => tool);
// The tools that move, reserve, or judge an amount of money, where every *_minor_units member is an exact non-negative
// integer. In any other tool a member may bear such a name and mean something else: an attribute of a replayed decision can be
// a change of a balance, and that can be negative.
const MONETARY_TOOLS = new Set([
  'mandate_open', 'mandate_reserve', 'mandate_settle',
  ...[...LEDGER_INTEGER_POLICIES].filter(([, { monetary }]) => monetary).map(([tool]) => tool),
  ...DOCUMENT_OPERATIONS.filter(({ monetary }) => monetary).map(({ tool }) => tool),
]);

function domainInstructions(core) {
  const sandbox = LIVE_APIS.filter(api => api.tier === 'public_sandbox_or_key')
    .flatMap(api => api.mcp_tools.filter(tool => tool !== 'verify_tfpak_offline')).join(', ');
  const ledger = DOMAIN_LEDGERS.flatMap(p => [...p.writes, ...p.reads]).map(op => ', ' + op.tool).join('');
  const compute = COMPUTE_OPERATIONS.filter(op => op.lane).map(op => ', ' + op.tool).join('');
  return core.replace(/Public sandbox tools \([^)]+\)/, `Public sandbox tools (${sandbox})`)
    .replace('custody_*)', `custody_*${ledger})`)
    .replace('through verify_snomed_subsumption)', `through verify_snomed_subsumption${compute})`) +
    MCP_PLUGINS.map(plugin => ' ' + plugin.release.scopeNote).join('');
}

const FULL_INSTRUCTIONS = 'Presencis Verification & Compute API MCP server. Public sandbox tools (verify_bom, attest_compute, verify_tfpak, sign_release, verify_causal, verify_attestation, scrub_pii, disperse_erasure, reconstruct_erasure, resolve_residency, export_siem, resolve_kyb, screen_polypharmacy, triage_clinical, propagate_reg_impact, report_fairness, compare_vendor_matrix, compile_knowledge_pack, review_ai_proposal, route_duty_escalation, assess_ehds_access, check_life_safety_redirect, screen_model_admission, audit_pqc_cbom, analyze_graph_phi, evaluate_decision_gate, audit_spreadsheet, quarantine_document, check_payee_shield, check_sovereignty_dial, audit_commerce_margin, check_decimal_migration, check_agent_shield, plan_causal_undo, arbitrate_decision, plan_token_diet, verify_licence, replay_policy, audit_wasm_bounds, check_command_grammar, audit_model_header, guard_wire_frame, gate_dicom_phi, verify_tpm_quote, gate_fhir_bundle, grade_sbom_cra, audit_proof_axioms, resolve_control_evidence, screen_procurement_awards, monitor_optimality_drift, reconcile_shadow_ai, assemble_board_pack, verify_snomed_subsumption) work without a key; Tier-1 EU ledger tools (ratchet_*, mandate_*, provenance_*, privacy_*, procurement_*, policy_*, vcg_clear / spatial_tax_calculate / commerce_tape, custody_*) read PRESENCIS_API_KEY from the server environment. whoami reports the workspace, plan, API scopes, and quota behind that key without using verification units. On ledger tools, ok means the call succeeded and its receipt verified; read risk_decision, compliant, or quorum_reached on the receipt for the outcome. On the compute tools (scrub_pii through verify_snomed_subsumption), ok also means that anything returned beside the receipt matched its signed digest; read verdict, overall_verdict, or the findings on the receipt for the outcome. The screen_polypharmacy, triage_clinical, review_ai_proposal, route_duty_escalation, assess_ehds_access, check_life_safety_redirect, gate_fhir_bundle, gate_dicom_phi, and verify_snomed_subsumption results are decision support, never a substitute for a clinician: none of them writes to a record, sends a message, places a call, or grants a permit, and a text that check_life_safety_redirect does not match has not been found safe. The evaluate_decision_gate, audit_spreadsheet, quarantine_document, check_payee_shield, check_sovereignty_dial, audit_commerce_margin, check_decimal_migration, check_agent_shield, plan_causal_undo, arbitrate_decision, plan_token_diet, verify_licence, replay_policy, audit_wasm_bounds, check_command_grammar, audit_model_header, guard_wire_frame, verify_tpm_quote, grade_sbom_cra, audit_proof_axioms, resolve_control_evidence, screen_procurement_awards, monitor_optimality_drift, reconcile_shadow_ai, and assemble_board_pack results judge only what the caller submitted: none of them opens a file, runs a macro, a command, or a module, calls a model, asks a bank, moves money, forwards a frame, reverts a change, promotes a rule, or enforces its own verdict. Every signed receipt is checked locally for RFC 8785 JCS SHA-256 and verified offline for Ed25519 + ML-DSA-65 signatures inside the pinned 128 KB WebAssembly verifier.';

function initializeResult(id, result) {
  result.instructions = result.instructions ?? domainInstructions(FULL_INSTRUCTIONS);
  return jsonRpcResult(id, result);
}

function jsonRpcResult(id, result) {
  return { jsonrpc: '2.0', id, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: '2.0', id, error: { code, message } };
}

function isValidRequestId(id) {
  return typeof id === 'string' || (typeof id === 'number' && Number.isSafeInteger(id));
}

function containsOverflow(value) {
  if (typeof value === 'number') return !Number.isFinite(value);
  return value !== null && typeof value === 'object' && Object.values(value).some(containsOverflow);
}

// The strict parser keeps overflowing numbers as infinities at their original locations.
function overflowConfinedToSavedArtifacts(msg) {
  const { params, ...envelope } = msg;
  const { arguments: args, ...call } = params;
  if (!isPlainObject(args) || args.receipt_only === true || containsOverflow(envelope) || containsOverflow(call)) return false;
  const { receipt, artifacts, ...otherArgs } = args;
  if (containsOverflow(otherArgs) || (!isPlainObject(receipt) && containsOverflow(receipt))) return false;
  const op = DOCUMENT_OPERATIONS.find(op => op.kind === receipt?.kind && (op.responseExactNumbers || op.receiptExactNumbers)) ??
    computeOperationFor(args.expected_operation, receipt);
  if (!op?.responseExactNumbers && !op?.receiptExactNumbers) return false;
  // Only whole-response policy checks raw artifact tokens before verification.
  if (!isPlainObject(artifacts) || !op.responseExactNumbers) return !containsOverflow(artifacts);
  return Object.entries(artifacts).every(([field, value]) =>
    !containsOverflow(value) || op.verifier?.artifacts?.some(rule => Object.hasOwn(rule.fields, field)));
}

function validateInitializeParams(params) {
  if (!isPlainObject(params)) return 'initialize params must be an object.';
  if (typeof params.protocolVersion !== 'string' || !params.protocolVersion.trim()) {
    return 'initialize requires a non-empty protocolVersion string.';
  }
  if (!isPlainObject(params.capabilities)) {
    return 'initialize requires a capabilities object.';
  }
  if (!isPlainObject(params.clientInfo) ||
      typeof params.clientInfo.name !== 'string' || !params.clientInfo.name.trim() ||
      typeof params.clientInfo.version !== 'string' || !params.clientInfo.version.trim()) {
    return 'initialize requires clientInfo with non-empty name and version strings.';
  }
  return null;
}

function parseWithEvidence(text, { envelope = false } = {}) {
  const badIdItems = new Set();
  const badMonetaryItems = new Set();
  const badPrivacyIntItems = new Set();
  const badCommerceIntItems = new Set();
  const badCustodyIntItems = new Set();
  const badAttestationIntItems = new Set();
  const badComputeIntItems = new Map();
  const badOverflowItems = new Set();
  // Key raw slices by the parsed value so another object with the same member name cannot replace them.
  const requestTexts = new Map();
  const receiptTexts = new Map();
  const artifactTexts = new Map();
  const documentTexts = new Map();
  const badRouteIntItems = new Set();
  const badCreditArguments = new WeakSet();
  const badCreditOffsets = new Map();
  const flagInexactFor = (rootIndex, tools) => {
    for (const tool of tools) {
      if (!badComputeIntItems.has(rootIndex)) badComputeIntItems.set(rootIndex, new Set());
      badComputeIntItems.get(rootIndex).add(tool);
    }
  };
  const value = parseJsonStrict(text, {
    allowOverflow: true,
    onMember({ field, value, depth, start, end }) {
      if (envelope) {
        if (field === 'max_credits' && (depth === 3 || depth === 4) &&
            !validPipelineCreditToken(text.slice(start, end), value)) badCreditOffsets.set(depth, start);
        // Child members are visited first. Only use offsets inside this object's own span.
        if (field === 'arguments' && (depth === 2 || depth === 3) && isPlainObject(value) &&
            badCreditOffsets.get(depth + 1) >= start) badCreditArguments.add(value);
      }
      if (field === 'expected_document') requestTexts.set(value, text.slice(start, end));
      if (field === 'document' && isPlainObject(value)) documentTexts.set(value, text.slice(start, end));
      if (field === 'receipt' && isPlainObject(value)) receiptTexts.set(value, text.slice(start, end));
      if (field === 'artifacts' && isPlainObject(value)) artifactTexts.set(value, text.slice(start, end));
    },
    // An exact-integer array holds nothing but numbers, and onNumber checks those. Anything else in one is refused.
    onArrayItem({ rootIndex, array }) {
      flagInexactFor(rootIndex, computeToolsCovering(null, null, array));
    },
    onNumber({ depth, rootIndex, field, parent, array, rawToken, value }) {
      // Top-level object request has rootIndex === null & id at depth === 1;
      // batch element request has rootIndex === i & id at depth === 2.
      const isRequestIdField = envelope && field === 'id' &&
        ((rootIndex === null && depth === 1) || (rootIndex !== null && depth === 2));
      if (!envelope && depth === 2 && parent === 'params' && (field === 'seq' || field === 'after') &&
          !isExactNonNegSafeIntegerToken(rawToken, value)) badRouteIntItems.add(rootIndex);
      if (isRequestIdField && (!Number.isFinite(value) || !isExactSafeIntegerToken(rawToken, value))) {
        badIdItems.add(rootIndex);
      } else {
        // Takes effect on the monetary tools alone. Every other rule still applies to the member.
        if (field?.endsWith('_minor_units') && (!Number.isFinite(value) || !isExactNonNegSafeIntegerToken(rawToken, value))) {
          badMonetaryItems.add(rootIndex);
        }
        // Overflow is refused whatever the member is called.
        if (!Number.isFinite(value)) {
          badOverflowItems.add(rootIndex);
        }
        // Exact-integer flags are separate and only take effect on the tool that owns the member.
        if (!Number.isFinite(value) || !isExactNonNegSafeIntegerToken(rawToken, value)) {
          if (PRIVACY_EXACT_INT_FIELDS.has(field)) badPrivacyIntItems.add(rootIndex);
          if (COMMERCE_EXACT_INT_FIELDS.has(field)) badCommerceIntItems.add(rootIndex);
          if (CUSTODY_EXACT_INT_FIELDS.has(field)) badCustodyIntItems.add(rootIndex);
          if (ATTESTATION_EXACT_INT_FIELDS.has(field) || ATTESTATION_EXACT_INT_OBJECTS.has(parent)) {
            badAttestationIntItems.add(rootIndex);
          }
          // The request id shares its name with a tokenizer member of screen_model_admission. It is not a tool
          // argument, and it may be negative.
          if (!isRequestIdField) flagInexactFor(rootIndex, computeToolsCovering(field, parent, array));
        }
        if (!isExactSafeIntegerToken(rawToken, value)) {
          flagInexactFor(rootIndex, computeToolsCoveringSigned(parent));
          if (!isRequestIdField) flagInexactFor(rootIndex, EXACT_NUMBER_TOOLS);
        }
      }
    },
  });
  return { value, evidence: {
    badIdItems, badMonetaryItems, badPrivacyIntItems, badCommerceIntItems, badCustodyIntItems,
    badAttestationIntItems, badComputeIntItems, badOverflowItems, badRouteIntItems,
    requestTexts, receiptTexts, artifactTexts, documentTexts, badCreditArguments,
  } };
}

function flagsFor(evidence, key) {
  return {
    badId: Boolean(evidence.badIdItems?.has(key)),
    badMonetary: Boolean(evidence.badMonetaryItems?.has(key)),
    badPrivacyInt: Boolean(evidence.badPrivacyIntItems?.has(key)),
    badCommerceInt: Boolean(evidence.badCommerceIntItems?.has(key)),
    badCustodyInt: Boolean(evidence.badCustodyIntItems?.has(key)),
    badAttestationInt: Boolean(evidence.badAttestationIntItems?.has(key)),
    badComputeInt: evidence.badComputeIntItems?.get(key) ?? false,
    badOverflow: Boolean(evidence.badOverflowItems?.has(key)),
    badRouteInt: Boolean(evidence.badRouteIntItems?.has(key)),
    badCreditArguments: evidence.badCreditArguments,
    requestTexts: evidence.requestTexts, receiptTexts: evidence.receiptTexts, artifactTexts: evidence.artifactTexts, documentTexts: evidence.documentTexts,
  };
}

function validateResolvedToolCall(id, { name, args, flags, message, envelopeOnly = false }) {
  const refuse = reason => jsonRpcError(id, -32602, reason);
  if (flags.badMonetary && MONETARY_TOOLS.has(name)) {
    return refuse('Invalid params: monetary *_minor_units fields must be exact non-negative safe integers.');
  }
  if (flags.badOverflow && (name !== 'verify_receipt_offline' || !overflowConfinedToSavedArtifacts(message))) {
    return refuse(OVERFLOW_MESSAGE);
  }
  if (!envelopeOnly) {
    switch (name) {
      case 'privacy_charge':
        if (flags.badPrivacyInt) {
          return refuse('Invalid params: privacy charge integer fields (sensitivity, sigma_num, sigma_den, steps) must be exact non-negative safe integers.');
        }
        break;
      case 'vcg_clear':
      case 'spatial_tax_calculate':
        if (flags.badCommerceInt) {
          return refuse('Invalid params: commerce integer fields (capacity, demand, rate_bps) must be exact non-negative safe integers.');
        }
        break;
      case 'custody_open_ceremony':
        if (flags.badCustodyInt) {
          return refuse('Invalid params: custody ceremony threshold must be an exact non-negative safe integer.');
        }
        break;
      case 'verify_attestation':
        if (flags.badAttestationInt) {
          return jsonRpcError(id, -32602, 'Invalid params: attestation integer fields (max_age_seconds, tcb_version and min_tcb_version components) must be exact non-negative safe integers.');
        }
        break;
    }
    if (flags.badComputeInt && flags.badComputeInt.has(name)) {
      return refuse(`Invalid params: ${exactIntegerRefusal(COMPUTE_BY_TOOL.get(name))}`);
    }
    if (flags.badRouteInt) return refuse('Invalid params: route integers must be exact non-negative safe integers.');
    const inexact = documentIntegerRefusal(name, args?.document);
    if (inexact !== null) return refuse(`Invalid params: ${inexact}`);
  }
  return null;
}

function readNestedJson(text) {
  if (typeof text !== 'string' || Buffer.byteLength(text) > MAX_LINE_BYTES) throw new TypeError('invalid_json');
  const { value, evidence } = parseWithEvidence(text);
  if (!isPlainObject(value)) throw new TypeError('invalid_json');
  return { value, flags: flagsFor(evidence, null) };
}

function checkCompactArgs(args, required, types) {
  return required.every(key => Object.hasOwn(args, key)) &&
    Object.entries(args).every(([key, value]) => Object.hasOwn(types, key) && types[key](value));
}

const stringArg = value => typeof value === 'string';

export function createMcpServer(options = {}) {
  const config = resolveAgentOptions(options);
  let client = config.client ?? new PresencisApiClient(config);
  const tracked = getClientAgentOptions(client);
  if (tracked && config.client && (config.pipelines || (config.suite !== undefined && tracked.suite !== config.suite))) {
    client = deriveClientView(client, { suite: config.suite, pipelines: config.pipelines, pipelineTrust: config.pipelineTrust });
  }
  const budget = getClientAgentOptions(client)?.budget;
  const view = createAgentView({
    catalog: OPERATION_CATALOG, tools: TOOLS, resources: RESOURCES, prompts: PROMPTS,
    suite: config.suite, mode: config.mode, budget, pipelines: config.pipelines && !!tracked,
  });
  const compact = view.mode === 'compact';
  let lifecycle = 'uninitialized';

  async function handleSingleMessage(msg, flags, isAborted) {
    const { badId, badOverflow } = flags;
    if (!isPlainObject(msg) || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
      const id = isPlainObject(msg) && Object.hasOwn(msg, 'id') && !badId && isValidRequestId(msg.id)
        ? msg.id
        : null;
      return jsonRpcError(id, -32600, 'Invalid Request');
    }

    const isNotification = !Object.hasOwn(msg, 'id');
    const id = msg.id;
    const { method, params } = msg;

    if (isNotification) {
      // Per JSON-RPC 2.0, notifications never emit responses (even on malformed params or overflow).
      if (method === 'notifications/initialized' && lifecycle === 'initializing') {
        lifecycle = 'ready';
      }
      return null;
    }

    const calledName = method === 'tools/call' && (!compact || params?.name !== 'verify_receipt_offline') ? params?.name : undefined;
    const verifiesSavedReceipt = calledName === 'verify_receipt_offline';
    if (badId || !isValidRequestId(id)) {
      if (verifiesSavedReceipt && (badId || badOverflow) && containsOverflow(id)) {
        return jsonRpcError(null, -32602, OVERFLOW_MESSAGE);
      }
      return jsonRpcError(null, -32600, 'Invalid Request id: must be a string or exact safe integer.');
    }

    const envelopeError = validateResolvedToolCall(id, { name: calledName, flags, message: msg, envelopeOnly: true });
    if (envelopeError) return envelopeError;

    if (method === 'ping') {
      return jsonRpcResult(id, {});
    }

    if (method === 'initialize') {
      if (lifecycle !== 'uninitialized') {
        return jsonRpcError(id, -32600, 'Server is already initialized.');
      }
      const errMsg = validateInitializeParams(params);
      if (errMsg) {
        return jsonRpcError(id, -32602, `Invalid params: ${errMsg}`);
      }
      const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(params.protocolVersion)
        ? params.protocolVersion
        : SUPPORTED_PROTOCOL_VERSIONS[0];
      lifecycle = 'initializing';
      return initializeResult(id, {
        protocolVersion,
        capabilities: {
          tools: { listChanged: false },
          resources: { subscribe: false, listChanged: false },
          prompts: { listChanged: false },
        },
        serverInfo: {
          name: SERVER_NAME,
          version: PACKAGE_VERSION,
        },
        instructions: view.instructions,
      });
    }

    if (lifecycle === 'uninitialized') {
      return jsonRpcError(id, -32002, 'Server not initialized. Send initialize before calling other methods.');
    }

    const validateListParams = () => {
      if (params === undefined) return null;
      if (!isPlainObject(params)) return 'Invalid params: expected an object.';
      if (params.cursor !== undefined && typeof params.cursor !== 'string') {
        return 'Invalid params: cursor must be a string.';
      }
      if (params._meta !== undefined && !isPlainObject(params._meta)) {
        return 'Invalid params: _meta must be an object.';
      }
      if (Object.keys(params).some((k) => k !== 'cursor' && k !== '_meta')) {
        return 'Invalid params: unexpected field(s). Accepted: cursor, _meta.';
      }
      return null;
    };

    switch (method) {
      case 'tools/list': {
        const errMsg = validateListParams();
        if (errMsg) return jsonRpcError(id, -32602, errMsg);
        return jsonRpcResult(id, { tools: view.tools });
      }

      case 'tools/call': {
        if (!isPlainObject(params) || typeof params.name !== 'string') {
          return jsonRpcError(id, -32602, 'Invalid params: tool name is required.');
        }
        return handleToolCall(msg, flags, isAborted);
      }

      case 'resources/list': {
        const errMsg = validateListParams();
        if (errMsg) return jsonRpcError(id, -32602, errMsg);
        return jsonRpcResult(id, { resources: view.resources });
      }

      case 'resources/read': {
        if (!isPlainObject(params) || typeof params.uri !== 'string' || !params.uri) {
          return jsonRpcError(id, -32602, 'Invalid params: resource uri is required.');
        }
        if (view.suite && !view.resources.some(resource => resource.uri === params.uri)) {
          return jsonRpcError(id, -32602, 'suite_violation');
        }
        if (isAborted?.()) return null;
        const res = await readResource(client, params.uri, view);
        if (!res.ok) return jsonRpcError(id, res.code ?? -32002, res.message);
        return jsonRpcResult(id, { contents: res.contents });
      }

      case 'prompts/list': {
        const errMsg = validateListParams();
        if (errMsg) return jsonRpcError(id, -32602, errMsg);
        return jsonRpcResult(id, { prompts: view.prompts });
      }

      case 'prompts/get': {
        if (!isPlainObject(params) || typeof params.name !== 'string' || !params.name) {
          return jsonRpcError(id, -32602, 'Invalid params: prompt name is required.');
        }
        if ((view.suite || compact) && !view.prompts.some(prompt => prompt.name === params.name)) {
          return jsonRpcError(id, -32602, view.suite ? 'suite_violation' : 'unknown_operation');
        }
        const res = getPrompt(params.name, params.arguments, { scoped: view.suite !== undefined });
        if (!res.ok) return jsonRpcError(id, res.code ?? -32602, res.message);
        return jsonRpcResult(id, { description: res.description, messages: res.messages });
      }

      default:
        return jsonRpcError(id, -32601, `Method not found: ${method}`);
    }
  }

  async function handleToolCall(msg, outerFlags, isAborted) {
    const { id, params } = msg;
    const refuse = code => jsonRpcError(id, -32602, code);
    let { name } = params;
    const directOperation = OPERATION_CATALOG.find(name);
    if (view.suite && directOperation && !view.allowedOperations(directOperation.operation)) return refuse('suite_violation');
    if (compact && containsOverflow(msg)) return refuse(OVERFLOW_MESSAGE);
    if (!view.allowedNames(name)) {
      return refuse(!compact && !view.suite && !Object.hasOwn(params._meta ?? {}, 'idempotency_key')
        ? `Unknown tool: ${name}` : 'unknown_operation');
    }
    let args = params.arguments ?? {};
    if (params.arguments !== undefined && !isPlainObject(params.arguments)) {
      return refuse('Invalid params: arguments must be an object.');
    }
    if (compact && ((params._meta !== undefined && !isPlainObject(params._meta)) ||
        Object.keys(params).some(key => !['name', 'arguments', '_meta'].includes(key)))) return refuse('invalid_argument');
    let key;
    if (params._meta && Object.hasOwn(params._meta, 'idempotency_key')) {
      try { key = validateIdempotencyKey(params._meta.idempotency_key); }
      catch { return refuse('invalid_idempotency_key'); }
      if (name === PIPELINE_TOOL.name) return refuse('duplicate_idempotency_key');
      if (compact ? name !== 'run_api' : !OPERATION_CATALOG.find(name)) return refuse('invalid_idempotency_key');
    }

    const toolResult = result => jsonRpcResult(id, {
      content: [{ type: 'text', text: JSON.stringify(result, null, 2) }], isError: !result?.ok,
    });
    if (name === PIPELINE_TOOL.name) {
      if (outerFlags.badCreditArguments?.has(args)) return refuse('invalid_credit_limit');
      if (!checkCompactArgs(args, PIPELINE_TOOL.inputSchema.required, {
        request_json: stringArg, idempotency_key: stringArg,
        max_credits: value => Number.isSafeInteger(value) && value >= 0 && !Object.is(value, -0),
      })) return refuse('invalid_argument');
      if (isAborted?.()) return null;
      return toolResult(await client.runPipeline(args));
    }
    let flags = outerFlags, effective = msg, record;
    if (compact && name === 'discover_apis') {
      if (!checkCompactArgs(args, ['query'], { query: value => stringArg(value) && value.length <= 256 })) {
        return refuse('invalid_argument');
      }
      const result = discoverApis(view, args.query, budget);
      return result.ok ? toolResult(result) : refuse(result.code);
    }
    if (compact && name === 'whoami' && Object.keys(args).length) return refuse('invalid_argument');
    if (compact && name === 'run_api') {
      if (!checkCompactArgs(args, ['operation', 'request_json'], {
        operation: value => stringArg(value) && value.length >= 1 && value.length <= 128,
        request_json: stringArg,
      })) return refuse('invalid_argument');
      const resolved = view.resolveOperation(args.operation);
      if (resolved.code) return refuse(resolved.code);
      record = resolved.operation;
      name = record.operation;
      let nested;
      try { nested = readNestedJson(args.request_json); }
      catch { return refuse('invalid_json'); }
      if (nested.flags.badOverflow) return refuse(OVERFLOW_MESSAGE);
      const translated = prepareApiCall(view, record, nested.value);
      if (translated.code) return refuse(translated.code);
      if (Object.hasOwn(nested.value, 'idempotency_key')) {
        let inner;
        try { inner = validateIdempotencyKey(nested.value.idempotency_key); }
        catch { return refuse('invalid_idempotency_key'); }
        if (key !== undefined && key !== inner) return refuse('idempotency_key_conflict');
        key = inner;
      }
      args = translated.args;
      flags = nested.flags;
      effective = { ...msg, params: { ...params, name, arguments: args } };
    } else if (compact && name === 'verify_receipt_offline') {
      if (!checkCompactArgs(args, ['proof_json'], { proof_json: stringArg })) return refuse('invalid_argument');
      let proof;
      try { proof = readNestedJson(args.proof_json); }
      catch { return refuse('invalid_json'); }
      args = proof.value;
      if (!isPlainObject(args.receipt) || !isPlainObject(args.keys_document) || Object.hasOwn(args, 'fetch_keys')) {
        return refuse('invalid_argument');
      }
      flags = proof.flags;
      effective = { ...msg, params: { ...params, arguments: args } };
    }
    if (view.suite && name === 'list_apis' && Object.hasOwn(args, 'operation')) {
      if (typeof args.operation !== 'string') return refuse('invalid_argument');
      const resolved = view.resolveOperation(args.operation);
      if (resolved.code) return refuse(resolved.code);
    }
    try {
      const invalid = validateResolvedToolCall(id, { name, args, flags, message: effective });
      if (invalid) return invalid;
      if (isAborted?.()) return null;
      let accounting = { credits_accounted: 0 };
      const result = await dispatchTool(client, name, args, {
        requestText: flags.requestTexts?.get(args.expected_document),
        receiptText: flags.receiptTexts?.get(args.receipt),
        artifactText: flags.artifactTexts?.get(args.artifacts),
        idempotencyKey: key, view,
        accountSubmission: record ? value => { accounting = value; } : undefined,
      });
      if (result?.code === 'suite_violation') return refuse('suite_violation');
      if (record || (compact && name === 'whoami')) {
        const snapshot = budget ? budgetStateSnapshot(budget) : null;
        return toolResult({
          ok: Boolean(result?.ok), operation: name, data: result, ...accounting,
          credits_remaining: snapshot?.remaining ?? null,
          ...(record ? { credits: record.credits } : { account_signed: false, budget: snapshot }),
        });
      }
      return toolResult(result);
    } catch (error) {
      if (error?.message === 'idempotency_key_conflict') return refuse(error.message);
      return toolResult({ ok: false, code: 'tool_error', error: key !== undefined || compact
        ? 'Tool execution failed.' : error?.message || 'Tool execution failed.' });
    }
  }

  async function handleMessage(msg, evidence = {}) {
    const { isAborted } = evidence;
    if (isAborted?.()) return null;
    if (Array.isArray(msg)) {
      if (msg.length === 0) {
        return jsonRpcError(null, -32600, 'Invalid Request: empty JSON-RPC batch.');
      }
      if (msg.length > MAX_BATCH_SIZE) {
        return jsonRpcError(null, -32600, `Invalid Request: batch exceeds ${MAX_BATCH_SIZE} items.`);
      }
      const responses = [];
      for (let i = 0; i < msg.length; i++) {
        // Re-check output closure BEFORE every batch item so a disconnect while
        // item i awaits I/O never dispatches state-changing item i+1.
        if (isAborted?.()) return null;
        const res = await handleSingleMessage(msg[i], flagsFor(evidence, i), isAborted);
        if (isAborted?.()) return null;
        if (res !== null) responses.push(res);
      }
      return responses.length > 0 ? responses : null;
    }
    return handleSingleMessage(msg, flagsFor(evidence, null), isAborted);
  }

  function runStdio({ input = process.stdin, output = process.stdout, error = process.stderr, verbose = false } = {}) {
    return new Promise((resolve) => {
      let buffer = Buffer.alloc(0);
      let oversized = false;
      // Preserve strict message arrival order so initialize -> notifications/initialized -> tools/call
      // pipelined on stdin never race out of order.
      let queue = Promise.resolve();
      let inputClosed = false;
      let resolved = false;

      const detachInput = () => {
        input.off?.('data', onData);
        input.off?.('end', onEnd);
        input.off?.('error', onInputError);
      };

      const finish = () => {
        if (resolved) return;
        resolved = true;
        detachInput();
        Promise.all([outGuard.drainAndDetach(), errGuard.drainAndDetach()]).then(() => {
          resolve({ initialized: lifecycle !== 'uninitialized', lifecycle });
        });
      };

      const maybeResolve = () => {
        if (inputClosed || outGuard.closed) {
          queue.then(finish, finish);
        }
      };

      const stopOnOutputClosed = () => {
        detachInput();
        input.pause?.();
        maybeResolve();
      };

      const outGuard = createStreamGuard(output, { onClosed: stopOnOutputClosed });
      const errGuard = createStreamGuard(error);
      const isOutputClosed = () => outGuard.closed;

      if (verbose) {
        errGuard.write(`[${SERVER_NAME} ${PACKAGE_VERSION}] ready on stdio (${client.apiBase})\n`);
      }

      const writeResponse = (payload) => {
        if (!payload || isOutputClosed()) {
          if (outGuard.closed) stopOnOutputClosed();
          return;
        }
        outGuard.write(JSON.stringify(payload) + '\n');
      };

      const processLine = (lineBuf) => {
        if (isOutputClosed()) {
          if (outGuard.closed) stopOnOutputClosed();
          return;
        }
        const trimmed = lineBuf.toString('utf8').trim();
        if (!trimmed) return;
        let parsed, evidence;
        try {
          ({ value: parsed, evidence } = parseWithEvidence(trimmed, { envelope: true }));
        } catch {
          writeResponse(jsonRpcError(null, -32700, 'Parse error'));
          return;
        }
        queue = queue.then(async () => {
          if (isOutputClosed()) {
            stopOnOutputClosed();
            return;
          }
          try {
            const response = await handleMessage(parsed, { ...evidence, isAborted: isOutputClosed });
            if (response && !isOutputClosed()) writeResponse(response);
          } catch {
            const id = isPlainObject(parsed) && Object.hasOwn(parsed, 'id') &&
              !evidence.badIdItems.has(null) && isValidRequestId(parsed.id)
              ? parsed.id
              : null;
            if ((!isPlainObject(parsed) || Object.hasOwn(parsed, 'id')) && !isOutputClosed()) {
              writeResponse(jsonRpcError(id, -32603, 'Internal error'));
            }
          }
        });
      };

      const onData = (chunk) => {
        if (isOutputClosed()) {
          stopOnOutputClosed();
          return;
        }
        const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        let offset = 0;
        while (offset < bytes.length) {
          if (isOutputClosed()) return;
          const nl = bytes.indexOf(0x0a, offset);
          if (nl === -1) {
            const slice = bytes.subarray(offset);
            if (!oversized) {
              if (buffer.length + slice.length > MAX_LINE_BYTES) {
                oversized = true;
                buffer = Buffer.alloc(0);
              } else {
                buffer = buffer.length ? Buffer.concat([buffer, slice]) : Buffer.from(slice);
              }
            }
            break;
          }
          const part = bytes.subarray(offset, nl);
          offset = nl + 1;
          if (oversized) {
            oversized = false;
            buffer = Buffer.alloc(0);
            writeResponse(jsonRpcError(null, -32600, `Message exceeds ${MAX_LINE_BYTES} byte limit.`));
            continue;
          }
          if (buffer.length + part.length > MAX_LINE_BYTES) {
            buffer = Buffer.alloc(0);
            writeResponse(jsonRpcError(null, -32600, `Message exceeds ${MAX_LINE_BYTES} byte limit.`));
            continue;
          }
          const line = buffer.length ? Buffer.concat([buffer, part]) : part;
          buffer = Buffer.alloc(0);
          processLine(line);
        }
      };

      const onEnd = () => {
        if (!isOutputClosed()) {
          if (oversized) {
            writeResponse(jsonRpcError(null, -32600, `Message exceeds ${MAX_LINE_BYTES} byte limit.`));
          } else if (buffer.length > 0) {
            processLine(buffer);
            buffer = Buffer.alloc(0);
          }
        }
        inputClosed = true;
        maybeResolve();
      };

      const onInputError = () => {
        inputClosed = true;
        maybeResolve();
      };

      if (outGuard.closed) {
        stopOnOutputClosed();
        return;
      }

      input.on('data', onData);
      input.on('end', onEnd);
      input.on('error', onInputError);
    });
  }

  return Object.freeze({ handleMessage, runStdio, client });
}
