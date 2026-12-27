// Zero-dependency Model Context Protocol (MCP) stdio JSON-RPC 2.0 server for @presencis/mcp.
// Supports protocol versions 2025-03-26 (including JSON-RPC batches) and 2024-11-05 over
// newline-delimited JSON on stdin/stdout.

import {
  ATTESTATION_EXACT_INT_FIELDS,
  ATTESTATION_EXACT_INT_OBJECTS,
  COMMERCE_EXACT_INT_FIELDS,
  COMPUTE_OPERATIONS,
  CUSTODY_EXACT_INT_FIELDS,
  LEDGER_INTEGER_POLICIES,
  PRIVACY_EXACT_INT_FIELDS,
  PresencisApiClient,
  bindingArgumentRefusal,
  documentIntegerRefusal,
  exactIntegerRefusal,
  readExpectedDocument,
} from './client.mjs';
import { createStreamGuard } from './stream-guard.mjs';
import { PROMPTS, RESOURCES, TOOLS, dispatchTool, getPrompt, hasTool, readResource } from './tools.mjs';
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

const COMPUTE_BY_TOOL = new Map(COMPUTE_OPERATIONS.map((operation) => [operation.tool, operation]));
// The compute tools whose exact-integer policy covers a member called field inside an object called parent, or a value
// held directly by an array called array.
const computeToolsCovering = (field, parent, array) => COMPUTE_OPERATIONS
  .filter(({ exactIntFields, exactIntObjects, exactIntArrays }) => exactIntFields.has(field) ||
    exactIntObjects.has(parent) || exactIntArrays.has(array))
  .map(({ tool }) => tool);
// The compute tools that take only exact integers, of either sign, for the numbers inside an object called parent.
const computeToolsCoveringSigned = (parent) => COMPUTE_OPERATIONS
  .filter(({ exactSignedIntOrBoolObjects }) => exactSignedIntOrBoolObjects.has(parent))
  .map(({ tool }) => tool);
// The compute tools that take only exact integers, of either sign, for every number in the document.
const EXACT_NUMBER_TOOLS = COMPUTE_OPERATIONS.filter(({ exactNumbers }) => exactNumbers).map(({ tool }) => tool);
// The tools that move, reserve, or judge an amount of money, where every *_minor_units member is an exact non-negative
// integer. In any other tool a member may bear such a name and mean something else: an attribute of a replayed decision can be
// a change of a balance, and that can be negative.
const MONETARY_TOOLS = new Set([
  'mandate_open', 'mandate_reserve', 'mandate_settle',
  ...[...LEDGER_INTEGER_POLICIES].filter(([, { monetary }]) => monetary).map(([tool]) => tool),
  ...COMPUTE_OPERATIONS.filter(({ monetary }) => monetary).map(({ tool }) => tool),
]);

function jsonRpcResult(id, result) {
  return { jsonrpc: '2.0', id, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: '2.0', id, error: { code, message } };
}

function isValidRequestId(id) {
  return typeof id === 'string' || (typeof id === 'number' && Number.isSafeInteger(id));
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

export function createMcpServer({ client = new PresencisApiClient() } = {}) {
  // Lifecycle: 'uninitialized' -> 'initializing' (after initialize) -> 'ready' (after notifications/initialized)
  let lifecycle = 'uninitialized';

  async function handleSingleMessage(msg, {
    badId = false,
    badMonetary = false,
    badPrivacyInt = false,
    badCommerceInt = false,
    badCustodyInt = false,
    badAttestationInt = false,
    badComputeInt = false,
    badOverflow = false,
    requestTexts = null,
  } = {}) {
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

    if (badId || !isValidRequestId(id)) {
      return jsonRpcError(null, -32600, 'Invalid Request id: must be a string or exact safe integer.');
    }

    if (badMonetary && method === 'tools/call' && MONETARY_TOOLS.has(params?.name)) {
      return jsonRpcError(id, -32602, 'Invalid params: monetary *_minor_units fields must be exact non-negative safe integers.');
    }

    if (badOverflow) {
      return jsonRpcError(id, -32602, 'Invalid params: numeric value overflows finite IEEE-754 range.');
    }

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
      return jsonRpcResult(id, {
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
        instructions:
          'Presencis Verification & Compute API MCP server. Public sandbox tools (verify_bom, attest_compute, verify_tfpak, sign_release, verify_causal, verify_attestation, scrub_pii, disperse_erasure, reconstruct_erasure, resolve_residency, export_siem, resolve_kyb, screen_polypharmacy, triage_clinical, propagate_reg_impact, report_fairness, compare_vendor_matrix, compile_knowledge_pack, review_ai_proposal, route_duty_escalation, assess_ehds_access, check_life_safety_redirect, screen_model_admission, audit_pqc_cbom, analyze_graph_phi, evaluate_decision_gate, audit_spreadsheet, quarantine_document, check_payee_shield, check_sovereignty_dial, audit_commerce_margin, check_decimal_migration, check_agent_shield, plan_causal_undo, arbitrate_decision, plan_token_diet, verify_licence, replay_policy, audit_wasm_bounds, check_command_grammar, audit_model_header, guard_wire_frame, gate_dicom_phi, verify_tpm_quote, gate_fhir_bundle, grade_sbom_cra, audit_proof_axioms, resolve_control_evidence, screen_procurement_awards, monitor_optimality_drift, reconcile_shadow_ai, assemble_board_pack) work without a key; Tier-1 EU ledger tools (ratchet_*, mandate_*, provenance_*, privacy_*, procurement_*, policy_*, vcg_clear / spatial_tax_calculate / commerce_tape, custody_*) read PRESENCIS_API_KEY from the server environment. whoami reports the workspace, plan, API scopes, and quota behind that key without using verification units. On ledger tools, ok means the call succeeded and its receipt verified; read risk_decision, compliant, or quorum_reached on the receipt for the outcome. On the compute tools (scrub_pii through assemble_board_pack), ok also means that anything returned beside the receipt matched its signed digest; read verdict, overall_verdict, or the findings on the receipt for the outcome. The screen_polypharmacy, triage_clinical, review_ai_proposal, route_duty_escalation, assess_ehds_access, check_life_safety_redirect, gate_fhir_bundle, and gate_dicom_phi results are decision support, never a substitute for a clinician: none of them writes to a record, sends a message, places a call, or grants a permit, and a text that check_life_safety_redirect does not match has not been found safe. The evaluate_decision_gate, audit_spreadsheet, quarantine_document, check_payee_shield, check_sovereignty_dial, audit_commerce_margin, check_decimal_migration, check_agent_shield, plan_causal_undo, arbitrate_decision, plan_token_diet, verify_licence, replay_policy, audit_wasm_bounds, check_command_grammar, audit_model_header, guard_wire_frame, verify_tpm_quote, grade_sbom_cra, audit_proof_axioms, resolve_control_evidence, screen_procurement_awards, monitor_optimality_drift, reconcile_shadow_ai, and assemble_board_pack results judge only what the caller submitted: none of them opens a file, runs a macro, a command, or a module, calls a model, asks a bank, moves money, forwards a frame, reverts a change, promotes a rule, or enforces its own verdict. Every signed receipt is checked locally for RFC 8785 JCS SHA-256 and verified offline for Ed25519 + ML-DSA-65 signatures inside the pinned 128 KB WebAssembly verifier.',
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
        return jsonRpcResult(id, { tools: TOOLS });
      }

      case 'tools/call': {
        if (!isPlainObject(params) || typeof params.name !== 'string') {
          return jsonRpcError(id, -32602, 'Invalid params: tool name is required.');
        }
        if (!hasTool(params.name)) {
          return jsonRpcError(id, -32602, `Unknown tool: ${params.name}`);
        }
        if (params.arguments !== undefined && !isPlainObject(params.arguments)) {
          return jsonRpcError(id, -32602, 'Invalid params: arguments must be an object.');
        }
        if (badPrivacyInt && params.name === 'privacy_charge') {
          return jsonRpcError(id, -32602, 'Invalid params: privacy charge integer fields (sensitivity, sigma_num, sigma_den, steps) must be exact non-negative safe integers.');
        }
        if (badCommerceInt && (params.name === 'vcg_clear' || params.name === 'spatial_tax_calculate')) {
          return jsonRpcError(id, -32602, 'Invalid params: commerce integer fields (capacity, demand, rate_bps) must be exact non-negative safe integers.');
        }
        if (badCustodyInt && params.name === 'custody_open_ceremony') {
          return jsonRpcError(id, -32602, 'Invalid params: custody ceremony threshold must be an exact non-negative safe integer.');
        }
        if (badAttestationInt && params.name === 'verify_attestation') {
          return jsonRpcError(id, -32602, 'Invalid params: attestation integer fields (max_age_seconds, tcb_version and min_tcb_version components) must be exact non-negative safe integers.');
        }
        if (badComputeInt && badComputeInt.has(params.name)) {
          return jsonRpcError(id, -32602, `Invalid params: ${exactIntegerRefusal(COMPUTE_BY_TOOL.get(params.name))}`);
        }
        try {
          // The flags above are for numbers, judged by their raw text. This reads the parsed document for whatever else stands
          // where only an exact integer may, and for anything but an object where a policy names an object of them. The request
          // id is not part of it.
          const inexact = documentIntegerRefusal(params.name, params.arguments?.document);
          if (inexact !== null) return jsonRpcError(id, -32602, `Invalid params: ${inexact}`);
          // The request that a saved receipt should answer belongs to another operation than this tool, so its numbers are read
          // from its own text under the policy of that operation, exactly as the CLI reads --request-file.
          const { expected_operation: operation, expected_document: document, receipt } = params.arguments ?? {};
          const requestText = params.name === 'verify_receipt_offline' ? requestTexts?.get(document) : undefined;
          const requestError = requestText === undefined ? null : readExpectedDocument(requestText, operation, receipt).error;
          const result = requestError === null
            ? await dispatchTool(client, params.name, params.arguments ?? {})
            : bindingArgumentRefusal(requestError);
          return jsonRpcResult(id, {
            content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
            isError: !result?.ok,
          });
        } catch (err) {
          return jsonRpcResult(id, {
            content: [{
              type: 'text',
              text: JSON.stringify({ ok: false, code: 'tool_error', error: err?.message || 'Tool execution failed.' }, null, 2),
            }],
            isError: true,
          });
        }
      }

      case 'resources/list': {
        const errMsg = validateListParams();
        if (errMsg) return jsonRpcError(id, -32602, errMsg);
        return jsonRpcResult(id, { resources: RESOURCES });
      }

      case 'resources/read': {
        if (!isPlainObject(params) || typeof params.uri !== 'string' || !params.uri) {
          return jsonRpcError(id, -32602, 'Invalid params: resource uri is required.');
        }
        const res = await readResource(client, params.uri);
        if (!res.ok) return jsonRpcError(id, res.code ?? -32002, res.message);
        return jsonRpcResult(id, { contents: res.contents });
      }

      case 'prompts/list': {
        const errMsg = validateListParams();
        if (errMsg) return jsonRpcError(id, -32602, errMsg);
        return jsonRpcResult(id, { prompts: PROMPTS });
      }

      case 'prompts/get': {
        if (!isPlainObject(params) || typeof params.name !== 'string' || !params.name) {
          return jsonRpcError(id, -32602, 'Invalid params: prompt name is required.');
        }
        const res = getPrompt(params.name, params.arguments);
        if (!res.ok) return jsonRpcError(id, res.code ?? -32602, res.message);
        return jsonRpcResult(id, { description: res.description, messages: res.messages });
      }

      default:
        return jsonRpcError(id, -32601, `Method not found: ${method}`);
    }
  }

  async function handleMessage(
    msg,
    {
      badIdItems = null,
      badMonetaryItems = null,
      badPrivacyIntItems = null,
      badCommerceIntItems = null,
      badCustodyIntItems = null,
      badAttestationIntItems = null,
      badComputeIntItems = null,
      badOverflowItems = null,
      requestTexts = null,
      isAborted = null,
    } = {},
  ) {
    // Batch items are keyed by index; a single request is keyed by null.
    const flagsFor = (key) => ({
      badId: Boolean(badIdItems?.has(key)),
      badMonetary: Boolean(badMonetaryItems?.has(key)),
      badPrivacyInt: Boolean(badPrivacyIntItems?.has(key)),
      badCommerceInt: Boolean(badCommerceIntItems?.has(key)),
      badCustodyInt: Boolean(badCustodyIntItems?.has(key)),
      badAttestationInt: Boolean(badAttestationIntItems?.has(key)),
      // The set of compute tools this item is inexact for, not a plain flag.
      badComputeInt: badComputeIntItems?.get(key) ?? false,
      badOverflow: Boolean(badOverflowItems?.has(key)),
      requestTexts,
    });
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
        const res = await handleSingleMessage(msg[i], flagsFor(i));
        if (isAborted?.()) return null;
        if (res !== null) responses.push(res);
      }
      return responses.length > 0 ? responses : null;
    }
    return handleSingleMessage(msg, flagsFor(null));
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
        const badIdItems = new Set();
        const badMonetaryItems = new Set();
        const badPrivacyIntItems = new Set();
        const badCommerceIntItems = new Set();
        const badCustodyIntItems = new Set();
        const badAttestationIntItems = new Set();
        const badComputeIntItems = new Map();
        const badOverflowItems = new Set();
        // The raw text of every expected_document, by the object read from it. No other member can pass for one that way.
        const requestTexts = new Map();
        const flagInexactFor = (rootIndex, tools) => {
          for (const tool of tools) {
            if (!badComputeIntItems.has(rootIndex)) badComputeIntItems.set(rootIndex, new Set());
            badComputeIntItems.get(rootIndex).add(tool);
          }
        };
        let parsed;
        try {
          parsed = parseJsonStrict(trimmed, {
            allowOverflow: true,
            onMember({ field, value, start, end }) {
              if (field === 'expected_document') requestTexts.set(value, trimmed.slice(start, end));
            },
            // An exact-integer array holds nothing but numbers, and onNumber checks those. Anything else in one is refused.
            onArrayItem({ rootIndex, array }) {
              flagInexactFor(rootIndex, computeToolsCovering(null, null, array));
            },
            onNumber({ depth, rootIndex, field, parent, array, rawToken, value }) {
              // Top-level object request has rootIndex === null & id at depth === 1;
              // batch element request has rootIndex === i & id at depth === 2.
              const isRequestIdField = field === 'id' &&
                ((rootIndex === null && depth === 1) || (rootIndex !== null && depth === 2));
              if (isRequestIdField && (!Number.isFinite(value) || !isExactSafeIntegerToken(rawToken, value))) {
                badIdItems.add(rootIndex);
              } else {
                // Takes effect on the monetary tools alone. Every other rule still applies to the member.
                if (field?.endsWith('_minor_units') && (!Number.isFinite(value) || !isExactNonNegSafeIntegerToken(rawToken, value))) {
                  badMonetaryItems.add(rootIndex);
                }
                // Overflow is refused for every tool, whatever the member is called.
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
            const response = await handleMessage(parsed, {
              badIdItems,
              badMonetaryItems,
              badPrivacyIntItems,
              badCommerceIntItems,
              badCustodyIntItems,
              badAttestationIntItems,
              badComputeIntItems,
              badOverflowItems,
              requestTexts,
              isAborted: isOutputClosed,
            });
            if (response && !isOutputClosed()) writeResponse(response);
          } catch {
            const id = isPlainObject(parsed) && Object.hasOwn(parsed, 'id') &&
              !badIdItems.has(null) && isValidRequestId(parsed.id)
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
