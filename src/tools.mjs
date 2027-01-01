// MCP tool, resource, and prompt definitions and dispatchers for @presencis/mcp.

import { DOMAIN_COMPUTE_OPERATIONS, DOMAIN_OPERATIONS,
  DOMAIN_TAPE_LEDGERS } from './domains/index.mjs';
import { embedSchema, immutableJson } from './domains/registry.mjs';
import {
  COMPUTE_API_SLUGS, LIVE_APIS, OPERATION_CATALOG, SCHEMA_SLUGS, bindingArgumentRefusal, deriveClientView, getClientAgentOptions,
  readExpectedDocument, savedReceiptNumberRefusal, savedRequestBinding,
} from './client.mjs';
import { COMPUTE_DOCUMENT_SCHEMAS } from './compute-schemas.mjs';
import {
  MAX_MCP_OFFLINE_TFPAK_BYTES,
  SIDE_ARTIFACTS,
  computeProvenanceLeafHash,
  decodeStrictBase64,
  isPlainObject,
  verifyApiReceipt,
  verifyApiTape,
  verifyProvenanceProofReceipt,
  verifyRfc6962AuditPath,
  verifySavedArtifacts,
  verifySequentialTape,
  verifyTfpakOffline,
} from './verifier.mjs';

// Identifier contract shared by the ledger path segments and the documents that open a ledger.
const STRICT_ID_SCHEMA = Object.freeze({ type: 'string', pattern: '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' });

function ledgerWriteSchema(idField, documentDescription) {
  return {
    type: 'object',
    properties: {
      [idField]: STRICT_ID_SCHEMA,
      document: { type: 'object', description: documentDescription },
    },
    required: [idField, 'document'],
    additionalProperties: false,
  };
}

function ledgerTapeSchema(idField) {
  return {
    type: 'object',
    properties: {
      [idField]: STRICT_ID_SCHEMA,
      after: { type: 'integer', minimum: 0, default: 0 },
      expected_prev_sha256: { type: ['string', 'null'], pattern: '^[0-9a-f]{64}$' },
      genesis_anchored: { type: 'boolean' },
    },
    required: [idField],
    additionalProperties: false,
  };
}

// A stateless compute tool: one request document in, one dual-signed receipt out. The commerce and agent tools publish the
// whole contract of that document, member by member. The text describes it for a reader.
function computeTool(name, description, documentDescription, domainSchema) {
  const schema = domainSchema ? embedSchema(domainSchema, '/properties/document') :
    COMPUTE_DOCUMENT_SCHEMAS[name] ?? { type: 'object' };
  return {
    name,
    description: `${description} Public sandbox or PRESENCIS_API_KEY. Receipt verified offline in WASM.`,
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: { document: { ...schema, description: documentDescription } },
      required: ['document'],
      additionalProperties: false,
    },
  };
}

const domainTapeFields = Object.freeze(Object.fromEntries(DOMAIN_TAPE_LEDGERS.map(plugin => [plugin.idField, STRICT_ID_SCHEMA])));
const domainArtifactFields = Object.fromEntries(DOMAIN_COMPUTE_OPERATIONS.flatMap(op =>
  (op.verifier.artifacts ?? []).flatMap(rule => Object.entries(rule.fields).map(([field, schema]) => [
    field, embedSchema(schema, `/properties/artifacts/properties/${field}`),
  ]))));

function domainLedgerTool(op) {
  const write = op.location !== undefined;
  const member = op.location !== 'root';
  const tape = op.action === 'tape';
  const inputSchema = tape ? ledgerTapeSchema(op.idField) : {
    type: 'object',
    properties: {
      ...(member && { [op.idField]: STRICT_ID_SCHEMA }),
      ...(write && { document: { ...embedSchema(op.documentSchema, '/properties/document'), description: op.documentDescription } }),
    },
    required: [...(member ? [op.idField] : []), ...(write ? ['document'] : [])],
    additionalProperties: false,
  };
  return { name: op.tool, description: `${op.toolDescription} Requires Licensed Tier-1 PRESENCIS_API_KEY.`,
    annotations: { readOnlyHint: !write, destructiveHint: false, idempotentHint: true, openWorldHint: true }, inputSchema };
}

export const DOMAIN_TOOLS = immutableJson(DOMAIN_OPERATIONS.map(op => op.idField ? domainLedgerTool(op) :
  computeTool(op.tool, op.toolDescription, op.documentDescription, op.documentSchema)));
export const CORE_TOOLS = immutableJson([
  {
    name: 'list_apis',
    description: 'List all live Presencis Verification & Compute APIs, endpoints, authentication tiers, offline verification tools, and discovery URLs without making a network request.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'api_health',
    description: 'Check api.presencis.dev service health, Ed25519 + ML-DSA-65 signing status, published verification keys, and confirm the remote WASM digest matches the locally pinned 128 KB presencis-verify.wasm binary.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'whoami',
    description: 'Report which workspace the configured PRESENCIS_API_KEY belongs to via GET /v1/whoami: tenant_id, workspace alias and display name, key label and prefix, tier, plan, allowed_apis, expiry, daily and monthly quota with usage, and prepaid unit balance. Works with any evaluation or Licensed Tier-1 key and uses no verification units. Takes no arguments: the key is read from the server environment and never returned. The answer is unsigned account metadata, not a receipt.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'verify_bom',
    description: 'Validate an AI-BOM, CBOM, VSBOM, BOM Composition, Living VSBOM, CycloneDX 1.4-1.6, or SPDX 2.2-2.3 JSON document via POST /v1/verify/bom (public sandbox or PRESENCIS_API_KEY). Supply either document (JSON object) or raw_json (exact UTF-8 JSON text when preserving exact CycloneDX/SPDX file bytes for Merkle root binding). Checks RFC 8785 JCS SHA-256 locally and verifies Ed25519 + ML-DSA-65 signatures offline in the pinned 128 KB WASM core.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        document: {
          type: 'object',
          description: 'JSON BOM or Presencis schema document (max 512 KiB). Mutually exclusive with raw_json.',
        },
        raw_json: {
          type: 'string',
          description: 'Exact raw UTF-8 JSON text of a BOM file (max 512 KiB) to preserve original bytes for CycloneDX/SPDX inventory Merkle roots. Mutually exclusive with document.',
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'attest_compute',
    description: 'Check declared LIP-COMPUTE 1.0 energy counters in microjoules, metering class, memory transfer ratios, and parity fields via POST /v1/compute/attest (public sandbox or PRESENCIS_API_KEY). Checks JCS SHA-256 locally and verifies Ed25519 + ML-DSA-65 signatures offline in the pinned 128 KB WASM core.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        document: {
          type: 'object',
          description: 'presencis-lip-compute-v1 JSON payload (max 512 KiB).',
        },
      },
      required: ['document'],
      additionalProperties: false,
    },
  },
  {
    name: 'verify_tfpak',
    description: 'Verify a base64-encoded TFPAK001 signed pack against supplied publisher pins via POST /v1/verify/tfpak (max 4 MiB JSON envelope; public sandbox or PRESENCIS_API_KEY). Checks JCS SHA-256 locally and verifies Ed25519 + ML-DSA-65 receipt signatures in WASM for both 200 acceptances and signed 422 pack refusals.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        pack_base64: { type: 'string', description: 'Strict canonical base64 encoding of the TFPAK001 binary pack.' },
        pins: { type: 'object', description: 'Publisher Ed25519 + ML-DSA-65 public key pins object.' },
        require_human_crafted: { type: 'boolean', default: true, description: 'Require human-crafted custody declaration (default: true).' },
      },
      required: ['pack_base64', 'pins'],
      additionalProperties: false,
    },
  },
  {
    name: 'ratchet_append',
    description: 'Append the next unexpired Living VSBOM revision (sequence 0 with null parent, or sequence N linked to parent_vsbom_sha256) to the EU-jurisdiction custody ledger via POST /v1/vsbom/ratchet. Requires PRESENCIS_API_KEY in the server environment.',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        document: { type: 'object', description: 'presencis-living-vsbom-v1 JSON document (max 512 KiB).' },
      },
      required: ['document'],
      additionalProperties: false,
    },
  },
  {
    name: 'ratchet_head',
    description: 'Read the latest dual-signed Living VSBOM custody receipt for a release subject from the EU ledger via GET /v1/vsbom/ratchet/{subject}. Requires PRESENCIS_API_KEY in the server environment.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        subject: { type: 'string', minLength: 1, maxLength: 256, description: 'Release subject identifier.' },
      },
      required: ['subject'],
      additionalProperties: false,
    },
  },
  {
    name: 'mandate_open',
    description: 'Open a strictly non-custodial spend mandate with an integer minor-unit cap and zero initial reservation via POST /v1/mandates. Requires PRESENCIS_API_KEY in the server environment.',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        mandate_id: { type: 'string', minLength: 1, maxLength: 256, description: 'Unique mandate identifier.' },
        principal_id_hash: { type: 'string', pattern: '^[0-9a-f]{64}$', description: '64-character lowercase hex SHA-256 hash of the principal identifier.' },
        currency: { type: 'string', minLength: 3, maxLength: 3, description: 'ISO 4217 3-letter currency code (e.g. GBP, EUR, USD).' },
        cap_minor_units: { type: 'integer', minimum: 0, description: 'Maximum cumulative spend ceiling in integer minor units.' },
        non_custodial: { type: 'boolean', const: true, default: true, description: 'Must be true (Presencis never holds funds).' },
      },
      required: ['mandate_id', 'principal_id_hash', 'currency', 'cap_minor_units'],
      additionalProperties: false,
    },
  },
  {
    name: 'mandate_reserve',
    description: 'Atomically reserve the worst-case charge on a non-custodial spend mandate before dispatching work (enforces spent + reserved + worst_case <= cap_minor_units) via POST /v1/mandates/{id}/reserve. Requires PRESENCIS_API_KEY. Note: signed presencis-metered-receipt-v1 responses attest aggregate balances and cap invariants and do not echo reservation_id.',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        mandate_id: { type: 'string', minLength: 1, maxLength: 256 },
        reservation_id: { type: 'string', minLength: 1, maxLength: 256 },
        worst_case_minor_units: { type: 'integer', minimum: 0 },
      },
      required: ['mandate_id', 'reservation_id', 'worst_case_minor_units'],
      additionalProperties: false,
    },
  },
  {
    name: 'mandate_settle',
    description: 'Settle an active mandate reservation for the actual minor-unit cost and release unused headroom via POST /v1/mandates/{id}/settle. Requires PRESENCIS_API_KEY. Note: signed presencis-metered-receipt-v1 responses attest aggregate balances and cap invariants and do not echo reservation_id.',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        mandate_id: { type: 'string', minLength: 1, maxLength: 256 },
        reservation_id: { type: 'string', minLength: 1, maxLength: 256 },
        actual_minor_units: { type: 'integer', minimum: 0 },
      },
      required: ['mandate_id', 'reservation_id', 'actual_minor_units'],
      additionalProperties: false,
    },
  },
  {
    name: 'mandate_abort',
    description: 'Abort an unsettled mandate reservation and release the reserved headroom via POST /v1/mandates/{id}/abort. Requires PRESENCIS_API_KEY. Note: signed presencis-metered-receipt-v1 responses attest aggregate balances and state transitions and do not echo reservation_id.',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        mandate_id: { type: 'string', minLength: 1, maxLength: 256 },
        reservation_id: { type: 'string', minLength: 1, maxLength: 256 },
      },
      required: ['mandate_id', 'reservation_id'],
      additionalProperties: false,
    },
  },
  {
    name: 'mandate_refund',
    description: 'Refund a previously settled mandate reservation in full via POST /v1/mandates/{id}/refund. Requires PRESENCIS_API_KEY. Note: signed presencis-metered-receipt-v1 responses attest aggregate balances and state transitions and do not echo reservation_id.',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        mandate_id: { type: 'string', minLength: 1, maxLength: 256 },
        reservation_id: { type: 'string', minLength: 1, maxLength: 256 },
      },
      required: ['mandate_id', 'reservation_id'],
      additionalProperties: false,
    },
  },
  {
    name: 'mandate_tape',
    description: 'Fetch one page (up to 50 chained dual-signed receipts) from GET /v1/mandates/{id}/tape and verify chain_prev_sha256 continuity locally plus Ed25519 + ML-DSA-65 signatures in the pinned 128 KB WASM core. Requires PRESENCIS_API_KEY.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        mandate_id: { type: 'string', minLength: 1, maxLength: 256 },
        after: { type: 'integer', minimum: 0, default: 0, description: 'Pagination cursor (default 0 for genesis).' },
        expected_prev_sha256: { type: ['string', 'null'], pattern: '^[0-9a-f]{64}$', description: 'Optional receipt_sha256 from the final entry of the previous page to anchor multi-page continuity.' },
        genesis_anchored: { type: 'boolean', description: 'Whether expected_prev_sha256 chains back to genesis (after=0).' },
      },
      required: ['mandate_id'],
      additionalProperties: false,
    },
  },
  immutableJson({
    name: 'verify_receipt_offline',
    description: 'Verify a saved Presencis Verification API response completely offline: checks RFC 8785 JCS SHA-256 and key validity windows locally in JS/Node crypto and verifies Ed25519 + FIPS 204 ML-DSA-65 signatures inside the pinned 128 KB WebAssembly core. By default the response must be complete: pass in artifacts everything that was returned beside the receipt, and each member is checked against its signed digest. A receipt whose mandatory artifact is absent is refused with missing_required_artifact, which names it. A receipt that breaks a fixed statement of its kind, such as an AI proposal receipt without authoritative: false or a payee receipt without payment_initiated: false, or whose verdict contradicts its own counts or reasons, is refused with receipt_invariant_violated either way, and one without a well-formed digest of what was issued with it, such as review_envelope_sha256, cbom_sha256 or redacted_payloads_sha256, is refused with invalid_artifact_commitment either way. A commerce or agent receipt whose attestation_tier and production_audit_eligible are missing or contradict each other is refused with receipt_grade_contradiction. Set receipt_only: true to check the receipt alone. A passing result states which was done: verification_scope is complete_response with artifacts_checked: true, or receipt_only with artifacts_checked: false. A receipt alone never shows which request it answers. To check that, pass the API slug in expected_operation and the original request in expected_document: the receipt is then held to its request digest, kind, schema, and every member that the request settles, exactly as a live answer is, and one that disagrees is refused with receipt_binding_mismatch. request_binding_checked is true only when that was done, and false when no request was supplied or the one supplied cannot be used, such as one with a number that would have to be rounded. Zero network egress unless fetch_keys is explicitly set to true.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        receipt: { type: 'object', description: 'Signed receipt object carrying receipt_sha256 and signatures.{ed25519, ml_dsa_65}.' },
        keys_document: { type: 'object', description: 'Published /.well-known/presencis-verify-keys.json document (required for zero-network verification).' },
        expected_key_id: { type: ['string', 'null'], pattern: '^[0-9a-f]{64}$', description: 'Outer envelope key_id (required when key_id_policy is "envelope").' },
        key_id_policy: { type: 'string', enum: ['body', 'envelope', 'body_or_legacy'], default: 'body' },
        event_receipt: { type: 'object', description: 'Optional provenance_event receipt to verify canonical RFC 6962 leaf digest and binding when receipt is a provenance_inclusion_proof.' },
        artifacts: {
          type: 'object',
          description: 'Every member returned beside a compute receipt, under its original name. Required for receipts that commit to one, unless receipt_only is true. Omit for receipts with nothing beside them.',
          properties: {
            redacted_text: { type: 'string' },
            redacted_dicom_tags: { type: 'object' },
            rehydration_map: { type: 'object' },
            shards: { type: 'array', items: { type: 'object' } },
            payload_b64: { type: 'string' },
            export_payload: { description: 'A list for ocsf, an object for sarif, or text for cef.' },
            blind_mapping: { type: 'array', items: { type: 'object' } },
            pack: { type: 'object' },
            review_envelope: { type: 'object' },
            cbom: { type: 'object' },
            redacted_payloads: { type: 'array', items: { type: 'object' } },
          },
          additionalProperties: false,
        },
        expected_operation: {
          type: 'string',
          enum: [...COMPUTE_API_SLUGS],
          description: 'API slug of the stateless compute call that the receipt should answer, such as commerce_margin. Supply it together with expected_document.',
        },
        expected_document: {
          type: 'object',
          description: 'The original request document of that call, with every member as it was sent. Supply it together with expected_operation to check that the receipt answers this request. Without both, request_binding_checked is false.',
        },
        receipt_only: { type: 'boolean', default: false, description: 'Explicit opt-in to check the receipt alone. The result reports verification_scope: receipt_only and lists the artifacts that were not there to check. Cannot be combined with artifacts.' },
        fetch_keys: { type: 'boolean', default: false, description: 'Explicit opt-in to fetch /.well-known/presencis-verify-keys.json when keys_document is omitted.' },
      },
      required: ['receipt'],
      additionalProperties: false,
    },
  }),
  {
    name: 'verify_tape_offline',
    description: 'Verify a saved spend-mandate, provenance, privacy-budget, procurement, policy-baseline, commerce-clearing, or custody-ceremony audit tape page (up to 50 receipts) completely offline: checks RFC 8785 JCS SHA-256, monotonic sequence and chain_prev_sha256 continuity, provenance canonical leaf digests, creation-first receipt order, single-ledger identity, and every Ed25519 + ML-DSA-65 signature in the pinned 128 KB WebAssembly core. Supply exactly one of mandate_id (+ key_ids), chain_id, budget_id, ledger_id, baseline_id, clearing_id, or ceremony_id. Supply expected_head (the trusted head receipt) to assert complete_ledger against a trusted terminal checkpoint; otherwise reports page/prefix continuity only. Zero network egress unless fetch_keys is explicitly set to true.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        ledger_type: {
          type: 'string',
          enum: ['mandates', 'provenance', 'privacy', 'procurement', 'policy_drift', 'vcg_tax', 'threshold_custody'],
          description: 'Optional explicit ledger type (inferred from the supplied ledger identifier when omitted).',
        },
        mandate_id: { type: 'string', minLength: 1, maxLength: 256 },
        chain_id: { type: 'string', minLength: 1, maxLength: 128 },
        budget_id: { type: 'string', minLength: 1, maxLength: 128 },
        ledger_id: { type: 'string', minLength: 1, maxLength: 128, description: 'Procurement screening ledger.' },
        baseline_id: { type: 'string', minLength: 1, maxLength: 128, description: 'Policy baseline and its drift checks.' },
        clearing_id: { type: 'string', minLength: 1, maxLength: 128, description: 'Commerce clearing ledger (auction and tax receipts in one sequence).' },
        ceremony_id: { type: 'string', minLength: 1, maxLength: 128, description: 'Custody approval ceremony.' },
        tape: { type: 'array', items: { type: 'object' }, maxItems: 50 },
        key_ids: { type: 'array', items: { type: 'string' }, maxItems: 50, description: 'Required for mandates tapes; omitted for every other ledger type.' },
        keys_document: { type: 'object', description: 'Published /.well-known/presencis-verify-keys.json document (required for zero-network verification).' },
        after: { type: 'integer', minimum: 0, default: 0 },
        expected_prev_sha256: { type: ['string', 'null'], pattern: '^[0-9a-f]{64}$' },
        expected_tenant_id: { type: 'string', minLength: 1, description: 'Optional expected tenant_id verified against every sequential tape entry and required when matching an empty continuation against expected_head (not supported for mandates).' },
        genesis_anchored: { type: 'boolean' },
        expected_head: {
          type: 'object',
          description: 'Optional trusted terminal checkpoint receipt ({ kind, tenant_id, seq, receipt_sha256 } plus the same single ledger identifier as the tape) required to certify complete_ledger (not supported for mandates).',
          properties: {
            kind: { type: 'string', minLength: 1 },
            tenant_id: { type: 'string', minLength: 1 },
            seq: { type: 'integer', minimum: 1 },
            receipt_sha256: { type: 'string', pattern: '^[0-9a-f]{64}$' },
            chain_id: { type: 'string', minLength: 1 },
            budget_id: { type: 'string', minLength: 1 },
            ledger_id: { type: 'string', minLength: 1 },
            baseline_id: { type: 'string', minLength: 1 },
            clearing_id: { type: 'string', minLength: 1 },
            ceremony_id: { type: 'string', minLength: 1 },
          },
          required: ['kind', 'tenant_id', 'seq', 'receipt_sha256'],
        },
        next_after: { type: ['integer', 'null'], description: 'Required next_after cursor from the tape response (integer or null).' },
        fetch_keys: { type: 'boolean', default: false },
      },
      required: ['tape', 'next_after'],
      additionalProperties: false,
    },
  },
  {
    name: 'verify_tfpak_offline',
    description: 'Verify a base64-encoded TFPAK001 signed pack (up to 11 MiB raw pack over MCP stdio; use the preinstalled local CLI presencis-mcp verify-tfpak-offline for packs up to 64 MiB) completely offline inside the pinned 128 KB WebAssembly verifier (@presencis/verify) with zero network egress, returning all five independent verdicts.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: {
      type: 'object',
      properties: {
        pack_base64: { type: 'string', description: 'Strict canonical base64 encoding of the TFPAK001 binary pack (max 11 MiB decoded over MCP stdio).' },
        pins: { type: 'object', description: 'Publisher Ed25519 + ML-DSA-65 public key pins object.' },
        require_human_crafted: { type: 'boolean', default: true },
      },
      required: ['pack_base64', 'pins'],
      additionalProperties: false,
    },
  },
  {
    name: 'sign_release',
    description: 'Issue a dual-signed Ed25519 + FIPS 204 ML-DSA-65 release attestation binding an artifact or model SHA-256 digest and optional BOM receipt via POST /v1/release/sign (public sandbox or PRESENCIS_API_KEY), verified offline in the pinned 128 KB WASM core.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        document: {
          type: 'object',
          description: 'Release payload ({ artifact_name, artifact_version, artifact_digest: "sha256:...", artifact_type, source_commit?, bom_receipt_sha256?, environment?, metadata? }).',
        },
      },
      required: ['document'],
      additionalProperties: false,
    },
  },
  {
    name: 'verify_causal',
    description: 'Verify causal identifiability on a bounded ADMG (<= 8 observed nodes) via POST /v1/causal/verify (public sandbox or PRESENCIS_API_KEY). Computes exact minimal backdoor, single-mediator frontdoor, or Shpitser-Pearl R-rooted C-forest Hedge Refusal Witness plus optional SHA-256 citation anchoring, verified offline in WASM.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        document: {
          type: 'object',
          description: 'Causal query ({ nodes, directed_edges, bidirected_edges?, treatment, outcome, adjustment_set?, mediator?, citations? }).',
        },
      },
      required: ['document'],
      additionalProperties: false,
    },
  },
  {
    name: 'provenance_append',
    description: 'Append an actor-attributed provenance event to an EU-pinned RFC 6962 Merkle audit chain via POST /v1/provenance/chains/{chain_id}/events. Requires Licensed Tier-1 PRESENCIS_API_KEY.',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        chain_id: { type: 'string', minLength: 1, maxLength: 256 },
        document: {
          type: 'object',
          description: 'Event payload ({ event_type, actor_id, subject_digest: "sha256:...", idempotency_key?, resource?, action?, resolved_via?, parent_receipt_sha256?, metadata? }).',
        },
      },
      required: ['chain_id', 'document'],
      additionalProperties: false,
    },
  },
  {
    name: 'provenance_head',
    description: 'Read the latest dual-signed provenance event and Merkle root for a chain via GET /v1/provenance/chains/{chain_id}/head. Requires Licensed Tier-1 PRESENCIS_API_KEY.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        chain_id: { type: 'string', minLength: 1, maxLength: 256 },
      },
      required: ['chain_id'],
      additionalProperties: false,
    },
  },
  {
    name: 'provenance_tape',
    description: 'Fetch one page (up to 50 receipts) from GET /v1/provenance/chains/{chain_id}/tape and verify sequence continuity, chain_prev_sha256, and Ed25519 + ML-DSA-65 signatures offline in WASM. Requires Licensed Tier-1 PRESENCIS_API_KEY.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        chain_id: { type: 'string', minLength: 1, maxLength: 256 },
        after: { type: 'integer', minimum: 0, default: 0 },
        expected_prev_sha256: { type: ['string', 'null'], pattern: '^[0-9a-f]{64}$' },
        genesis_anchored: { type: 'boolean' },
      },
      required: ['chain_id'],
      additionalProperties: false,
    },
  },
  {
    name: 'provenance_proof',
    description: 'Fetch a dual-signed RFC 6962 Merkle inclusion audit path for event seq via GET /v1/provenance/chains/{chain_id}/proof/{seq}, verifying BOTH dual signatures in WASM and recomputing merkle_root from leaf_sha256 + audit_path locally. Requires Licensed Tier-1 PRESENCIS_API_KEY.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        chain_id: { type: 'string', minLength: 1, maxLength: 256 },
        seq: { type: 'integer', minimum: 1 },
      },
      required: ['chain_id', 'seq'],
      additionalProperties: false,
    },
  },
  {
    name: 'privacy_create_budget',
    description: 'Open an immutable EU-pinned Renyi Differential Privacy (epsilon_max, delta_max) budget ledger via POST /v1/privacy/budgets. Requires Licensed Tier-1 PRESENCIS_API_KEY.',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        document: {
          type: 'object',
          description: 'Budget specification ({ budget_id, epsilon_max, delta_max, description? }).',
        },
      },
      required: ['document'],
      additionalProperties: false,
    },
  },
  {
    name: 'privacy_charge',
    description: 'Atomically charge a discrete_gaussian or discrete_laplace query across 9 upward-rounded Renyi orders via POST /v1/privacy/budgets/{budget_id}/charge (refuses atomically with HTTP 409 before mutating state if epsilon_max would be exceeded). Requires Licensed Tier-1 PRESENCIS_API_KEY.',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        budget_id: { type: 'string', minLength: 1, maxLength: 256 },
        document: {
          type: 'object',
          description: 'Charge specification ({ operation_id, mechanism, sensitivity, sigma_num, sigma_den, steps? }).',
        },
      },
      required: ['budget_id', 'document'],
      additionalProperties: false,
    },
  },
  {
    name: 'privacy_tape',
    description: 'Fetch one page (up to 50 receipts) from GET /v1/privacy/budgets/{budget_id}/tape and verify sequence continuity, chain_prev_sha256, and Ed25519 + ML-DSA-65 signatures offline in WASM. Requires Licensed Tier-1 PRESENCIS_API_KEY.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        budget_id: { type: 'string', minLength: 1, maxLength: 256 },
        after: { type: 'integer', minimum: 0, default: 0 },
        expected_prev_sha256: { type: ['string', 'null'], pattern: '^[0-9a-f]{64}$' },
        genesis_anchored: { type: 'boolean' },
      },
      required: ['budget_id'],
      additionalProperties: false,
    },
  },
  {
    name: 'verify_attestation',
    description: 'Check declared enclave or TPM attestation claims (measurement, nonce, freshness, debug state, TCB versions, PCRs) against a supplied policy via POST /v1/attestation/verify (public sandbox or PRESENCIS_API_KEY). When all three quote fields are supplied, also verifies the Ed25519 signature over the exact quote payload and that the payload carries the measurement and nonce. A rejected attestation returns ok: false with signed_refusal: true and the reasons in the signed receipt. Hardware vendor X.509 certificate chains are not validated. Receipt verified offline in WASM.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        document: {
          type: 'object',
          description: 'Attestation claims and policy ({ tee_type: amd_sev_snp|intel_tdx|aws_nitro|arm_cca|tpm2_quote, measurement, expected_measurements, nonce_hex, quote_issued_at, debug_disabled, expected_nonce_hex?, max_age_seconds?, tcb_version?, min_tcb_version?, pcrs?, expected_pcrs?, quote_payload_hex?, ed25519_quote_pk_hex?, ed25519_quote_sig_hex? }). Checks without a supplied expected value pass by default.',
        },
      },
      required: ['document'],
      additionalProperties: false,
    },
  },
  {
    name: 'procurement_screen',
    description: 'Screen an invoice, bid, or purchase order against every record already accepted into an EU-pinned supplier ledger via POST /v1/procurement/ledgers/{ledger_id}/screen, using exact integer rules for duplicates, changed or shared bank accounts, threshold structuring, and round amounts. The signed receipt carries risk_decision (pass, flag, or block) and flags as a signal for human review, not a finding of fraud. Requires Licensed Tier-1 PRESENCIS_API_KEY.',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    inputSchema: ledgerWriteSchema(
      'ledger_id',
      'Record to screen ({ record_id, record_type: invoice|bid|purchase_order, supplier_id, supplier_bank_hash, currency, amount_minor_units, submitted_at, approval_threshold_minor_units?, invoice_fingerprint_sha256?, idempotency_key?, metadata? }). Safe retries need the same idempotency_key.',
    ),
  },
  {
    name: 'procurement_head',
    description: 'Read the latest dual-signed screening receipt for a supplier ledger via GET /v1/procurement/ledgers/{ledger_id}/head. Requires Licensed Tier-1 PRESENCIS_API_KEY.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: { ledger_id: STRICT_ID_SCHEMA },
      required: ['ledger_id'],
      additionalProperties: false,
    },
  },
  {
    name: 'procurement_tape',
    description: 'Fetch one page (up to 50 receipts) from GET /v1/procurement/ledgers/{ledger_id}/tape and verify sequence continuity, chain_prev_sha256, and Ed25519 + ML-DSA-65 signatures offline in WASM. Requires Licensed Tier-1 PRESENCIS_API_KEY.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: ledgerTapeSchema('ledger_id'),
  },
  {
    name: 'policy_create_baseline',
    description: 'Open an immutable EU-pinned control baseline for a named framework via POST /v1/policy/baselines. Resubmitting the identical document returns the original receipt; a different document for the same baseline_id is refused. Requires Licensed Tier-1 PRESENCIS_API_KEY.',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        document: {
          type: 'object',
          description: 'Baseline ({ baseline_id, framework: eu_ai_act|iso_42001|dora|eu_cra|nist_ai_rmf|soc2|hipaa|custom, system_id, controls: { control_id: { required_state, severity: critical|high|medium|low } }, description? }). required_state is a string (at most 128 UTF-8 bytes), boolean, or number; controls holds 1..64 entries and at most 8 KiB of canonical JSON.',
        },
      },
      required: ['document'],
      additionalProperties: false,
    },
  },
  {
    name: 'policy_check_drift',
    description: 'Compare caller-reported control states with a signed baseline via POST /v1/policy/baselines/{baseline_id}/check. The signed receipt lists drifted, missing, and undeclared controls and sets compliant. It does not inspect the assessed system and is not a certification. Requires Licensed Tier-1 PRESENCIS_API_KEY.',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: ledgerWriteSchema(
      'baseline_id',
      'Drift check ({ check_id, observed_controls: { control_id: string|boolean|number }, evidence_receipt_sha256? }). check_id is the idempotency key; states compare by exact type and value. A string state is at most 128 UTF-8 bytes; observed_controls holds at most 128 entries and 8 KiB of canonical JSON.',
    ),
  },
  {
    name: 'policy_tape',
    description: 'Fetch one page (up to 50 receipts) from GET /v1/policy/baselines/{baseline_id}/tape and verify baseline-first order, sequence continuity, chain_prev_sha256, and Ed25519 + ML-DSA-65 signatures offline in WASM. Each receipt is at most 32 KiB, so a full page stays under 2 MiB. Requires Licensed Tier-1 PRESENCIS_API_KEY.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: ledgerTapeSchema('baseline_id'),
  },
  {
    name: 'vcg_clear',
    description: 'Clear a sealed multi-unit auction with exact integer Vickrey-Clarke-Groves payments via POST /v1/commerce/clearings/{clearing_id}/vcg. Each winner pays the larger of its Clarke pivot externality and the per-unit reserve floor, never more than its bid. Does not hold or move funds. Requires Licensed Tier-1 PRESENCIS_API_KEY.',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: ledgerWriteSchema(
      'clearing_id',
      'Auction round ({ round_id, currency, capacity: 1..32, bids: [{ bidder_id, demand, value_minor_units }] (1..64), reserve_price_minor_units? }). round_id is the idempotency key; every number must be an exact integer.',
    ),
  },
  {
    name: 'spatial_tax_calculate',
    description: 'Calculate exact integer VAT, GST, or sales tax with cross-border reverse charge via POST /v1/commerce/clearings/{clearing_id}/tax, from a pinned headline rate table or a caller-supplied CUSTOM rate. This is a calculation record, not tax advice. Requires Licensed Tier-1 PRESENCIS_API_KEY.',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: ledgerWriteSchema(
      'clearing_id',
      'Tax calculation ({ tx_id, currency, net_minor_units, jurisdiction: GB|DE|FR|IE|NL|ES|IT|PL|JP|KR|AU|SG|CH|US-DE|US-CA|US-NY|CUSTOM, buyer_vat_registered, seller_country?, rate_bps? (CUSTOM only, 0..5000), rounding_mode?: half_up|half_even|ceil }). tx_id is the idempotency key.',
    ),
  },
  {
    name: 'commerce_tape',
    description: 'Fetch one page (up to 50 receipts) from GET /v1/commerce/clearings/{clearing_id}/tape, where auction and tax receipts share one chained sequence, and verify sequence continuity, chain_prev_sha256, and Ed25519 + ML-DSA-65 signatures offline in WASM. Requires Licensed Tier-1 PRESENCIS_API_KEY.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: ledgerTapeSchema('clearing_id'),
  },
  {
    name: 'custody_open_ceremony',
    description: 'Open an immutable EU-pinned non-custodial t-of-n approval ceremony for a payload digest via POST /v1/custody/ceremonies. Participants sign with Ed25519 keys only they hold; never submit a private key. Requires Licensed Tier-1 PRESENCIS_API_KEY.',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: {
      type: 'object',
      properties: {
        document: {
          type: 'object',
          description: 'Ceremony ({ ceremony_id, threshold, participants: [{ participant_id, ed25519_pk_hex }] (1..16), payload_sha256, purpose, expires_at (at most 30 days ahead) }).',
        },
      },
      required: ['document'],
      additionalProperties: false,
    },
  },
  {
    name: 'custody_approve_ceremony',
    description: 'Submit one participant Ed25519 approval via POST /v1/custody/ceremonies/{ceremony_id}/approve. The signed receipt reports approvals_count and quorum_reached. An invalid participant signature is refused and records nothing. Requires Licensed Tier-1 PRESENCIS_API_KEY.',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: ledgerWriteSchema(
      'ceremony_id',
      'Approval ({ participant_id, signature_hex }). signature_hex is the participant Ed25519 signature over the UTF-8 message presencis-custody-v1:{tenant_id}:{ceremony_id}:{payload_sha256}:{participant_id}, produced outside this server.',
    ),
  },
  {
    name: 'custody_tape',
    description: 'Fetch the chained opening and approval receipts from GET /v1/custody/ceremonies/{ceremony_id}/tape and verify opening-first order, sequence continuity, chain_prev_sha256, and Ed25519 + ML-DSA-65 signatures offline in WASM. Requires Licensed Tier-1 PRESENCIS_API_KEY.',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    inputSchema: ledgerTapeSchema('ceremony_id'),
  },
  computeTool(
    'scrub_pii',
    'Replace recognised personal and credential values in free text or imaging study tags with stable keyed tokens via POST /v1/privacy/pii-scrub. The raw text is sent to the API; this is not a local redactor. Detection is by exact structural rule, so a name in free text is not recognised unless listed in custom_literals. redacted_text and redacted_dicom_tags are returned beside the receipt, not inside it, and are checked against output_sha256, so the receipt can be kept without the text. rehydration_map is returned only when include_rehydration_map is true and holds the raw values: leave it off unless they may enter this conversation. When returned, it is checked against token_map_sha256, even when it is empty.',
    'Scrub request ({ text? (at most 64 KiB), dicom_tags? (at least one of the two), categories?: email|payment_card|uk_nhs|uk_nino|us_ssn|iban|secret_token|custom_literal, custom_literals?, token_key_hex? (64 lowercase hex; omit for one-time tokens), strip_covert_unicode? (default true), include_rehydration_map? (default false) }).',
  ),
  computeTool(
    'disperse_erasure',
    'Split up to 64 KiB into n shards of which any k reconstruct the exact bytes via POST /v1/custody/disperse. Every returned shard is checked against its signed digest and the signed Merkle root. The shards are not encrypted and are not stored by the API.',
    'Dispersal request ({ payload_b64, k, n, object_id? }) with exact integers 2 <= k <= n <= 16.',
  ),
  computeTool(
    'reconstruct_erasure',
    'Reconstruct a payload from any k shards via POST /v1/custody/reconstruct, checking every extra shard for agreement. The returned payload_b64 is checked against the signed payload digest. Supply expected_payload_sha256 to prove the result is the original: a mismatch returns ok: false with signed_refusal: true and no payload.',
    'Reconstruction request ({ k, n, payload_bytes, shards: [{ index, data_b64, shard_sha256? }] (k to n entries), expected_payload_sha256?, object_id? }). All counts and indexes must be exact integers.',
  ),
  computeTool(
    'resolve_residency',
    'Resolve destination hosts to the legal nationality of their operator and screen them against a residency policy via POST /v1/sovereignty/residency. Read overall_verdict (compliant, review_required, or non_compliant). An operator the catalog does not carry is reported as not_assessed, which is a coverage gap and never a pass.',
    'Residency request ({ destinations: [{ host, declared_region?, purpose? }] (1..64), policy?: { allowed_jurisdictions? (two upper-case letters each), block_cloud_act?, block_contested?, block_unassessed? } }).',
  ),
  computeTool(
    'export_siem',
    'Translate compliance findings into OCSF, CEF, or SARIF via POST /v1/sovereignty/siem-export. A check without a result is never emitted as a pass. The returned export_payload is checked against export_sha256. The receipt attests a faithful translation, not that the findings are true.',
    'Export request ({ format: ocsf|cef|sarif, source_system (at most 64 characters), findings: [{ rule_id, title, status: passed|failed|cannot_tell|unassessed|unavailable|not_admitted, severity: critical|high|medium|low|info, mandatory?, resource?, detail?, framework? }] (1..128), product_version? (at most 32 characters) }).',
  ),
  computeTool(
    'resolve_kyb',
    'Check company identifiers by the published rule of each register, reconcile supplied registry records, and trace beneficial ownership in exact basis points via POST /v1/corporate/kyb-resolve. Read verdict, assurance_level, and risk_flags. It queries no register and performs no sanctions, politically exposed person, or adverse media screening.',
    'Business identity request ({ entity_name, jurisdiction, identifiers: [{ type, value }] (1..16), registry_records?: [{ source, legal_name, status: active|dissolved|liquidation|suspended|unknown, jurisdiction, identifier_value?, identifier_type? }], ownership_edges?: [{ owner, owned, pct_bps }] }). A record whose identifier_value matches no submitted identifier corroborates nothing. pct_bps is an exact integer from 0 to 10000.',
  ),
  computeTool(
    'screen_polypharmacy',
    'Screen a medication list or FHIR R4 bundle for enzyme interactions and multi-step clearance chains via POST /v1/clinical/polypharmacy. Read verdict (clear, incomplete, monitor, or intervention_required), interactions, and unmapped_medications: an unmapped medicine has not been cleared, and a verdict of incomplete is never a clear. Heuristic enzyme-pathway screening caps at major/intervention_required and never issues a contraindicated verdict without pair-specific clinical review. Decision support only, never the only check before a medicine is given.',
    'Screening request with exactly one of medications (1..20 names) or fhir_bundle, plus patient_context?: { age_years?, egfr_ml_min? } as exact integers. Every MedicationStatement or MedicationRequest in fhir_bundle needs a status and the same patient identity (relative subject.reference resolved against entry fullUrl service root; contained # references and mixed bases are refused). Only active is screened; stopped, completed, cancelled, and not-taken are reported as excluded; any other status is refused. The submitted medicine names are repeated in the receipt.',
  ),
  computeTool(
    'triage_clinical',
    'Hospital HL7v2 clinical triage and specialty escalation router: compute the NEWS2 and qSOFA scores from an HL7v2 ER7 message or a JSON vitals object and route to an escalation pathway via POST /v1/clinical/triage. All seven NEWS2 parameters (including on_oxygen) are required before risk_band can be low; any missing observation is reported as missing, never scored as normal, and incomplete is never low. The qSOFA score is always reported, but it selects the sepsis pathway only when specialty_flags includes suspected_infection. The receipt carries only a digest of the patient identifier. Decision support only, never a diagnosis.',
    'Triage request with exactly one of vitals ({ respiratory_rate?, spo2_pct?, spo2_scale?: 1|2, on_oxygen?, systolic_bp?, pulse_bpm?, temperature_tenths_c? (38.5 C is 385), consciousness?: alert|confusion|voice|pain|unresponsive, gcs? }) or hl7v2_message (at most 16 KiB; exactly one PID segment preceding every OBX segment, an OBX-11 result status of F or C on every scored observation, and recognised units, with kPa converted to mmHg), plus patient_id?, nhs_number?, specialty_flags?: suspected_infection|chest_pain|focal_neurology|known_chronic_lung_disease|pregnancy, on_call_roster?: [{ clinician_id, specialty, available }]. Every number must be an exact integer.',
  ),
  computeTool(
    'propagate_reg_impact',
    'Trace which controls in eleven other frameworks a changed control reaches, how far away each one is, and along which obligation, via POST /v1/regulatory/impact. A derived status is capped at partial and never replaces an existing attestation. A routing aid, not legal advice.',
    'Impact request ({ source_framework: eu_ai_act|dora|nis2|eu_cra|gdpr|iso_42001|iso_27001|soc2|hipaa|nist_ai_rmf|pci_dss_4|uk_pra_ss1_23, changed_controls (1..32, such as Art.32), target_frameworks?, max_hops?: 1..3 (default 2), existing_attestations?: [{ framework, control, status: met|partial|not_met, attested_by: human|auto|cross_ref }] }). One control may be attested once per attested_by; human outranks auto, and auto outranks cross_ref.',
  ),
  computeTool(
    'report_fairness',
    'Report selection and error rates by group in exact basis points, withhold small cells, and screen against the four-fifths ratio via POST /v1/governance/fairness-report. Read verdict and adverse_impact_groups. A suppressed group was withheld, not cleared, and a verdict of insufficient_evidence means the screen could not run, not that it passed. The ratio is a screening heuristic, not a legal finding or a statistical test.',
    'Fairness request ({ groups: [{ group_id, total, positive, true_positive?, false_positive?, false_negative?, true_negative?, benchmark_share_bps? }] (2..64), report_id?, reference_group?, suppression_threshold? (default 5), rounding_base? }). Every number must be an exact integer.',
  ),
  computeTool(
    'compare_vendor_matrix',
    'Rank 2 to 32 vendors on declared weighted criteria and report the exact non-dominated set via POST /v1/governance/vendor-matrix. With blind_mode the report uses labels, and the returned blind_mapping is checked against its signed digest. The ranking restates the submitted scores and weights; it is not an opinion on any vendor.',
    'Matrix request ({ criteria: [{ criterion_id, weight_bps, higher_is_better }] (weights sum to exactly 10000), vendors: [{ vendor_id, scores: { criterion_id: 0..10000 } }], matrix_id?, blind_mode? }). Weights and scores must be exact integers.',
  ),
  computeTool(
    'compile_knowledge_pack',
    'Compile documents into sentence spans with exact UTF-8 byte offsets and digests, a checked link graph, and literal routing rules via POST /v1/knowledge/compile-pack. The returned pack is checked against pack_sha256. Links are recorded as declared and never checked for truth.',
    'Pack request ({ documents: [{ doc_id, text, title? }] (1..32, 128 KiB of text in total), pack_id?, edges?: [{ from_id, relation: cites|contradicts|depends_on|derives_from|implements|refines|supersedes|supports, to_id }], triage_rules?: [{ rule_id, match_phrase, route: auto_answer|review|escalate|refuse, priority }] }). priority is an exact integer from 0 to 1000.',
  ),
  computeTool(
    'review_ai_proposal',
    'Check that an AI proposal is in date and asks for no authority to act, and that the declared reviewer is the clinician whom the submitted duty context names, via POST /v1/clinical/ai-proposal. Returns a service-signed receipt of a declared clinician review: the signatures on it are those of the API, and no signature or credential of a clinician is verified. Read verdict: queued_for_clinician_review, escalate_unheld_duty, clinician_review_recorded, refused_unauthorized_reviewer, expired_refused, or blocked_forbidden_authority. The returned review_envelope is checked against review_envelope_sha256, and an answer in which the receipt or the envelope does not state authoritative: false and applied_to_record: false is refused. Decision support only: a proposal is never authoritative and is never written to a record, even when the review accepts it. The API authenticates no reviewer and does not check who is really on duty: it compares the names, roles, and times submitted.',
    'Review request ({ proposal: { proposal_id, kind: soap-note|triage-flag|diagnostic-impression|risk-score, urgency: low|routine|high, submitting_system, target_role, subject_ref, content (at most 32000 characters), created_at, expires_at (later than created_at), model_version?, citations? (at most 32), requested_action?: propose_only|auto_commit|write_order (default propose_only; the other two are always blocked) }, duty_context: { evaluated_at, duty_status: held|unheld|ambiguous|unknown-role, active_duty_holder_id? (required when duty_status is held, refused otherwise) }, review?: { reviewer_id, reviewer_role, action: accept|modify|reject, reviewed_at, rationale?, modified_content? (required for modify, refused otherwise), credential_type?: webauthn_prf|smartcard|hardware_token|password (recorded as declared, never checked) } }). A review is recorded only when the duty is held, reviewer_id is active_duty_holder_id, reviewer_role is target_role, and reviewed_at is not later than evaluated_at. Times are UTC, written 2026-12-25T10:00:00Z. subject_ref, content, rationale, and modified_content appear in the receipt only as digests.',
  ),
  computeTool(
    'route_duty_escalation',
    'Resolve who holds a role at one instant from the rota submitted, and widen through an escalation ladder when nobody holds it or an alert goes unanswered, via POST /v1/clinical/duty-escalation. Read verdict (routed_to_holder, widened_on_stale, widened_fail_closed, unheld_escalation_gap, or acknowledged), primary, and escalation. An empty or disputed role is reported as a gap and never filled with a guess. Decision support only: it sends no message, places no call, and knows only the rota submitted, so whoever is named must still be contacted by the system that owns the alert. It is no substitute for a clinician.',
    'Duty request ({ evaluated_at, target_role, established_roles (1..64), rota_entries: [{ entry_id, clinician_id, role, starts_at, ends_at, precedence: 0..1000, unit_code?, status?: active|cancelled|handed_over }] (at most 256), unit_code?, escalation_ladder?: [{ tier: 1..8, role, widen_after_minutes: 0..1440 }] (at most 8, tier strictly increasing), alert_context?: { alert_id, raised_at, urgency: routine|urgent|crash, acknowledged_at?, acknowledged_by? (both or neither) }, handover_transfer?: { from_clinician_id, to_clinician_id, accepted, open_items_count: 0..500 } }). Times are UTC, written 2026-12-25T10:00:00Z. Every number must be an exact integer.',
  ),
  computeTool(
    'assess_ehds_access',
    'Screen a European Health Data Space secondary-use dossier against the permitted and prohibited purposes, and compare cohort coverage between groups with small cells withheld, via POST /v1/clinical/ehds-access. Read verdict: prohibited_art54, incomplete_dossier, insufficient_evidence, inclusivity_review_required, or permit_dossier_ready. A withheld stratum was not cleared, and permit_dossier_ready says that the dossier is complete, not that access is granted. Decision support only, not legal advice: only the national Health Data Access Body can grant a permit.',
    'Dossier request ({ purposes (1..16): public_interest_public_health|policy_making_regulatory|official_statistics|education_teaching|scientific_research|ai_training_testing_evaluation|personalised_healthcare_algorithms, or a prohibited purpose: detrimental_individual_decision|advertising_or_marketing|insurance_or_credit_exclusion|excluded_third_party_provision|harmful_product_development, data_form: anonymised|pseudonymised, spe_committed (whether processing stays in a secure processing environment), member_states (two-letter codes of EU and EEA states, with GR for Greece; every stratum names one of them, and a state left without a published stratum that holds anybody gives insufficient_evidence), cohort_strata: [{ stratum_id, member_state, population_count, cohort_count }] (2..64), application_id?, pseudonymisation_justification? (a pseudonymised dossier is incomplete without it), suppression_threshold?: 3..100 (default 5; anything below 3 is refused), underrepresentation_ratio_bps?: 1000..10000 (default 8000) }). Counts only, never patient records. Every number must be an exact integer.',
  ),
  computeTool(
    'check_life_safety_redirect',
    'Screen one English-language message for published emergency red-flag wording by fixed rules, before any language model sees it, via POST /v1/safety/life-safety-redirect. Read verdict: deterministic_emergency_handler, model_pipeline, or refused_fail_closed. An emergency is never routed to a model, and an answer whose receipt does not state llm_invoked: false is refused. Supply emergency_route_declared: true explicitly when your system has an emergency route: without it an emergency fails closed, as refused_fail_closed with hops: 0. Decision support only, never a diagnosis: a match means that the words were present, a message with no match has not been found safe, and no call is placed and nobody is notified. In an emergency, contact the local emergency services.',
    'Redirect request ({ text (at most 16384 characters), jurisdiction?: GB|EU|US|CA|AU (default GB; selects the emergency numbers shown), priority_override?: routine|elevated|life_safety_emergency, emergency_route_declared? (must be supplied explicitly as true for an emergency to reach the handler; left out or false, an emergency is refused with hops: 0), requested_capabilities? (at most 16): read_patient_context|notify_emergency_contact|dial_emergency_services|call_llm|external_web_fetch|write_clinical_record|prescribe_medication|billing_charge|marketing_telemetry }). The receipt carries a digest of the text, not the text.',
  ),
  computeTool(
    'screen_model_admission',
    'Screen the tensor index, metadata, opcode trace, and tokenizer that a parser extracted from a model file for loading hazards via POST /v1/security/model-admission. Read verdict (admit, quarantine, or reject), critical_count, and findings. The file itself is not submitted, the model is not run, and its weights are not inspected, so admit is not proof that the model behaves safely.',
    'Admission request ({ format: safetensors (needs safetensors_header)|gguf (needs gguf_metadata)|pickle_trace (needs pickle_opcodes)|bundle (needs at least one section), artifact_id?, declared_file_bytes? (the size of the whole file, length prefix and header included; required with safetensors_header), header_bytes?: 2..100000000 (the header length the file states in its first eight bytes; allowed only with safetensors_header, and when left out the shortest JSON form of that header is used), safetensors_header?: { tensor_name: { dtype: BOOL|U8|I8|F8_E5M2|F8_E4M3|I16|U16|F16|BF16|I32|U32|F32|I64|U64|F64, shape (at most 8 dimensions), data_offsets: [start, end] (counted from the end of the header) }, __metadata__? } (at most 512 tensors), gguf_metadata?: { version: 2|3, tensor_count, kv_count, architecture, quantization_type?, chat_template? }, pickle_opcodes?: [{ op, arg? }] (at most 512), tokenizer?: { vocab_size, special_tokens?: [{ id, token }] (at most 256), chat_template? }, expected_sha256?, observed_sha256? }). Every number must be an exact non-negative integer, and shape and data_offsets may hold nothing else.',
  ),
  computeTool(
    'audit_pqc_cbom',
    'Classify a cryptographic inventory against the FIPS 203, 204, and 205 algorithms and Mosca\'s inequality, join each asset with the legal nationality of its host operator, and return a CycloneDX 1.6 CBOM via POST /v1/security/pqc-cbom. Read verdict: critical_action_required, migration_required, incomplete_inventory, or pqc_ready. The returned cbom is checked against cbom_sha256. It classifies the inventory as declared and scans nothing. An operator the catalog does not carry is reported as not assessed, never as safe.',
    'Inventory request ({ system_id, assets: [{ asset_id, name, primitive: kex|signature|symmetric|hash|kdf|tls_profile, algorithm, shelf_life_years: 0..100, key_bits?: 64..16384, host? }] (1..64), quantum_horizon_years?: 1..50 (default 10), migration_years?: 0..30 (default 3) }). Every number must be an exact integer.',
  ),
  computeTool(
    'analyze_graph_phi',
    'Measure the structural complexity of a declared network graph and find its weak points via POST /v1/compute/graph-phi: articulation points, bridges, the exact minimum cut, and suggested extra links. Read verdict: disconnected, single_point_of_failure, fragile_bottleneck, or resilient. The result describes the graph submitted, not the live network behind it.',
    'Graph request ({ nodes (2..64 names, at most 64 characters each), edges: [{ from, to, weight: 1..1000000 }] (at most 512), graph_id?, directed? (default false) }). weight must be an exact integer.',
  ),
  computeTool(
    'evaluate_decision_gate',
    'Put a deterministic decision gate in front of an action such as a tool call, a payment, or an access grant: evaluate one gate, or a chain of 2 to 4 different gates, from the pinned DECISION-GATE 1.0 reference bank of 200 formally verified integer-and-boolean rules in exact arithmetic via POST /v1/compute/decision-gate. Read verdict (all_gates_allow, gate_denied, or fallback_required) and the outcome and reason of each step. An input outside the range a rule was shown to hold for gives refuse_out_of_domain, which is neither a pass nor a denial: send that case to a person or a fuller check. Evaluated in software only: no hardware is run, and the inputs are taken as stated, so an allow is only as good as the observations behind them. An answer whose receipt does not state hardware_synthesized: false and inputs_verified_externally: false is refused.',
    'Decision gate request ({ steps: [{ rule_id: PT-208..PT-407, inputs: { exactly the inputs the rule declares } }] (1..4, each rule once), chain_id? }). An input is a boolean or an exact integer, as the rule declares it. A negative integer, or one above 4294967295, is accepted and answered with refuse_out_of_domain; a fraction, text, null, a list, or an object is refused before it is sent. A refusal of wrong inputs names the ones that the rule declares. Example: { steps: [{ rule_id: "PT-208", inputs: { open_ports: 0, outbound_route: true, signed_request: true, device_approved: true, pending_count: 1, pending_cap: 8, identity_bound: true } }] }.',
  ),
  computeTool(
    'audit_spreadsheet',
    'Recalculate submitted cells and formulas in exact fractions, beside the same formulas in ordinary floating point, and compare the results with the declared ones via POST /v1/compute/spreadsheet-audit. Read verdict (verified_exact, float_drift_detected, or audit_failed), then error_cells, cycle_paths, mismatch_cells, and float_drift_cells. It works on the cells submitted and nothing else: no workbook file is opened, no macro is run, and a sheet that was not submitted is not looked at. An answer whose receipt does not state macros_executed: false and workbook_binary_parsed: false is refused.',
    'Audit request ({ cells: [{ ref (such as B12), value (a decimal written as text, such as "0.10") or formula (such as "=SUM(A1:A3)*1.2"), declared_result? (decimal text), label? }] (1..256, one of value and formula each), workbook_id?, decimal_places?: 0..8 (default 2), rounding_mode?: half_up|half_even (default half_up) }). Functions: SUM, AVERAGE, MIN, MAX, COUNT, ABS, ROUND, ROUND_HALF_EVEN, ROUNDUP, ROUNDDOWN, IF, NPV, PMT. decimal_places must be an exact integer.',
  ),
  computeTool(
    'quarantine_document',
    'Screen what a parser took out of a DOCX, XLSX, PPTX, or PDF file for the ways a document harms whoever opens it, and check citations against the source spans they quote, via POST /v1/security/doc-quarantine. Read verdict (admit, quarantine, or reject), critical_count, medium_count, finding_codes, and findings. The file itself is not submitted, opened, or run, so admit means only that none of the listed hazards was found in what was submitted. At most 256 findings are listed; findings_truncated says when there were more. An answer whose receipt does not state document_executed: false, macros_executed: false, and raw_bytes_inspected: false is refused.',
    'Screening request ({ format: docx|xlsx|pptx|pdf, document_id?, declared_sha256?, observed_sha256?, declared_compressed_bytes?, parts?: [{ path, content_type?, size_bytes?, sha256? }] (at most 256), relationships?: [{ id, type, target, target_mode?: Internal|External }] (at most 128), macro_streams?: [{ name, kind: vba|xlm4|ole_object|activex|pdf_javascript|pdf_launch_action|pdf_open_action, indicators? }] (at most 64), field_codes?: text (at most 128), source_spans?: [{ span_id, text_sha256, byte_start, byte_end }] (at most 64), citations?: [{ citation_id, span_id, quoted_sha256, byte_start, byte_end }] (at most 128) }). At least one of parts, relationships, macro_streams, field_codes, and citations, or both digests, is required. Submit digests and never the quoted text. Every number must be an exact non-negative integer.',
  ),
  computeTool(
    'check_payee_shield',
    'Screen one outgoing payment for a swapped or imitated payee via POST /v1/finance/payee-shield: IBAN and United States routing checksums, United Kingdom format, lookalike names and domains, a changed account behind a known name, and the declared callback, cooling-off, and second-approver facts. Read verdict (clear_to_proceed, hold_for_verification, or block_payment), finding_codes, and directory_match. It starts, stops, and changes no payment, asks no bank or confirmation-of-payee service, and does not establish who holds an account, so clear_to_proceed is not proof that the payee is genuine. The receipt carries bank coordinates only as a mask and a digest. An answer whose receipt repeats one that was submitted, or does not state payment_initiated: false and bank_cop_queried: false, is refused.',
    'Payment request ({ payment_id, evaluated_at, amount_minor_units, currency (three capital letters), payee: { name, rail: iban (needs iban)|uk_fps (needs sort_code and account_number)|us_ach (needs routing_number and account_number), iban?, sort_code?, account_number?, routing_number?, email_domain? }, high_value_threshold_minor_units? (default 1000000), known_payees?: [{ payee_id, canonical_name, verified_domains? (at most 8), verified_iban?, verified_sort_code?, verified_account_number?, verified_routing_number? }] (at most 64), bank_change?: { requested_at, callback_verified, cooling_hours_required?: 1..720 (default 24), second_approver_verified? } }). Times are UTC, written 2026-12-25T10:00:00Z. Amounts are exact integers of minor units, never fractions. The coordinates are sent to the API and are not repeated in its receipt, so neither payment_id nor a payee_id may hold one.',
  ),
  computeTool(
    'check_sovereignty_dial',
    'Decide whether one inference, tool call, export, or share is allowed under a declared sovereignty position, from the risk tiers, destination, and classification submitted, via POST /v1/governance/sovereignty-dial. Read verdict (allow, require_confirmation, require_redaction, or deny) and the reasons behind it in deny_reasons, redaction_reasons, and confirmation_reasons. The action inherits the highest risk around it, and an undeclared destination is refused rather than assumed. This is a decision and not a control: it calls no model and blocks no traffic, so the calling runtime still has to enforce it, redact, and ask the user. An answer whose receipt does not state network_enforced: false and model_invoked: false is refused.',
    'Decision request ({ dial_position: zero_ai|local_only|sovereign_fabric|byo_frontier, action: { kind: model_inference|tool_call|document_export|external_share, target_provider_class: none|on_device|tenant_vpc|sovereign_eu_fabric|third_party_cloud, target_jurisdiction? (two-letter country code), includes_pii?, pii_redacted?, user_confirmed? }, context: { document_classification: public|internal|confidential|restricted, tool_risk_tier: 0..3, session_risk_tier: 0..3, allowed_jurisdictions? (1..40 codes; by default the European Economic Area, Switzerland, and the United Kingdom), require_pii_redaction? (default true), max_permitted_risk_tier?: 0..3 (default 2) }, policy_id? }). Every tier must be an exact integer.',
  ),
  computeTool(
    'audit_commerce_margin',
    'Audit the margin of one order before refunds, after discount, delivery, and tax, in exact minor units via POST /v1/compute/commerce-margin. Cumulative partial refunds are checked separately, to the penny, against what the buyer paid, and never change the margin. Read verdict (margin_safe, margin_breach, unknown_cost_refused, or refund_exceeds_order), margin_bps, finding_codes, discount_range.max_safe_discount_bps, min_shipping_threshold_repair_minor, and min_price_repair_minor, which is null unless price_repair_outcome is found. A line without a landed cost ends the audit and is never priced at zero, and a gift card is a payment and never a discount. It looks up no price, cost, or tax rate, does not decide which rate applies, moves no money, and is not tax advice. An answer whose receipt does not state payment_moved: false is refused.',
    'Order request ({ order_id, currency (one of 33 ISO 4217 codes), tax_mode: vat_inclusive|tax_exclusive, margin_floor_bps: 0..10000, lines: [{ sku, quantity, unit_price_minor, vat_rate_bps: 0..5000, unit_landed_cost_minor? or bundle_components?: [{ sku, quantity, unit_landed_cost_minor? }] (at most 12) }] (1..50), promo?: { percent_off_bps?, fixed_off_minor?, free_shipping_threshold_minor? (needs both shipping members), shipping_cost_minor?, shipping_fee_charged_minor? (needs shipping_cost_minor), gift_card_tender_minor? }, prior_refunds_minor?, requested_refund_minor? }). Amounts are whole minor units. Every number must be an exact integer.',
  ),
  computeTool(
    'check_decimal_migration',
    'Check that a new ledger calculates like the old one, before cutover, via POST /v1/compute/decimal-migration. Read verdict (equivalent or drift_detected), root_cause and consistent_causes of each record, candidate_cause_counts, absolute_candidate_drift_minor, and sums_conserved. A cause is the explanation that fits the figures: no source program is read or run, and records that were not submitted are not covered. An answer whose receipt does not state source_code_inspected: false is refused.',
    'Migration request ({ migration_id, rounding_mode: half_up|half_even|truncate, currency (ISO 4217) or scale: 0..8 (exactly one of the two), records: [{ record_id, operation: add|sub|mul|div|rate_bps|tax_extract, a, b, legacy_output, candidate_output }] (1..200) }). Operands and results are decimal text such as "120.00", never JSON numbers. For rate_bps and tax_extract, b is a rate in basis points.',
  ),
  computeTool(
    'check_agent_shield',
    'Check what an AI agent is about to run, call, and send against an allowlist policy, before it happens, via POST /v1/compute/agent-shield. Read verdict (allow, redact_required, or deny), the decision and reasons of each action, and reason_codes. Shell wrappers, launchers, paths out of the workspace, private and metadata addresses, credentials, repeated calls, and circular chains are refused or marked. A credential that is found is named by place, kind, and SHA-256 and never repeated; redacted_payloads comes back beside the receipt and is checked against redacted_payloads_sha256. Static check only: it runs nothing and contacts no host, so the calling runtime still has to enforce it, and allow does not mean harmless. An answer whose receipt does not state commands_executed: false and network_contacted: false is refused.',
    'Shield request ({ session_id, policy: { allowed_binaries (at most 64), workspace_root (absolute path), allowed_egress_hosts (at most 64, lower case, no port), max_repeat_calls: 1..64, max_cascade_depth: 1..64, allow_insecure_http? (default false) }, proposed_actions: [{ action_id, kind: command, argv: [program, ...arguments] (a list, never one line of text) } | { action_id, kind: egress, url } | { action_id, kind: payload, text? and/or env? } | { action_id, kind: call_step, tool, arguments_sha256, depends_on? }] (1..64) }). Every number must be an exact integer.',
  ),
  computeTool(
    'plan_causal_undo',
    'Plan how to take back the work of one agent in a shared session without losing the work of the others, via POST /v1/compute/causal-undo. Read verdict (clean_rollback, rollback_with_recompute, conflict_quarantined, or irreversible_effects_present), revert_in_order, quarantined_conflicts (one entry per resource, with target_action_ids and blocker_action_ids), preserved_siblings, recompute_required, and external_effects. This is a plan: nothing is reverted, a dependency that was not declared is not seen, and an effect that has left the system is never called undone. An answer whose receipt does not state rollback_executed: false, or whose plan does not match its plan_sha256, is refused.',
    'Undo request ({ session_id, target_agent_id, actions: [{ action_id, agent_id, seq (rising), resource (a path, or path#field.field), reversibility: reversible|compensatable|irreversible, depends_on: [earlier action_id], derived_outputs? (at most 16) }] (1..200, in the order they happened), target_action_ids? (by default every action of the target agent) }). Every number must be an exact integer.',
  ),
  computeTool(
    'arbitrate_decision',
    'Reduce a queue of blocked work to the one open decision that frees the most of it, with the evidence checked, via POST /v1/compute/decision-arbiter. Read verdict (verified_compressed, citation_mismatch, or blocking_defect_flagged), top_unlocking_decision_id, top_unlocked_task_ids, covering_decision_ids, and the outcome of each citation. A quotation holds only when the bytes at its place are the bytes quoted and as many as the place has room for, and no confidence is reported above 9800 basis points. It ranks and compares, and does not judge whether a source is true: put the question to a person. An answer whose receipt does not state human_decision_made: false is refused.',
    'Review request ({ review_id, blocked_tasks: [{ task_id, decision_ids (1..8) }] (1..64), sealed_documents?: [{ doc_id, text (at most 65536 characters) or span_hashes: [{ span_id, byte_start, byte_end, sha256 }] }] (at most 16), citations?: [{ citation_id, doc_id, byte_start, byte_end, quoted_text or quoted_sha256 }] (at most 128), critiques?: [{ plan_id, reviewer_id, score_bps: 0..10000, blocking_defect }] (at most 128) }). Offsets count UTF-8 bytes. Every number must be an exact integer.',
  ),
  computeTool(
    'plan_token_diet',
    'Work out what one model call can leave out, and whether the rest may go where it is going, via POST /v1/compute/token-diet. Read verdict (allow_reduced, forwarding_denied, or over_budget_after_diet), original_bytes, reduced_bytes, savings, stripped_tools, repeated_messages, folded_messages, repeated_attachments, and violations. A system message is never left out, and a message counts as a repeat only of one in the same role. It works on sizes, digests, and labels: no content is read, so a wrong label is not noticed, and the calling runtime does the trimming and withholds what is refused. An answer whose receipt does not state content_read: false and content_forwarded: false is refused.',
    'Context request ({ call_id, escalation_target: local|sovereign|external_frontier, allowed_forward_prefixes (at most 32), max_context_bytes, tools: [{ name, schema_bytes, referenced }] (at most 128), messages: [{ id, role: system|user|assistant|tool, bytes, age_turns, pinned, referenced_by_latest, content_sha256 }] (at most 512), attachments: [{ path, bytes, content_sha256, sensitivity: public|internal|confidential|restricted }] (at most 128), stale_threshold? (default 10) }). Submit digests and never the content. Every number must be an exact integer.',
  ),
  computeTool(
    'verify_licence',
    'Evaluate a signed licence against the use declared, without a licence server, via POST /v1/compute/licence-verify. The call needs a connection to api.presencis.dev; an air-gapped site checks the licence locally in its own binary, and the returned receipt can be verified offline. Read verdict (valid, invalid_signature, expired_or_not_yet_valid, revoked, entitlement_exceeded, or fingerprint_mismatch), failed_checks, claims_authenticated, seats_remaining, and nodes_remaining. The issuer key is part of the request, so valid proves who signed only when the caller already held that key from the issuer. The time and the usage are taken as stated, and no revocation list is consulted. An answer whose receipt does not state revocation_list_consulted: false and issuer_key_source: caller_supplied is refused.',
    'Licence request ({ evaluated_at, issuer_public_key_hex (64 lowercase hex), signature_hex (128 lowercase hex, Ed25519 over the RFC 8785 form of licence), licence: { licence_id, licensee, product, issued_at, not_before, expires_at, revocation_epoch, max_seats, max_nodes, allowed_features (at most 64), bound_fingerprint_sha256? }, runtime_context: { requested_feature, active_seats, active_nodes, min_revocation_epoch, observed_fingerprint_sha256? } }). Times are UTC, written 2026-12-24T12:00:00Z. Every number must be an exact integer.',
  ),
  computeTool(
    'replay_policy',
    'Run recorded decisions through a changed rule set before it goes live, via POST /v1/compute/policy-replay. Read verdict (safe_to_promote, regression_detected, or flip_budget_exceeded), incident_prevented_event_ids, false_negative_event_ids, allow_to_deny_flips, deny_to_allow_flips, rule_matches, and unanswered_condition_count. It speaks for the submitted events only, takes the recorded and reviewed outcomes as stated, and puts no rule into use, so safe_to_promote is not an approval. An answer whose receipt does not state rules_promoted: false is refused.',
    'Replay request ({ replay_id, max_allowed_flips: 0..250, max_false_negatives: 0..250, default_effect: allow|deny, candidate_rules: [{ rule_id, priority (lowest first), effect: allow|deny, conditions: [{ field, op: eq|neq|gt|gte|lt|lte|in|contains, value }] (at most 16, all must hold) }] (at most 64), historical_events: [{ event_id, attributes: { name: null, a boolean, an exact integer, or text }, historical_decision: allow|deny, expected_outcome?: allow|deny }] (1..250) }). Every number must be an exact integer.',
  ),
  computeTool(
    'audit_wasm_bounds',
    'Decode a WebAssembly module from its own bytes and refuse one that is malformed, reaches outside its memory by a fixed offset, or uses what your policy does not allow, via POST /v1/security/wasm-bounds. Read verdict (admit, refuse_malformed, refuse_bounds_violation, or refuse_policy_violation), finding_codes, and advisories. Static audit only: the module is not executed, its operand types are not checked, and an address known only at run time is not seen, so admit is not proof that the module is harmless. An answer whose receipt does not state module_executed: false is refused.',
    'Module request ({ audit_id, module_base64 (canonical base64 of up to 128 KiB), policy?: { max_memory_pages?: 0..1024 (default 16), allow_floats? (default false), allow_indirect_calls? (default false), allow_imports? (default false), max_functions?: 1..256 (default 64) } }). Every number must be an exact integer.',
  ),
  computeTool(
    'check_command_grammar',
    'Admit a command only when its words have exactly one reading, and name the word that is unknown, left over, or attached in two ways, via POST /v1/safety/command-grammar. Read verdict (admit, unknown_token, ambiguous_attachment, unconsumed_residual, or type_mismatch), unknown_tokens, and root_derivation_count. It checks the words over the declared lexicon and nothing else: the command is not executed, and admit does not mean that it is safe to run. An answer whose receipt does not state command_executed: false is refused.',
    'Command request ({ check_id, profile: clinical_order|industrial_command|shell_command|custom, tokens (1..32 words), root_type? and lexicon?: [{ word, types }] (1..64; both required with custom) }). The request takes no number.',
  ),
  computeTool(
    'audit_model_header',
    'Parse the raw header of a SafeTensors or GGUF file and account for every byte that the file is said to have, via POST /v1/security/model-header: overlaps, reads past the end, unexplained gaps, and hidden trailing data. Read verdict (admit, refuse_malformed_header, refuse_offset_overlap, refuse_out_of_bounds, refuse_trailing_payload, or refuse_policy_violation) and finding_codes. Send the start of the file and never the weights: the file size is taken as stated, and no weight is read. An answer whose receipt does not state weights_inspected: false is refused.',
    'Header request ({ audit_id, format: safetensors|gguf, header_base64 (canonical base64 of 8..131072 bytes from the start of the file), declared_file_bytes (the size of the whole file), policy?: { allow_trailing_bytes? (default false), max_tensors?: 1..4096 (default 2048), max_metadata_entries?: 0..1024 (default 512), required_alignment?: a power of two up to 4096 } }). Every number must be an exact integer.',
  ),
  computeTool(
    'guard_wire_frame',
    'Read one Modbus TCP, HL7 v2 MLLP, or self-described frame to its last byte, translate the mapped fields to OPC UA encoding, and refuse a replay, via POST /v1/industrial/wire-protocol. Read verdict (admit, refuse_frame, or refuse_replay), failure_code, translated_bindings, and replay_window_after. The frame is not authenticated and nothing is sent to a device or a hospital system. Text values are reported by length and SHA-256 only, and a short one can be guessed from its digest, so the receipt of a patient message is still confidential. An answer whose receipt does not state frame_forwarded: false is refused.',
    'Frame request ({ guard_id, profile: modbus_tcp_opcua|hl7v2_mllp|custom, frame_hex (lowercase hex of 1..4096 bytes), descriptor? (required with custom and with no other profile), replay_guard?: { sequence_number, high_water_mark, seen_bitmap_hex (16 lowercase hex) } }). Every number must be an exact integer.',
  ),
  computeTool(
    'gate_dicom_phi',
    'Find the elements of a DICOM file or header that identify a patient, a clinician, or a site, refuse the file while they are in it, and commit to its scrubbed form, via POST /v1/clinical/dicom-phi. Read verdict (admit, refuse_phi_present, refuse_malformed, or refuse_policy_violation), classification, detected_phi_tags, and scrubbed_sha256. Values are reported by length and SHA-256 only. Pixel data is not inspected, so text burned into an image is not seen. An answer whose receipt does not state pixels_inspected: false is refused.',
    'DICOM request ({ gate_id, header_base64 (canonical base64 of 132..131072 bytes: preamble, DICM, then Explicit VR Little Endian elements), policy?: { allow_phi? (default false), max_dimension? (default 8192), max_elements? (default 4096), compute_scrub_commitment? (default true) } }). Every number must be an exact integer.',
  ),
  computeTool(
    'verify_tpm_quote',
    'Decode a raw TPM 2.0 quote, check its nonce, hash the reported registers again into its composite digest, and verify its signature where one is sent, via POST /v1/attestation/tpm-quote. Read verdict (verified, refuse_malformed_quote, refuse_nonce_mismatch, refuse_pcr_mismatch, or refuse_signature_invalid), finding_codes, signature_verified, and the clock counters. The register values, the nonce, and any key are the ones you state, and no certificate is checked, so verified does not show that the key belongs to a genuine TPM. Without a signature, verified means only that the bytes agree with each other.',
    'Quote request ({ verify_id, attest_hex (lowercase hex of 32..2048 bytes of TPMS_ATTEST), expected_qualifying_data_hex (the nonce, 1..64 bytes), pcr_values: { "0".."23": 64 lowercase hex }, expected_pcr_indices? (1..24), signature?: { algorithm: ed25519|ecdsa_p256_sha256, public_key_hex, signature_hex } }). Every number must be an exact integer.',
  ),
  computeTool(
    'gate_fhir_bundle',
    'Check a FHIR R4 bundle for structure, its patient, encounter and medication references, the system and code of each coding of its defining codes (allergy statuses are read for their code only, and an Observation quantity with a code is checked for the UCUM system), one patient, and allergy conflicts between each MedicationStatement that is active, intended or on-hold or MedicationRequest that is active, on-hold or draft and each AllergyIntolerance whose clinicalStatus is not inactive or resolved and whose verificationStatus is not refuted or entered-in-error, and return a DetectedIssue for every conflict, via POST /v1/clinical/fhir-bundle. Read verdict (admit, review_required, or block_clinical_hazard), findings, allergy_conflicts, and detected_issues. Patient fields are named by path and never repeated, and a medicine or allergen that the published table does not name is reported as unmapped, never as safe. A DetectedIssue names what it implicates by type, bundle position and the SHA-256 of its reference, never by id or fullUrl, and no other reference or coded element is interpreted. NHS clinical-safety-aligned design (DCB0129/0160); decision-support evidence — does not replace licensed clinical judgement or constitute a CSO-approved clinical safety case.',
    'Bundle request ({ gate_id, bundle_json (the bundle as FHIR R4 JSON text of 2..393216 characters, with 1..512 entries) }). The decimals of the bundle are read by the API from its text.',
  ),
  computeTool(
    'grade_sbom_cra',
    'Grade an SPDX or CycloneDX software bill of materials against five baseline checks for the Cyber Resilience Act, via POST /v1/supply-chain/sbom-cra. Read verdict (pass_cra_baseline, gaps_detected, or refuse_malformed), checks with the clause each one cites, worst_severity, and findings. The document is read by cursor, with no entity expanded and no DOCTYPE accepted. It grades the document submitted and is not a conformity assessment of the product.',
    'SBOM request ({ audit_id, format: spdx_tag_value|spdx_rdf_xml|cyclonedx_json, sbom_text (at most 393216 characters), evaluated_at, policy?: { max_age_days?: 1..3650 (default 90), require_strong_hashes? (default true), require_vulnerabilities_statement? (default false) } }). Times are UTC, written 2026-12-24T12:00:00Z. Every number must be an exact integer.',
  ),
  computeTool(
    'audit_proof_axioms',
    'Check the axiom report a proof kernel exports against the axioms you allow, or scan a proof script lexically for open-goal, escape-hatch and axiom keywords and spoofed characters, via POST /v1/assurance/proof-audit. Read verdict (verified_clean, trust_hole_detected, refuse_malformed, or refuse_insufficient_evidence), audit_depth, findings, non_standard_axioms, and semantic_scope_refusal. A script is scanned lexically and is not parsed, elaborated, type checked, or run: no name is resolved and no statement is judged vacuous or proved, so verified_clean means only that none of the published keyword and character findings applies to the text. Only axiom_footprint_json, the axioms the kernel reports, shows which axioms a proof depends on; set require_kernel_footprint to have a script refused as refuse_insufficient_evidence.',
    'Proof request ({ audit_id, profile: dependent_type_script|coq_gallina|isabelle_isar|axiom_footprint_json, source_text? (at most 262144 characters; for a script profile), footprint?: { declarations: [{ name, axioms }] (1..1024) } (for axiom_footprint_json), allowed_axioms? (1..64; default: the standard axioms), require_kernel_footprint? (default false) }). The request takes no number.',
  ),
  computeTool(
    'resolve_control_evidence',
    'Resolve declared evidence against a pinned catalog of 51 frameworks and 2,243 controls, and return readiness per framework, the gaps, and the forms that close the most of them, via POST /v1/governance/control-evidence. Read verdict (full_readiness, partial_readiness, or no_fresh_coverage), frameworks, forms_closing_gaps, and finding_codes. Readiness only: the evidence is taken as described, nothing is collected or audited, and a cross-framework link is followed one step and never chained.',
    'Evidence request ({ frameworks (1..10 catalog framework ids), evaluated_at (not later than the time the API receives the request), submitted_evidence: [{ evidence_id, kind, sha256, collected_at, covers_controls? (<framework_id>:<control_id>), form_id? }] (at most 256), max_evidence_age_days?: 1..1825 (default 365), include_cross_framework_reuse? (default true) }). Times are UTC, written 2026-12-24T12:00:00Z. Every number must be an exact integer.',
  ),
  computeTool(
    'screen_procurement_awards',
    'Screen a table of awards for leading-digit, concentration, repeat-winner, recompete, split-below-threshold, connected-supplier, and duplicate-invoice signals in exact integers, via POST /v1/finance/procurement-screen. Read verdict (low_signal, elevated_review, or high_signal_review), signals, composite_risk_score, and the figures behind each signal. A statistical screen of the submitted rows, not a finding of collusion or fraud: every signal has innocent explanations, and any review it suggests is for a qualified human auditor.',
    'Screen request ({ screen_id, currency (ISO 4217 in capitals), records: [{ invoice_id, vendor_id, amount_minor_units, award_seq, is_recompete, connected_group? }] (10..512, at most 64 vendors), approval_threshold_minor_units? }). Every number must be an exact integer.',
  ),
  computeTool(
    'monitor_optimality_drift',
    'Run an exact two-sided CUSUM drift monitor over reported residuals, or check a primal and dual certificate for a linear program, or both, in arbitrary-precision integers, via POST /v1/compute/optimality-drift. Read verdict (within_bounds, drift_or_gap_detected, or infeasible_certificate), the cusum trip and peaks, the lp certificate_status and duality_gap, and finding_codes. It works on the figures reported and solves nothing: the residuals and the certificate are taken as stated.',
    'Monitor request ({ monitor_id, mode: cusum_drift|lp_optimality|combined, cusum?: { baseline, slack, drift_threshold, intrusion_threshold?, scale_denom?, observations: [{ seq, residual, intrusion? }] (1..256) } (with cusum_drift and combined), lp?: { c, b, a_rows, x, y (at most 32 variables and 32 constraints), scale_denom?, max_duality_gap? } (with lp_optimality and combined) }). Every number must be an exact integer.',
  ),
  computeTool(
    'reconcile_shadow_ai',
    'Reconcile the AI systems you declare with the traffic you observed, and list undeclared providers, retired or suspended use, unapproved models and regions, expired attestations, and silent systems, via POST /v1/governance/shadow-reconcile. Read verdict (reconciled_clean, drift_detected, or shadow_exposure_detected), the request counts and shares, diff_entries, and reconciliation_digest. It is exactly as complete as the telemetry submitted: traffic that was never captured cannot appear, so reconciled_clean is not proof that no other use exists. The receipt repeats only provider slugs, DNS host names, model tokens, system ids, regions and times, never an event_id or an actor_hash.',
    'Reconciliation request ({ reconciliation_id, evaluated_at, declared_systems: [{ system_id, provider (a lower-case slug), endpoint_host (a DNS host name, never an IP address), approved_models, allowed_regions, status: active|retired|suspended, attestation_expires_at? }] (at most 128), observed_events: [{ event_id, provider, endpoint_host, request_count, observed_at, model?, region?, actor_hash? }] (1..512) }). Times are UTC, written 2026-12-24T12:00:00Z. Every number must be an exact integer.',
  ),
  computeTool(
    'assemble_board_pack',
    'Assemble a sealed or provisional board assurance pack for one calendar month from clause observations, fleet coverage, and negative-space declarations, via POST /v1/governance/board-assurance. Read verdict (evidenced_within_stated_coverage, provisional_within_stated_coverage, gaps_or_blind_spots_recorded, or refuse_incomplete_evidence), sealed, clauses, coverage, and finding_codes. A green mark over an incomplete denominator is refused and counted as rejected_evidenced in clause_summary, a refused pack carries a refused footer and is never sealed, the current month stays provisional, and the pack is an evidence artifact for the stated coverage, never a certification.',
    'Pack request ({ organisation_id, period (YYYY-MM, not after the month of evaluated_at), evaluated_at (not later than the time the API receives the request), audience_tier: board|reviewer|developer, coverage: { assessed_hosts, total_fleet_hosts, going_dark_hosts, blind_spots: [{ scope, reason }] }, clause_observations: [{ clause_id, framework_id, status: evidenced|partially_evidenced|not_assessed|gap_observed, observed_units, total_units, not_assessed_reason? }] (1..64), negative_space_declarations: [{ constraint_id, category, statement, backing_reference?, theorem_ref? }] (at most 64) }). Every number must be an exact integer.',
  ),
  computeTool(
    'verify_snomed_subsumption',
    'Verify active IS-A ancestry via POST /v1/clinical/snomed-subsumption. Decision support only. This is Tier A interoperability verification over the submitted SNOMED CT slice only (Bring Your Own Snapshot, BYOS) and never replaces licensed clinical judgement. No medical-device or SaMD use. Presencis bundles no SNOMED CT release. The receipt returns only the SHA-256 digest of licence_ref. Read verdict: subsumed, not_subsumed, refuse_snapshot_digest_mismatch, refuse_invalid_hierarchy, refuse_unmapped_concept, or refuse_inactive_concept. not_subsumed means no active IS-A path exists in the submitted slice.',
    'Supply exactly one snapshot: concept_graph (concept identifiers, active flags and parents) or rf2_snapshot (concepts_tsv and relationships_tsv with an optional characteristic_type_id). Use non-personal query, edition and licence references. No PII or PHI. You may pin the snapshot with expected_snapshot_sha256.',
  ),
]);

function withDomainSelectors(tool) {
  const { name, description, inputSchema } = tool;
  const props = inputSchema.properties;
  if (name === 'verify_receipt_offline' && Object.keys(domainArtifactFields).length) {
    const { artifacts } = props;
    const properties = { ...props, artifacts: { ...artifacts, properties: { ...artifacts.properties, ...domainArtifactFields } } };
    return immutableJson({ ...tool, inputSchema: { ...inputSchema, properties } });
  }
  if (name !== 'verify_tape_offline' || !DOMAIN_TAPE_LEDGERS.length) return tool;
  const { ledger_type, expected_head } = props;
  const properties = {
    ...props,
    ...domainTapeFields,
    ledger_type: { ...ledger_type, enum: [...ledger_type.enum, ...DOMAIN_TAPE_LEDGERS.map(p => p.api)] },
    expected_head: { ...expected_head, properties: { ...expected_head.properties, ...domainTapeFields } },
  };
  return immutableJson({ ...tool, inputSchema: { ...inputSchema, properties },
    description: description + ' Registered ledger identifiers: ' + Object.keys(domainTapeFields).join(', ') + '.' });
}

export const TOOLS = immutableJson([...CORE_TOOLS.map(withDomainSelectors), ...DOMAIN_TOOLS]);
const DOMAIN_TOOL_OPERATIONS = new Map(DOMAIN_OPERATIONS
  .map(op => [op.tool, op]));

// Ledger identifiers accepted by verify_tape_offline, with the ledger_type each one implies.
const OFFLINE_TAPE_LEDGERS = Object.freeze([
  ['mandate_id', 'mandates'],
  ['chain_id', 'provenance'],
  ['budget_id', 'privacy'],
  ['ledger_id', 'procurement'],
  ['baseline_id', 'policy_drift'],
  ['clearing_id', 'vcg_tax'],
  ['ceremony_id', 'threshold_custody'],
  ...DOMAIN_TAPE_LEDGERS.map(plugin => Object.freeze([plugin.idField, plugin.api])),
]);

// Options are forwarded untouched: the client fills in omitted ones and refuses an explicit null cursor.
function fetchLedgerTape(params, fetchTape) {
  if (params.genesis_anchored !== undefined && typeof params.genesis_anchored !== 'boolean') {
    return { ok: false, code: 'invalid_genesis_anchored', error: 'genesis_anchored must be a boolean.' };
  }
  return fetchTape({
    after: params.after,
    expected_prev_sha256: params.expected_prev_sha256,
    genesis_anchored: params.genesis_anchored,
  });
}

const SCHEMA_RESOURCE_META = Object.freeze({
  'ai-bom': ['AI-BOM Draft 2020-12 Schema', 'JSON Schema for Presencis AI-BOM (presencis-ai-bom-v1) documents.'],
  cbom: ['CBOM Draft 2020-12 Schema', 'JSON Schema for Presencis Cryptographic BOM (presencis-cbom-v1) documents.'],
  vsbom: ['VSBOM Draft 2020-12 Schema', 'JSON Schema for Presencis Verified Software BOM (presencis-vsbom-v1) documents.'],
  'living-vsbom': ['Living VSBOM 1.0 Draft 2020-12 Schema', 'JSON Schema for Presencis Living VSBOM 1.0 (presencis-living-vsbom-v1) ratchet revisions.'],
  'bom-composition': ['BOM Composition Draft 2020-12 Schema', 'JSON Schema for Presencis BOM Composition (presencis-bom-composition-v1) documents.'],
  'lip-compute': ['LIP-COMPUTE 1.0 Draft 2020-12 Schema', 'JSON Schema for Presencis LIP-COMPUTE 1.0 (presencis-lip-compute-v1) energy and parity telemetry.'],
  'metered-receipt': ['Metered Receipt 1.0 Draft 2020-12 Schema', 'JSON Schema for Presencis Metered Receipt 1.0 (presencis-metered-receipt-v1) non-custodial spend receipts.'],
});

export const RESOURCES = immutableJson([
  {
    uri: 'presencis://apis',
    name: 'Presencis Verification & Compute APIs Catalog',
    description: `Structured catalog of the ${LIVE_APIS.length} live api.presencis.dev APIs with their endpoints and MCP tools, the offline tools, and developer console links.`,
    mimeType: 'application/json',
  },
  {
    uri: 'presencis://keys',
    name: 'Presencis Verification API Public Keys',
    description: 'Validated /.well-known/presencis-verify-keys.json document containing active and retired Ed25519 + ML-DSA-65 keys.',
    mimeType: 'application/json',
  },
  {
    uri: 'presencis://openapi',
    name: 'Presencis Verification API OpenAPI 3.1.0 Spec',
    description: 'Machine-readable OpenAPI 3.1.0 contract from api.presencis.dev/v1/openapi.json.',
    mimeType: 'application/json',
  },
  ...SCHEMA_SLUGS.map((slug) => ({
    uri: `presencis://schemas/${slug}`,
    name: SCHEMA_RESOURCE_META[slug][0],
    description: SCHEMA_RESOURCE_META[slug][1],
    mimeType: 'application/json',
  })),
]);

export const PROMPTS = immutableJson([
  {
    name: 'integrate_bom_ci',
    description: 'Generate a CI/CD step that validates an AI-BOM, CBOM, VSBOM, CycloneDX, or SPDX file via api.presencis.dev and verifies the Ed25519 + ML-DSA-65 receipt offline.',
    arguments: [
      {
        name: 'bom_path',
        description: 'Path to the BOM JSON file in the repository (default: ./release-vsbom.json).',
        required: false,
      },
      {
        name: 'ci_platform',
        description: 'Target CI platform: github-actions, gitlab-ci, or generic-shell (default: github-actions).',
        required: false,
      },
    ],
  },
  {
    name: 'integrate_spend_mandate',
    description: 'Generate a non-custodial agent spend-mandate integration using open, reserve, settle, abort, refund, and offline-verified audit tape pagination.',
    arguments: [
      {
        name: 'language',
        description: 'Target language: typescript, python, or curl (default: typescript).',
        required: false,
      },
      {
        name: 'currency',
        description: 'ISO 4217 3-letter currency code (default: GBP).',
        required: false,
      },
    ],
  },
  {
    name: 'verify_release_pack',
    description: 'Walk through zero-network offline verification of a TFPAK001 signed release pack and saved dual-signed receipts with the pinned 128 KB WebAssembly verifier.',
    arguments: [
      {
        name: 'pack_path',
        description: 'Path to the .tfpak binary pack (default: ./dist/release.tfpak).',
        required: false,
      },
      {
        name: 'pins_path',
        description: 'Path to the publisher pins JSON file (default: ./publisher-pins.json).',
        required: false,
      },
    ],
  },
  {
    name: 'integrate_privacy_budget',
    description: 'Generate a fail-closed debit-before-release Renyi Differential Privacy budget workflow using privacy_create_budget, privacy_charge, and offline-verified privacy_tape.',
    arguments: [
      {
        name: 'budget_id',
        description: 'Target budget identifier (default: cohort-analytics-2026).',
        required: false,
      },
      {
        name: 'mechanism',
        description: 'DP mechanism: discrete_gaussian or discrete_laplace (default: discrete_gaussian).',
        required: false,
      },
    ],
  },
]);

// Exact canonical 179 ISO 4217 currency enum aligned with metered-receipt.schema.json and api.presencis.dev.
export const SUPPORTED_CURRENCIES = Object.freeze([
  'AED', 'AFN', 'ALL', 'AMD', 'AOA', 'ARS', 'AUD', 'AWG', 'AZN', 'BAM',
  'BBD', 'BDT', 'BGN', 'BHD', 'BIF', 'BMD', 'BND', 'BOB', 'BOV', 'BRL',
  'BSD', 'BTN', 'BWP', 'BYN', 'BZD', 'CAD', 'CDF', 'CHE', 'CHF', 'CHW',
  'CLF', 'CLP', 'CNY', 'COP', 'COU', 'CRC', 'CUP', 'CVE', 'CZK', 'DJF',
  'DKK', 'DOP', 'DZD', 'EGP', 'ERN', 'ETB', 'EUR', 'FJD', 'FKP', 'GBP',
  'GEL', 'GHS', 'GIP', 'GMD', 'GNF', 'GTQ', 'GYD', 'HKD', 'HNL', 'HTG',
  'HUF', 'IDR', 'ILS', 'INR', 'IQD', 'IRR', 'ISK', 'JMD', 'JOD', 'JPY',
  'KES', 'KGS', 'KHR', 'KMF', 'KPW', 'KRW', 'KWD', 'KYD', 'KZT', 'LAK',
  'LBP', 'LKR', 'LRD', 'LSL', 'LYD', 'MAD', 'MDL', 'MGA', 'MKD', 'MMK',
  'MNT', 'MOP', 'MRU', 'MUR', 'MVR', 'MWK', 'MXN', 'MXV', 'MYR', 'MZN',
  'NAD', 'NGN', 'NIO', 'NOK', 'NPR', 'NZD', 'OMR', 'PAB', 'PEN', 'PGK',
  'PHP', 'PKR', 'PLN', 'PYG', 'QAR', 'RON', 'RSD', 'RUB', 'RWF', 'SAR',
  'SBD', 'SCR', 'SDG', 'SEK', 'SGD', 'SHP', 'SLE', 'SOS', 'SRD', 'SSP',
  'STN', 'SVC', 'SYP', 'SZL', 'THB', 'TJS', 'TMT', 'TND', 'TOP', 'TRY',
  'TTD', 'TWD', 'TZS', 'UAH', 'UGX', 'USD', 'USN', 'UYI', 'UYU', 'UYW',
  'UZS', 'VED', 'VES', 'VND', 'VUV', 'WST', 'XAD', 'XAF', 'XAG', 'XAU',
  'XBA', 'XBB', 'XBC', 'XBD', 'XCD', 'XCG', 'XDR', 'XOF', 'XPD', 'XPF',
  'XPT', 'XSU', 'XTS', 'XUA', 'XXX', 'YER', 'ZAR', 'ZMW', 'ZWG',
]);
const SUPPORTED_CURRENCY_SET = new Set(SUPPORTED_CURRENCIES);

const TOOL_MAP = new Map(TOOLS.map((t) => [t.name, t]));
const PROMPT_MAP = new Map(PROMPTS.map((p) => [p.name, p]));

export function hasTool(name) {
  return TOOL_MAP.has(name);
}

export function hasPrompt(name) {
  return PROMPT_MAP.has(name);
}

function validatePromptArg(raw, label, fallback, allowedSet = null) {
  if (raw === undefined) return { ok: true, value: fallback };
  if (typeof raw !== 'string') {
    return { ok: false, message: `Invalid prompt argument ${label}: must be a string.` };
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 256 || /[\u0000-\u001f\u007f]/u.test(trimmed)) {
    return { ok: false, message: `Invalid prompt argument ${label}: must be 1..256 printable characters without control characters.` };
  }
  if (allowedSet && !allowedSet.has(trimmed)) {
    return { ok: false, message: `Invalid prompt argument ${label}: must be one of ${[...allowedSet].join(', ')}.` };
  }
  return { ok: true, value: trimmed };
}

export function getPrompt(name, args = {}, { scoped = false } = {}) {
  const prompt = PROMPT_MAP.get(name);
  if (!prompt) {
    return { ok: false, code: -32602, message: `Unknown prompt: ${name}` };
  }
  if (args !== undefined && !isPlainObject(args)) {
    return { ok: false, code: -32602, message: 'Invalid params: prompt arguments must be an object.' };
  }
  const params = args ?? {};
  const declared = new Set((prompt.arguments ?? []).map((a) => a.name));
  if (Object.keys(params).some((k) => !declared.has(k))) {
    return { ok: false, code: -32602, message: `Unexpected prompt argument(s) for ${name}. Accepted: ${[...declared].join(', ')}.` };
  }

  if (name === 'integrate_bom_ci') {
    const bomPath = validatePromptArg(params.bom_path, 'bom_path', './release-vsbom.json');
    if (!bomPath.ok) return { ok: false, code: -32602, message: bomPath.message };
    const platform = validatePromptArg(
      params.ci_platform,
      'ci_platform',
      'github-actions',
      new Set(['github-actions', 'gitlab-ci', 'generic-shell']),
    );
    if (!platform.ok) return { ok: false, code: -32602, message: platform.message };
    return {
      ok: true,
      description: prompt.description,
      messages: [{
        role: 'user',
        content: {
          type: 'text',
          text: [
            `Integrate Presencis BOM verification into a ${platform.value} pipeline for ${bomPath.value}.`,
            'Follow these steps using the connected presencis MCP server:',
            scoped ? '1. Use list_apis with operation verify_bom and read the relevant schema resource.'
              : '1. Read presencis://openapi and the relevant presencis://schemas/{ai-bom,cbom,vsbom,living-vsbom,bom-composition} resource.',
            '2. Verify the target BOM file using verify_bom (pass raw_json when validating CycloneDX or SPDX files so exact file bytes bind the inventory Merkle root).',
            '3. Generate a pipeline job that runs "npx -y @presencis/mcp verify-bom <path>" (or preinstalled "presencis-mcp verify-bom <path>"), saves the dual-signed Ed25519 + ML-DSA-65 receipt as a build artifact, and fails the pipeline if exit code != 0.',
            '4. Keep PRESENCIS_API_KEY strictly in CI secrets (optional for public sandbox; a key is metered by its own allowance instead of the anonymous 100 attempted calls a day, and is required for Living VSBOM ratchet appends via ratchet-append).',
          ].join('\n'),
        },
      }],
    };
  }

  if (name === 'integrate_spend_mandate') {
    const lang = validatePromptArg(
      params.language,
      'language',
      'typescript',
      new Set(['typescript', 'python', 'curl']),
    );
    if (!lang.ok) return { ok: false, code: -32602, message: lang.message };
    const currency = validatePromptArg(params.currency, 'currency', 'GBP');
    if (!currency.ok) return { ok: false, code: -32602, message: currency.message };
    if (!SUPPORTED_CURRENCY_SET.has(currency.value)) {
      return { ok: false, code: -32602, message: `Invalid prompt argument currency: "${currency.value}" is not in the canonical API ISO 4217 currency set (e.g. GBP, EUR, USD).` };
    }
    return {
      ok: true,
      description: prompt.description,
      messages: [{
        role: 'user',
        content: {
          type: 'text',
          text: [
            `Build a ${lang.value} integration for the Presencis Non-Custodial Spend Mandate API (${currency.value}, integer minor units only).`,
            'Follow these steps using the connected presencis MCP server:',
            scoped ? '1. Use list_apis with each mandate operation and read presencis://schemas/metered-receipt.'
              : '1. Read presencis://openapi and presencis://schemas/metered-receipt to inspect exact request and receipt schemas.',
            '2. Implement the fail-closed reservation lifecycle: mandate_open (non_custodial: true, integer cap_minor_units) -> mandate_reserve (worst_case_minor_units before dispatching paid work) -> mandate_settle (actual_minor_units on completion) or mandate_abort (on failure) -> optional mandate_refund.',
            '3. Read PRESENCIS_API_KEY strictly from the environment (Licensed Tier-1 key); never hardcode or log it.',
            '4. Fetch audit pages via HTTP GET /v1/mandates/{id}/tape?after=0 (the HTTP endpoint accepts only the after cursor query parameter), following next_after until null.',
            '5. Verify each saved tape page offline with local JCS + chain_prev_sha256 continuity checks and WASM Ed25519 + ML-DSA-65 verification via "presencis-mcp verify-tape <file> --mandate <id> --keys <keys.json> --after <N> --prev <prev_receipt_sha256>" (or pass expected_prev_sha256 to the local mandate_tape MCP tool).',
          ].join('\n'),
        },
      }],
    };
  }

  if (name === 'verify_release_pack') {
    const packPath = validatePromptArg(params.pack_path, 'pack_path', './dist/release.tfpak');
    if (!packPath.ok) return { ok: false, code: -32602, message: packPath.message };
    const pinsPath = validatePromptArg(params.pins_path, 'pins_path', './publisher-pins.json');
    if (!pinsPath.ok) return { ok: false, code: -32602, message: pinsPath.message };
    return {
      ok: true,
      description: prompt.description,
      messages: [{
        role: 'user',
        content: {
          type: 'text',
          text: [
            `Set up zero-network offline verification for TFPAK001 pack ${packPath.value} against publisher pins ${pinsPath.value}.`,
            'Follow these steps:',
            '1. Online build/preparation (once while connected): install @presencis/mcp into the runner image (npm install -g @presencis/mcp) and, if you will also verify saved API receipts offline, snapshot the public key registry once ("presencis-mcp keys > ./presencis-verify-keys.json").',
            '2. Air-gapped zero-network pack verification: for interactive packs up to ~11 MiB over MCP stdio, call verify_tfpak_offline with strict canonical base64 pack bytes and publisher pins; for CI or packs up to 64 MiB payload, run the preinstalled local binary directly ("presencis-mcp verify-tfpak-offline <pack> <pins>", avoiding npx).',
            '3. Confirm all five independent verdicts (signature Ed25519 + ML-DSA-65, chunk integrity, publisher trust, custody, and policy eligibility) inside the pinned 128 KB presencis-verify.wasm binary.',
            '4. Air-gapped zero-network receipt audit: verify previously saved API receipts against the committed keys snapshot via "presencis-mcp verify-receipt <file> --keys ./presencis-verify-keys.json". A saved compute response must still hold everything returned beside its receipt; add --receipt-only only when you mean to check the receipt alone. To check that it answers a certain request, add --expected-operation <api-slug> and --request-file <request.json>; without them the result says request_binding_checked: false.',
          ].join('\n'),
        },
      }],
    };
  }

  if (name === 'integrate_privacy_budget') {
    const budgetId = validatePromptArg(params.budget_id, 'budget_id', 'cohort-analytics-2026');
    if (!budgetId.ok) return { ok: false, code: -32602, message: budgetId.message };
    const mechanism = validatePromptArg(
      params.mechanism,
      'mechanism',
      'discrete_gaussian',
      new Set(['discrete_gaussian', 'discrete_laplace']),
    );
    if (!mechanism.ok) return { ok: false, code: -32602, message: mechanism.message };
    return {
      ok: true,
      description: prompt.description,
      messages: [{
        role: 'user',
        content: {
          type: 'text',
          text: [
            `Build a debit-before-release Renyi-DP privacy budget workflow for "${budgetId.value}" using mechanism "${mechanism.value}".`,
            'Follow these steps using the connected presencis MCP server:',
            scoped ? '1. Use list_apis with privacy_create_budget, privacy_charge, or privacy_tape for the exact request schema.'
              : '1. Read presencis://openapi to inspect /v1/privacy/budgets, /v1/privacy/budgets/{budget_id}/charge, and /v1/privacy/budgets/{budget_id}/tape.',
            '2. Open the immutable budget once via privacy_create_budget with explicit epsilon_max and delta_max.',
            '3. Ensure neighboring query answers differ on an integer lattice and draw fresh independent discrete noise per release; before releasing any aggregate, call privacy_charge with a unique operation_id and exact integer rational noise multiplier (sigma_num / sigma_den) plus sensitivity, abort data release on HTTP 409 privacy_budget_exhausted, and never emit fresh noisy output on idempotent retries.',
            '4. Fetch pages via privacy_tape, archive the saved tape and trusted terminal head receipt, and verify offline with zero network egress via verify_tape_offline (passing budget_id and expected_head) or CLI: presencis-mcp verify-tape ./privacy-tape.json --budget <id> --head ./head.json --keys ./keys.json.',
          ].join('\n'),
        },
      }],
    };
  }

  return { ok: false, code: -32602, message: `Unknown prompt: ${name}` };
}

export function apiDiscovery(client, view) {
  const result = client.listApis();
  if (!Array.isArray(result?.apis)) return result;
  return {
    ...result,
    apis: result.apis.filter(row => !view?.suite || view.catalog.forSuite(view.suite).some(op => op.api === row.slug))
      .map(row => ({ ...row, credits_by_tool: Object.fromEntries(row.mcp_tools
        .map(tool => [tool, OPERATION_CATALOG.creditsFor(tool)])) })),
  };
}

export async function dispatchTool(client, name, args, {
  requestText, receiptText, artifactText, idempotencyKey, view, accountSubmission,
} = {}) {
  const tool = TOOL_MAP.get(name);
  if (!tool) return null;
  const params = args === undefined ? {} : args;
  if (!isPlainObject(params)) {
    return { ok: false, code: 'invalid_argument', error: 'Tool arguments must be a JSON object.' };
  }
  const allowedKeys = name === 'list_apis' && view?.suite ? ['operation'] : Object.keys(tool.inputSchema?.properties ?? {});
  if (Object.keys(params).some((k) => !allowedKeys.includes(k))) {
    // Fixed text per tool: a supplied name can itself be a secret, so it is never quoted back.
    return {
      ok: false,
      code: 'unexpected_argument',
      error: `Unexpected argument(s) for ${name}. Accepted: ${allowedKeys.join(', ') || 'none'}. Never pass API keys in tool arguments; configure PRESENCIS_API_KEY in the server environment.`,
    };
  }

  if (idempotencyKey !== undefined) {
    if (!OPERATION_CATALOG.find(name)) return { ok: false, code: 'invalid_idempotency_key', error: 'A hosted submission is required.' };
    if (getClientAgentOptions(client) !== undefined) {
      client = deriveClientView(client, { idempotencyKey });
    } else {
      if (typeof client.withIdempotencyKey !== 'function') throw new TypeError('Invalid agent configuration.');
      client = client.withIdempotencyKey(idempotencyKey);
    }
  }
  if (accountSubmission) {
    if (getClientAgentOptions(client) !== undefined) {
      client = deriveClientView(client, { accountSubmission });
    } else if (typeof client.observedBy === 'function') {
      client = client.observedBy(undefined, accountSubmission);
    }
  }
  switch (name) {
    case 'list_apis':
      if (view?.suite && Object.hasOwn(params, 'operation')) {
        const resolved = view.resolveOperation(params.operation);
        if (resolved.code) return { ok: false, code: resolved.code };
        return { ok: true, ...view.describe(resolved.operation, true) };
      }
      return apiDiscovery(client, view);
    case 'api_health':
      return client.health();
    case 'whoami':
      return client.whoami();
    case 'verify_bom': {
      const hasDoc = Object.hasOwn(params, 'document');
      const hasRaw = Object.hasOwn(params, 'raw_json');
      if (hasDoc === hasRaw) {
        return { ok: false, code: 'invalid_argument', error: 'Supply exactly one of document (JSON object) or raw_json (exact UTF-8 JSON string).' };
      }
      return client.verifyBom(hasRaw ? params.raw_json : params.document);
    }
    case 'attest_compute':
      return client.attestCompute(params.document);
    case 'verify_tfpak':
      return client.verifyTfpak({
        pack_base64: params.pack_base64,
        pins: params.pins,
        require_human_crafted: params.require_human_crafted ?? true,
      });
    case 'ratchet_append':
      return client.ratchetAppend(params.document);
    case 'ratchet_head':
      return client.ratchetHead(params.subject);
    case 'mandate_open':
      return client.mandateOpen({
        mandate_id: params.mandate_id,
        principal_id_hash: params.principal_id_hash,
        currency: params.currency,
        cap_minor_units: params.cap_minor_units,
        non_custodial: params.non_custodial ?? true,
      });
    case 'mandate_reserve':
      return client.mandateReserve(params.mandate_id, {
        reservation_id: params.reservation_id,
        worst_case_minor_units: params.worst_case_minor_units,
      });
    case 'mandate_settle':
      return client.mandateSettle(params.mandate_id, {
        reservation_id: params.reservation_id,
        actual_minor_units: params.actual_minor_units,
      });
    case 'mandate_abort':
      return client.mandateAbort(params.mandate_id, {
        reservation_id: params.reservation_id,
      });
    case 'mandate_refund':
      return client.mandateRefund(params.mandate_id, {
        reservation_id: params.reservation_id,
      });
    case 'mandate_tape':
      return fetchLedgerTape(params, (opts) => client.mandateTape(params.mandate_id, opts));
    case 'verify_receipt_offline': {
      const numberRefusal = savedReceiptNumberRefusal(params.receipt, params.expected_operation, receiptText, { isArtifact: false });
      if (numberRefusal !== null) return numberRefusal;
      // Use the raw request text so its own operation can check number tokens before rounding.
      if (requestText !== undefined) {
        const { error } = readExpectedDocument(requestText, params.expected_operation, params.receipt);
        if (error !== null) return bindingArgumentRefusal(error);
      }
      // Only an omitted receipt_only means the default. Anything but a real boolean is refused, never coerced.
      if (params.receipt_only !== undefined && typeof params.receipt_only !== 'boolean') {
        return { ok: false, code: 'invalid_argument', error: 'receipt_only must be a boolean.' };
      }
      const receiptOnly = params.receipt_only === true;
      const hasArtifacts = Object.hasOwn(params, 'artifacts') && params.artifacts !== undefined;
      if (hasArtifacts && (!isPlainObject(params.artifacts) ||
          Object.keys(params.artifacts).some((field) => !SIDE_ARTIFACTS.includes(field)))) {
        return {
          ok: false,
          code: 'invalid_argument',
          error: `artifacts must be an object with members from: ${SIDE_ARTIFACTS.join(', ')}.`,
        };
      }
      if (receiptOnly && hasArtifacts) {
        return {
          ok: false,
          code: 'invalid_argument',
          error: 'receipt_only: true checks no artifacts. Omit artifacts, or omit receipt_only to have them checked.',
        };
      }
      if (hasArtifacts) {
        const artifactRefusal = savedReceiptNumberRefusal(params.receipt, params.expected_operation, artifactText, { isArtifact: true });
        if (artifactRefusal !== null) return artifactRefusal;
      }
      let keysDoc = params.keys_document;
      if (!keysDoc) {
        if (params.fetch_keys === true) {
          const fetched = await client.getKeysDocument({ forceRefresh: false });
          if (!fetched.ok) return { ok: false, code: fetched.code, error: fetched.error };
          keysDoc = fetched.keys_document;
        } else {
          return {
            ok: false,
            code: 'missing_keys_document',
            error: 'Supply keys_document for zero-network offline verification, or set fetch_keys: true to fetch /.well-known/presencis-verify-keys.json.',
          };
        }
      }
      const hasEventReceipt = Object.hasOwn(params, 'event_receipt') && params.event_receipt !== undefined;
      if (hasEventReceipt && !isPlainObject(params.event_receipt)) {
        return {
          ok: false,
          code: 'invalid_event_receipt',
          reason: 'event_receipt must be a JSON provenance_event receipt object (omit when not binding an event).',
        };
      }
      const { error: bindingError, binding } = savedRequestBinding(params.receipt, params.expected_operation, params.expected_document);
      if (bindingError !== null) return bindingArgumentRefusal(bindingError);
      const receiptRes = await verifyApiReceipt(params.receipt, keysDoc, {
        expectedKeyId: params.expected_key_id ?? null,
        keyIdPolicy: params.key_id_policy ?? 'body',
      });
      // Nothing was held to a request yet, whether or not one was supplied.
      if (!receiptRes.ok) {
        const { code, reason, wasmSha256, checks } = receiptRes;
        return { ok: false, code, reason, wasmSha256, checks, request_binding_checked: false };
      }
      const savedRes = verifySavedArtifacts(receiptRes, params.receipt, hasArtifacts ? params.artifacts : {}, { receiptOnly, binding });
      if (!savedRes.ok) return savedRes;
      if (hasEventReceipt) {
        if (params.receipt?.kind !== 'provenance_inclusion_proof') {
          return {
            ok: false,
            code: 'incompatible_receipt_kind',
            reason: 'event_receipt binding requires a provenance_inclusion_proof receipt.',
          };
        }
        const evSigRes = await verifyApiReceipt(params.event_receipt, keysDoc, { keyIdPolicy: 'body' });
        if (!evSigRes.ok) {
          return {
            ok: false,
            code: evSigRes.code,
            reason: `Expected event receipt failed verification: ${evSigRes.reason}`,
          };
        }
      }
      if (params.receipt?.kind === 'provenance_inclusion_proof') {
        const pathRes = verifyProvenanceProofReceipt(params.receipt, hasEventReceipt ? params.event_receipt : undefined);
        if (!pathRes.ok) return { ok: false, code: pathRes.code, reason: pathRes.reason };
        return { ...savedRes, merkle: pathRes };
      }
      if (params.receipt?.kind === 'provenance_event') {
        if (computeProvenanceLeafHash(params.receipt) !== params.receipt.leaf_sha256) {
          return { ok: false, code: 'leaf_hash_mismatch', reason: 'Provenance event receipt leaf_sha256 disagrees with canonical RFC 6962 leaf digest.' };
        }
      }
      return savedRes;
    }
    case 'verify_tape_offline': {
      let keysDoc = params.keys_document;
      if (!keysDoc) {
        if (params.fetch_keys === true) {
          const fetched = await client.getKeysDocument({ forceRefresh: false });
          if (!fetched.ok) return { ok: false, code: fetched.code, error: fetched.error };
          keysDoc = fetched.keys_document;
        } else {
          return {
            ok: false,
            code: 'missing_keys_document',
            error: 'Supply keys_document for zero-network offline tape verification, or set fetch_keys: true to fetch /.well-known/presencis-verify-keys.json.',
          };
        }
      }
      // Only an omitted cursor means genesis; an explicit null stays null and the verifier refuses it.
      const after = params.after === undefined ? 0 : params.after;
      // Presence decides, not truthiness: a second identifier is refused even when it is null or empty.
      const provided = OFFLINE_TAPE_LEDGERS.filter(([field]) => Object.hasOwn(params, field) && params[field] !== undefined);
      if (provided.length !== 1) {
        return {
          ok: false,
          code: 'invalid_argument',
          error: `Supply exactly one of ${OFFLINE_TAPE_LEDGERS.map(([field]) => field).join(', ')}.`,
        };
      }
      const [idField, inferredType] = provided[0];
      const entityId = params[idField];
      if (params.ledger_type && params.ledger_type !== inferredType) {
        return {
          ok: false,
          code: 'invalid_argument',
          error: `ledger_type=${params.ledger_type} disagrees with supplied identifier (${inferredType}).`,
        };
      }
      const hasGenesisAnchored = Object.hasOwn(params, 'genesis_anchored') && params.genesis_anchored !== undefined;
      if (hasGenesisAnchored && typeof params.genesis_anchored !== 'boolean') {
        return {
          ok: false,
          code: 'invalid_genesis_anchored',
          error: 'genesis_anchored must be a boolean.',
        };
      }
      const hasExpectedTenant = Object.hasOwn(params, 'expected_tenant_id') && params.expected_tenant_id !== undefined;
      const hasExpectedHead = Object.hasOwn(params, 'expected_head') && params.expected_head !== undefined;
      if (idField !== 'mandate_id') {
        // verifySequentialTape applies the canonical receipt kinds for idField itself.
        return verifySequentialTape(params.tape, keysDoc, {
          idField,
          expectedId: entityId,
          after,
          expectedPrevSha256: params.expected_prev_sha256 ?? null,
          expectedTenantId: hasExpectedTenant ? params.expected_tenant_id : undefined,
          genesisAnchored: hasGenesisAnchored ? params.genesis_anchored : (after === 0),
          nextAfter: params.next_after,
          expectedHead: hasExpectedHead ? params.expected_head : undefined,
        });
      }
      if (hasExpectedHead || hasExpectedTenant) {
        return {
          ok: false,
          code: 'unsupported_mandate_option',
          error: 'expected_head and expected_tenant_id are not supported with mandate_id (mandate receipts do not carry tenant_id or sequential checkpoints).',
        };
      }
      return verifyApiTape(params.tape, params.key_ids, keysDoc, {
        mandateId: entityId,
        after,
        expectedPrevSha256: params.expected_prev_sha256 ?? null,
        genesisAnchored: hasGenesisAnchored ? params.genesis_anchored : (after === 0),
        nextAfter: params.next_after,
      });
    }
    case 'verify_tfpak_offline': {
      const packBytes = decodeStrictBase64(params.pack_base64);
      if (!packBytes) {
        return { ok: false, code: 'invalid_pack_base64', error: 'pack_base64 must be a strict canonical base64 string.' };
      }
      if (packBytes.byteLength > MAX_MCP_OFFLINE_TFPAK_BYTES) {
        return {
          ok: false,
          code: 'pack_too_large_for_mcp',
          error: `MCP stdio verify_tfpak_offline supports raw packs up to ${MAX_MCP_OFFLINE_TFPAK_BYTES} bytes (~11 MiB). For packs up to 64 MiB, run the preinstalled local CLI: presencis-mcp verify-tfpak-offline <pack> <pins>.`,
        };
      }
      return verifyTfpakOffline(packBytes, params.pins, {
        requireHumanCrafted: params.require_human_crafted ?? true,
      });
    }
    case 'sign_release':
      return client.signRelease(params.document);
    case 'verify_causal':
      return client.verifyCausal(params.document);
    case 'provenance_append':
      return client.provenanceAppend(params.chain_id, params.document);
    case 'provenance_head':
      return client.provenanceHead(params.chain_id);
    case 'provenance_tape':
      return fetchLedgerTape(params, (opts) => client.provenanceTape(params.chain_id, opts));
    case 'provenance_proof':
      return client.provenanceProof(params.chain_id, params.seq);
    case 'privacy_create_budget':
      return client.privacyCreateBudget(params.document);
    case 'privacy_charge':
      return client.privacyCharge(params.budget_id, params.document);
    case 'privacy_tape':
      return fetchLedgerTape(params, (opts) => client.privacyTape(params.budget_id, opts));
    case 'verify_attestation':
      return client.verifyAttestation(params.document);
    case 'procurement_screen':
      return client.procurementScreen(params.ledger_id, params.document);
    case 'procurement_head':
      return client.procurementHead(params.ledger_id);
    case 'procurement_tape':
      return fetchLedgerTape(params, (opts) => client.procurementTape(params.ledger_id, opts));
    case 'policy_create_baseline':
      return client.policyCreateBaseline(params.document);
    case 'policy_check_drift':
      return client.policyCheckDrift(params.baseline_id, params.document);
    case 'policy_tape':
      return fetchLedgerTape(params, (opts) => client.policyTape(params.baseline_id, opts));
    case 'vcg_clear':
      return client.vcgClear(params.clearing_id, params.document);
    case 'spatial_tax_calculate':
      return client.spatialTaxCalculate(params.clearing_id, params.document);
    case 'commerce_tape':
      return fetchLedgerTape(params, (opts) => client.commerceTape(params.clearing_id, opts));
    case 'custody_open_ceremony':
      return client.custodyOpenCeremony(params.document);
    case 'custody_approve_ceremony':
      return client.custodyApproveCeremony(params.ceremony_id, params.document);
    case 'custody_tape':
      return fetchLedgerTape(params, (opts) => client.custodyTape(params.ceremony_id, opts));
    case 'scrub_pii':
      return client.scrubPii(params.document);
    case 'disperse_erasure':
      return client.disperseErasure(params.document);
    case 'reconstruct_erasure':
      return client.reconstructErasure(params.document);
    case 'resolve_residency':
      return client.resolveResidency(params.document);
    case 'export_siem':
      return client.exportSiem(params.document);
    case 'resolve_kyb':
      return client.resolveKyb(params.document);
    case 'screen_polypharmacy':
      return client.screenPolypharmacy(params.document);
    case 'triage_clinical':
      return client.triageClinical(params.document);
    case 'propagate_reg_impact':
      return client.propagateRegImpact(params.document);
    case 'report_fairness':
      return client.reportFairness(params.document);
    case 'compare_vendor_matrix':
      return client.compareVendorMatrix(params.document);
    case 'compile_knowledge_pack':
      return client.compileKnowledgePack(params.document);
    case 'review_ai_proposal':
      return client.reviewAiProposal(params.document);
    case 'route_duty_escalation':
      return client.routeDutyEscalation(params.document);
    case 'assess_ehds_access':
      return client.assessEhdsAccess(params.document);
    case 'check_life_safety_redirect':
      return client.checkLifeSafetyRedirect(params.document);
    case 'screen_model_admission':
      return client.screenModelAdmission(params.document);
    case 'audit_pqc_cbom':
      return client.auditPqcCbom(params.document);
    case 'analyze_graph_phi':
      return client.analyzeGraphPhi(params.document);
    case 'evaluate_decision_gate':
      return client.evaluateDecisionGate(params.document);
    case 'audit_spreadsheet':
      return client.auditSpreadsheet(params.document);
    case 'quarantine_document':
      return client.quarantineDocument(params.document);
    case 'check_payee_shield':
      return client.checkPayeeShield(params.document);
    case 'check_sovereignty_dial':
      return client.checkSovereigntyDial(params.document);
    case 'audit_commerce_margin':
      return client.auditCommerceMargin(params.document);
    case 'check_decimal_migration':
      return client.checkDecimalMigration(params.document);
    case 'check_agent_shield':
      return client.checkAgentShield(params.document);
    case 'plan_causal_undo':
      return client.planCausalUndo(params.document);
    case 'arbitrate_decision':
      return client.arbitrateDecision(params.document);
    case 'plan_token_diet':
      return client.planTokenDiet(params.document);
    case 'verify_licence':
      return client.verifyLicence(params.document);
    case 'replay_policy':
      return client.replayPolicy(params.document);
    case 'audit_wasm_bounds':
      return client.auditWasmBounds(params.document);
    case 'check_command_grammar':
      return client.checkCommandGrammar(params.document);
    case 'audit_model_header':
      return client.auditModelHeader(params.document);
    case 'guard_wire_frame':
      return client.guardWireFrame(params.document);
    case 'gate_dicom_phi':
      return client.gateDicomPhi(params.document);
    case 'verify_tpm_quote':
      return client.verifyTpmQuote(params.document);
    case 'gate_fhir_bundle':
      return client.gateFhirBundle(params.document);
    case 'grade_sbom_cra':
      return client.gradeSbomCra(params.document);
    case 'audit_proof_axioms':
      return client.auditProofAxioms(params.document);
    case 'resolve_control_evidence':
      return client.resolveControlEvidence(params.document);
    case 'screen_procurement_awards':
      return client.screenProcurementAwards(params.document);
    case 'monitor_optimality_drift':
      return client.monitorOptimalityDrift(params.document);
    case 'reconcile_shadow_ai':
      return client.reconcileShadowAi(params.document);
    case 'assemble_board_pack':
      return client.assembleBoardPack(params.document);
    case 'verify_snomed_subsumption':
      return client.verifySnomedSubsumption(params.document);
    default: {
      const op = DOMAIN_TOOL_OPERATIONS.get(name);
      if (!op) return null;
      if (op.idField === undefined || op.location === 'root') return client[op.method](params.document);
      const id = params[op.idField];
      if (op.action === 'tape') return fetchLedgerTape(params, opts => client[op.method](id, opts));
      return op.location === 'member' ? client[op.method](id, params.document) : client[op.method](id);
    }
  }
}

export async function readResource(client, uri, view = undefined) {
  if (uri === 'presencis://apis') {
    return {
      ok: true,
      contents: [{
        uri,
        mimeType: 'application/json',
        text: JSON.stringify(apiDiscovery(client, view), null, 2),
      }],
    };
  }
  if (uri === 'presencis://keys') {
    const res = await client.getKeysDocument({ forceRefresh: false });
    if (!res.ok) return { ok: false, code: -32000, message: res.error };
    return {
      ok: true,
      contents: [{
        uri,
        mimeType: 'application/json',
        text: JSON.stringify(res.keys_document, null, 2),
      }],
    };
  }
  if (uri === 'presencis://openapi') {
    const res = await client.getOpenApiDocument();
    if (!res.ok) return { ok: false, code: -32000, message: res.error };
    return {
      ok: true,
      contents: [{
        uri,
        mimeType: 'application/json',
        text: JSON.stringify(res.openapi, null, 2),
      }],
    };
  }
  const SCHEMA_URI_PREFIX = 'presencis://schemas/';
  if (uri.startsWith(SCHEMA_URI_PREFIX)) {
    const slug = uri.slice(SCHEMA_URI_PREFIX.length);
    if (!SCHEMA_SLUGS.includes(slug)) {
      return { ok: false, code: -32002, message: `Unknown resource URI: ${uri}` };
    }
    const res = await client.getSchemaDocument(slug);
    if (!res.ok) return { ok: false, code: -32000, message: res.error };
    return {
      ok: true,
      contents: [{
        uri,
        mimeType: 'application/json',
        text: JSON.stringify(res.schema, null, 2),
      }],
    };
  }
  return { ok: false, code: -32002, message: `Unknown resource URI: ${uri}` };
}
