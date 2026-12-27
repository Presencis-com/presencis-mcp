# Presencis Global API Platform (`@presencis/mcp`)

**Deterministic solvers, AI agent guardrails, one-command repository & MCP perimeter auditing, and a fail-closed MCP firewall with cryptographic flight recording** — accessible natively over the **Model Context Protocol (MCP)** (`stdio`) or as a **headless CLI** (`npx -y @presencis/mcp`), with automatic offline **Ed25519 + NIST FIPS 204 ML-DSA-65** signature verification inside a pinned 128 KB WebAssembly verifier (`@presencis/verify`).

[![npm @presencis/mcp](https://img.shields.io/npm/v/@presencis/mcp?label=%40presencis%2Fmcp)](https://www.npmjs.com/package/@presencis/mcp)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Presencis Global API Platform MCP server](https://glama.ai/mcp/servers/Presencis-com/presencis-mcp/badges/score.svg)](https://glama.ai/mcp/servers/Presencis-com/presencis-mcp)

---

## What's New in `v0.9.0`

### 1. One-Command Repository & MCP Perimeter Audit (`audit`)
Run a zero-signup audit over any repository — checking package manifests / BOMs, declared post-quantum cryptography (CycloneDX 1.6 PQC CBOM), `.safetensors` model headers, and MCP server configurations — with strict local-only credential detection and automatic offline verification of every dual-signed receipt:

```bash
# Audit the current directory (public sandbox, no API key required; zero source code or model weights uploaded)
npx -y @presencis/mcp audit .

# Human-readable summary + complete signed audit bundle on disk
npx -y @presencis/mcp audit . --format text --out ./presencis-audit.json

# Strict zero-network local extraction & credential scan
npx -y @presencis/mcp audit . --offline

# Generate a ready-to-commit GitHub Actions verification workflow (.github/workflows/presencis-verify.yml)
npx -y @presencis/mcp audit --write-ci
```

### 2. Universal Fail-Closed MCP Firewall & Cryptographic Flight Recorder (`proxy`, `verify-session-tape`, `undo`)
Put `presencis-mcp proxy` in front of **any** stdio MCP server to enforce fail-closed tool-manifest pinning, pre-execution command/egress/secret shielding, serialized per-resource writes, and a hash-chained cryptographic flight recorder (`.ptape`) with selective multi-agent undo planning:

```bash
# Wrap any stdio MCP server with fail-closed shielding and hash-chained flight recording
npx -y @presencis/mcp proxy \
  --policy ./firewall.json \
  --tool-pins ./server.pins.json \
  --tape ./session.ptape.json \
  -- npx -y @modelcontextprotocol/server-filesystem .

# Verify the session tape hash chain and every dual-signed shield receipt completely offline
presencis-mcp verify-session-tape ./session.ptape.json --keys ./presencis-verify-keys.json

# Compute a signed selective rollback plan for one agent while preserving sibling agents' work
presencis-mcp undo ./session.ptape.json --agent default-agent --out ./undo-plan.json
```

- **Rug-pull protection:** SHA-256 pins every tool's canonical name, description, input schema, and annotations (`--write-pins` / `--tool-pins`, or session-first pin). Any changed or unexpected tool locks the session immediately and blocks all subsequent tool calls.
- **Fail-closed pre-execution gating:** Every `tools/call` is evaluated against [Agent Command, Egress & Secret Shield](https://presencis.dev/apis/agent-shield/) (or identically on your own machine with `--offline-policy` and zero network calls). Unreachable APIs, unverified signatures, or malformed frames deny cleanly (`-32001` / `-32603`) and never pass through.
- **Tamper-evident `.ptape` flight recorder & selective multi-agent undo:** Writes to the same resource (including symlinks and `#field` sub-resources) are serialized deterministically, recorded with chained downstream outcomes, verified offline in 128 KB WASM, and fed into [Selective Multi-Agent Undo Planner](https://presencis.dev/apis/causal-undo/) (`rollback_executed: false` — your runtime executes each verified reversal step).

---

## Why Engineering & Security Teams Choose `@presencis/mcp`

- **One install, full deterministic platform:** Connect Claude Code, Codex CLI, Cursor, Windsurf, Claude Desktop, or Gemini CLI to **43 live APIs across 71 MCP tools** (release `0.9.0`) — plus local repository auditing and a universal MCP firewall proxy.
- **Zero-signup public sandbox:** 35 stateless APIs, `audit`, `proxy`, and all offline verification tools work immediately with no account or API key required. Unlock higher Compute Credit pools and 8 persistent sovereign custody ledgers (EU-resident live today; US & additional regions via enterprise residency plans) with a `PRESENCIS_API_KEY`.
- **Automatic offline post-quantum verification:** Every signed receipt from `api.presencis.dev` carries both classical **Ed25519** and post-quantum **NIST FIPS 204 ML-DSA-65** signatures over a fixed domain prefix concatenated with the SHA-256 digest of the RFC 8785 JCS canonical receipt payload — automatically verified locally inside the pinned `128,499 B` zero-import WebAssembly module (`@presencis/verify`, `SHA-256: 523cf4ee412363ed66595c11b78b08836f58504d069dc6fd1eeb9d21e1314d71`).
- **Zero lock-in, open standards:** Published Draft 2020-12 JSON Schemas ([SchemaStore `#7009`](https://github.com/SchemaStore/schemastore/pull/7009)), archival Zenodo DOIs, Apache-2.0 offline verifiers, and direct procurement.
- **Built for strict security perimeters:** Native Node.js 20+ ESM with a single dependency (`@presencis/verify`), strict environment-only `PRESENCIS_API_KEY` handling (never passed through LLM tool arguments or forwarded to proxied child servers; HTTP redirects rejected), exact-integer input validation (never silently rounded), and automatic local SHA-256 verification of digest-bound side artifacts (redacted text, CBOMs, shards, packs, review envelopes).

---

## 30-Second Quickstart — MCP Clients

### Claude Code

```bash
claude mcp add presencis -- npx -y @presencis/mcp
```

With an optional API key (free 14-day evaluation key from [console.presencis.dev/login](https://console.presencis.dev/login) for higher stateless quotas, or a **Licensed Tier-1 key** from [presencis.dev/licensing/#offer-desk](https://presencis.dev/licensing/#offer-desk) for persistent sovereign custody ledgers):

```bash
# Export PRESENCIS_API_KEY in your shell profile or secrets manager first
claude mcp add presencis -e 'PRESENCIS_API_KEY=${PRESENCIS_API_KEY}' -- npx -y @presencis/mcp
```

### Codex CLI (`~/.codex/config.toml`)

```toml
[mcp_servers.presencis]
command = "npx"
args = ["-y", "@presencis/mcp"]
# Optional: evaluation key (stateless APIs) or Licensed Tier-1 key (sovereign custody ledgers)
# env = { PRESENCIS_API_KEY = "pk_live_..." }
```

### Cursor / Windsurf / Claude Desktop / Gemini CLI (`mcp.json`)

```json
{
  "mcpServers": {
    "presencis": {
      "command": "npx",
      "args": ["-y", "@presencis/mcp"]
    }
  }
}
```

### Wrapping Any Existing MCP Server Through the Firewall (`mcp.json`)

```json
{
  "mcpServers": {
    "files": {
      "command": "npx",
      "args": [
        "-y", "@presencis/mcp", "proxy",
        "--policy", "/work/project/firewall.json",
        "--tool-pins", "/work/project/files.pins.json",
        "--tape", "/work/project/tapes/{session}.ptape.json",
        "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/work/project"
      ]
    }
  }
}
```

*(Add `--offline-policy` inside `args` to apply the exact same firewall rules locally with zero network egress.)*

---

## Core Capability Domains

| Domain | What You Can Automate Today | Key Tools / Commands |
| :--- | :--- | :--- |
| **MCP Firewall, Repo Audit & Agent Guardrails** | Repo & MCP perimeter audit, fail-closed MCP firewall proxy with rug-pull pinning and `.ptape` flight recording, formally verified decision gates (`DECISION-GATE 1.0`), pre-execution command/egress/secret shielding, workspace sovereignty egress gating, selective multi-agent undo planning, context token diets, and policy regression replay | `audit`, `proxy`, `verify-session-tape`, `undo`, `evaluate_decision_gate`, `check_agent_shield`, `check_sovereignty_dial`, `plan_causal_undo`, `plan_token_diet`, `arbitrate_decision`, `replay_policy` |
| **Supply Chain, BOM & Post-Quantum Security** | CycloneDX 1.4–1.6 / SPDX 2.2–2.3 & Living VSBOM verification, CycloneDX 1.6 PQC CBOM risk fusion, model-artifact admission screening, document macro quarantine, dual-signed releases, enclave/TPM attestation, and Cauchy erasure dispersal | `verify_bom`, `audit_pqc_cbom`, `screen_model_admission`, `quarantine_document`, `sign_release`, `verify_attestation`, `verify_tfpak`, `disperse_erasure` |
| **Governance, Finance & Privacy** | EU AI Act / DORA / NIS2 cross-framework regulatory impact propagation, 24-jurisdiction KYB entity resolution, BEC payee-impersonation & rail shielding, exact-decimal spreadsheet & ledger migration auditing, commerce margin cliffs, PII & DICOM header redaction, and OCSF/CEF/SARIF SIEM exports | `propagate_reg_impact`, `resolve_kyb`, `check_payee_shield`, `audit_spreadsheet`, `audit_commerce_margin`, `check_decimal_migration`, `scrub_pii`, `resolve_residency`, `export_siem` |
| **Clinical & Healthcare Decision Support** | Pre-model life-safety redirect, multi-hop FHIR R4 polypharmacy screening, HL7v2 NEWS2/qSOFA triage routing, clinician-in-the-loop AI proposal gates, rota duty escalation, and EHDS secondary-use access screening | `check_life_safety_redirect`, `screen_polypharmacy`, `triage_clinical`, `review_ai_proposal`, `route_duty_escalation`, `assess_ehds_access` |
| **Sovereign Custody & Audit Ledgers** | Non-rewindable Merkle provenance chains, Living VSBOM ratchets, non-custodial agent spend mandates, Rényi-DP privacy budget accounting, supplier procurement screening, regulatory policy-drift baselines, VCG clearing & spatial tax, and `t`-of-`n` quorum custody ceremonies | `ratchet_*`, `mandate_*`, `provenance_*`, `privacy_*`, `procurement_*`, `policy_*`, `vcg_clear`, `spatial_tax_calculate`, `custody_*` |

---

## Quickstart — Headless CLI & Zero-Network Offline Verification

The same package runs headlessly in CI/CD pipelines and shell scripts with deterministic JSON output and clean exit codes (`0` = verified/ok, `1` = verification failure, blocking audit finding, or API error, `2` = usage error):

```bash
# Check live API health, published keys, and local 128 KB WASM digest parity
npx -y @presencis/mcp health

# Inspect workspace plan, scopes, and quota for your API key (uses 0 credits)
PRESENCIS_API_KEY=pk_live_... npx -y @presencis/mcp whoami

# Audit a repository or run individual guardrails / solvers
npx -y @presencis/mcp audit .
npx -y @presencis/mcp evaluate-decision-gate ./gates.json
npx -y @presencis/mcp check-agent-shield ./actions.json
npx -y @presencis/mcp check-sovereignty-dial ./action.json
npx -y @presencis/mcp plan-causal-undo ./action-log.json

# Verify AI-BOM/CycloneDX/SPDX, generate a CycloneDX 1.6 PQC CBOM, or screen a model header
npx -y @presencis/mcp verify-bom ./release-vsbom.json
npx -y @presencis/mcp audit-pqc-cbom ./crypto-inventory.json
npx -y @presencis/mcp screen-model-admission ./model-header.json

# Screen BEC payee impersonation, resolve KYB entities, scrub PII/DICOM headers, or audit spreadsheet formulas
npx -y @presencis/mcp check-payee-shield ./payment.json
npx -y @presencis/mcp resolve-kyb ./company.json
npx -y @presencis/mcp scrub-pii ./text.json
npx -y @presencis/mcp audit-spreadsheet ./cells.json
```

### Air-Gapped / CI Offline Verification (Zero Network Egress)

Install once during image build and verify saved responses, `.ptape` session flight recordings, sequential-ledger audit tapes, or binary `TFPAK001` release packs (up to 64 MiB payload) completely offline:

```bash
# Install once while online and archive a snapshot of the published keyset
npm install -g @presencis/mcp
presencis-mcp keys > ./presencis-verify-keys.json

# Run with zero network egress:
# 1. Verify a complete saved API response (receipt + all digest-bound accompanying files)
presencis-mcp verify-receipt ./saved-response.json --keys ./presencis-verify-keys.json

#    Optionally bind verification to the original request too:
presencis-mcp verify-receipt ./saved-response.json \
  --expected-operation commerce_margin --request-file ./order.json \
  --keys ./presencis-verify-keys.json

# 2. Verify an MCP firewall session tape (.ptape) hash chain + all embedded dual-signed receipts
presencis-mcp verify-session-tape ./session.ptape.json --keys ./presencis-verify-keys.json

# 3. Verify a TFPAK001 binary release pack up to 64 MiB from local disk
presencis-mcp verify-tfpak-offline ./dist/release.tfpak ./publisher-pins.json

# 4. Verify a saved sequential-ledger audit tape (add --head + --tenant to prove completeness)
presencis-mcp verify-tape ./saved-procurement-tape.json --ledger supplier-ledger-01 \
  --head ./trusted-head.json --tenant your-tenant-id --keys ./presencis-verify-keys.json
```

---

## Live Platform APIs (Release `0.9.0`)

| API | Access | MCP Tools |
| :--- | :--- | :--- |
| [BOM & Inventory Verification](https://presencis.dev/apis/bom/) | Public sandbox or key | `verify_bom` |
| [Compute & Energy Attestation](https://presencis.dev/apis/compute/) | Public sandbox or key | `attest_compute` |
| [Signed Pack Verification (TFPAK001)](https://presencis.dev/apis/tfpak/) | Public sandbox or key | `verify_tfpak`, `verify_tfpak_offline` |
| [Dual-Signed Artifact & Model Release](https://presencis.dev/apis/release/) | Public sandbox or key | `sign_release` |
| [Causal ADMG & Citation Verification](https://presencis.dev/apis/causal/) | Public sandbox or key | `verify_causal` |
| [Hardware & Enclave Attestation Verification](https://presencis.dev/apis/attestation/) | Public sandbox or key | `verify_attestation` |
| [PII & DICOM Header Redaction](https://presencis.dev/apis/pii-scrub/) | Public sandbox or key | `scrub_pii` |
| [Erasure Dispersal & Reconstruction](https://presencis.dev/apis/erasure-dispersal/) | Public sandbox or key | `disperse_erasure`, `reconstruct_erasure` |
| [Data Residency & SIEM Export](https://presencis.dev/apis/residency-siem/) | Public sandbox or key | `resolve_residency`, `export_siem` |
| [Business Identity (KYB) Resolution](https://presencis.dev/apis/kyb-resolve/) | Public sandbox or key | `resolve_kyb` |
| [Polypharmacy Interaction Screening](https://presencis.dev/apis/polypharmacy/) | Public sandbox or key | `screen_polypharmacy` |
| [Hospital HL7v2 Clinical Triage & Specialty Escalation Router](https://presencis.dev/apis/clinical-triage/) | Public sandbox or key | `triage_clinical` |
| [Cross-Framework Regulatory Impact](https://presencis.dev/apis/reg-impact/) | Public sandbox or key | `propagate_reg_impact` |
| [Fairness Reporting & Vendor Matrix](https://presencis.dev/apis/fairness-matrix/) | Public sandbox or key | `report_fairness`, `compare_vendor_matrix` |
| [Knowledge Pack Compiler](https://presencis.dev/apis/knowledge-compiler/) | Public sandbox or key | `compile_knowledge_pack` |
| [AI Proposal Review Gateway](https://presencis.dev/apis/ai-proposal-gate/) | Public sandbox or key | `review_ai_proposal` |
| [Rota-Time Duty & Escalation Ladder Router](https://presencis.dev/apis/duty-escalation/) | Public sandbox or key | `route_duty_escalation` |
| [EHDS Secondary-Use Health Data Access & Inclusivity](https://presencis.dev/apis/ehds-access/) | Public sandbox or key | `assess_ehds_access` |
| [Pre-Model Clinical Life-Safety Redirect](https://presencis.dev/apis/life-safety-redirect/) | Public sandbox or key | `check_life_safety_redirect` |
| [Model Artifact & Supply-Chain Admission](https://presencis.dev/apis/model-admission/) | Public sandbox or key | `screen_model_admission` |
| [CycloneDX 1.6 PQC CBOM & Jurisdictional Risk Fusion](https://presencis.dev/apis/pqc-cbom/) | Public sandbox or key | `audit_pqc_cbom` |
| [Graph Structural Complexity & Network Resilience](https://presencis.dev/apis/graph-phi/) | Public sandbox or key | `analyze_graph_phi` |
| [Verified Decision Gate (`DECISION-GATE 1.0`)](https://presencis.dev/apis/decision-gate/) | Public sandbox or key | `evaluate_decision_gate` |
| [Exact-Decimal Spreadsheet & Financial Formula Verifier](https://presencis.dev/apis/spreadsheet-audit/) | Public sandbox or key | `audit_spreadsheet` |
| [Document Macro Quarantine & Citation Integrity](https://presencis.dev/apis/doc-quarantine/) | Public sandbox or key | `quarantine_document` |
| [Payee Impersonation & Payment Rail Shield](https://presencis.dev/apis/payee-shield/) | Public sandbox or key | `check_payee_shield` |
| [Workspace Sovereignty Dial & AI Egress Gate](https://presencis.dev/apis/sovereignty-dial/) | Public sandbox or key | `check_sovereignty_dial` |
| [Exact Commerce Margin & Promotion Cliff](https://presencis.dev/apis/commerce-margin/) | Public sandbox or key | `audit_commerce_margin` |
| [Decimal Migration Equivalence](https://presencis.dev/apis/decimal-migration/) | Public sandbox or key | `check_decimal_migration` |
| [Agent Command, Egress & Secret Shield](https://presencis.dev/apis/agent-shield/) | Public sandbox or key | `check_agent_shield` |
| [Selective Multi-Agent Undo Planner](https://presencis.dev/apis/causal-undo/) | Public sandbox or key | `plan_causal_undo` |
| [One-Question Decision Arbiter](https://presencis.dev/apis/decision-arbiter/) | Public sandbox or key | `arbitrate_decision` |
| [Context Token Diet & Forwarding Firewall](https://presencis.dev/apis/token-diet/) | Public sandbox or key | `plan_token_diet` |
| [Offline Licence & Entitlement Verification](https://presencis.dev/apis/licence-verify/) | Public sandbox or key | `verify_licence` |
| [Policy Incident Replay & Regression](https://presencis.dev/apis/policy-replay/) | Public sandbox or key | `replay_policy` |
| [Living VSBOM Ratchet Ledger](https://presencis.dev/apis/ratchet/) | Licensed Tier-1 key | `ratchet_append`, `ratchet_head` |
| [Non-Custodial Spend Mandate](https://presencis.dev/apis/mandates/) | Licensed Tier-1 key | `mandate_open`, `mandate_reserve`, `mandate_settle`, `mandate_abort`, `mandate_refund`, `mandate_tape` |
| [Provenance & Merkle Audit-Chain](https://presencis.dev/apis/provenance/) | Licensed Tier-1 key | `provenance_append`, `provenance_head`, `provenance_tape`, `provenance_proof` |
| [Rényi-DP Privacy Budget Accountant](https://presencis.dev/apis/privacy/) | Licensed Tier-1 key | `privacy_create_budget`, `privacy_charge`, `privacy_tape` |
| [Verified Procurement & Supplier Fraud Screening](https://presencis.dev/apis/procurement/) | Licensed Tier-1 key | `procurement_screen`, `procurement_head`, `procurement_tape` |
| [Independent Regulatory Drift & Policy Monitor](https://presencis.dev/apis/policy-drift/) | Licensed Tier-1 key | `policy_create_baseline`, `policy_check_drift`, `policy_tape` |
| [VCG Clearing & Spatial Tax Engine](https://presencis.dev/apis/vcg-tax/) | Licensed Tier-1 key | `vcg_clear`, `spatial_tax_calculate`, `commerce_tape` |
| [Threshold Custody & Quorum Approval](https://presencis.dev/apis/threshold-custody/) | Licensed Tier-1 key | `custody_open_ceremony`, `custody_approve_ceremony`, `custody_tape` |

Additional built-in utility & zero-network offline tools: `list_apis`, `api_health`, `whoami`, `verify_receipt_offline`, `verify_tape_offline`, `verify_tfpak_offline`.

### MCP Resources (10) & Prompts (4)

- **Resources:** `presencis://apis`, `presencis://keys`, `presencis://openapi`, and all 7 SchemaStore `#7009` Draft 2020-12 JSON Schemas (`presencis://schemas/{ai-bom,cbom,vsbom,living-vsbom,bom-composition,lip-compute,metered-receipt}`).
- **Prompts:** `integrate_bom_ci`, `integrate_spend_mandate`, `verify_release_pack`, `integrate_privacy_budget`.

---

## Security & Non-Custodial Design Guarantees

Every Presencis API and local CLI workflow is engineered to fit cleanly inside regulated enterprise security perimeters:

- **Zero-Execution Isolation:** Security, document, spreadsheet, model, repository audit, and agent checks run deterministically on declared structured inputs — Presencis never executes untrusted shell commands, office macros, or model weights (`commands_executed: false`, `macros_executed: false`, `weights_inspected: false`, `llm_invoked: false`).
- **Non-Custodial by Design:** Payment, commerce, undo-planning, and threshold-custody APIs never initiate bank transfers, hold participant private keys, or mutate external ledgers (`payment_initiated: false`, `payment_moved: false`, `rollback_executed: false`) — instead emitting dual-signed cryptographic verdicts your runtime enforces.
- **Deterministic & Fail-Closed:** Out-of-domain inputs return explicit signed refusals (`refuse_out_of_domain`) rather than probabilistic guesses, audit coverage gaps exit `1` as `incomplete` (never silently passing), and integer contract fields are checked on raw JSON text before transmission so precision is never silently rounded.
- **Zero Payload Training & Sovereign Custody:** Stateless APIs evaluate requests in memory without storing payloads or training models (`ai-train=no`). Persistent custody ledgers run in EU-resident sovereign custody today, with US and additional sovereign regions available via enterprise residency plans.

<details>
<summary><strong>Auditor & Integrator Reference: Audit/Proxy Scope, Offline Verification Modes, Ledger Completeness & Per-Domain Operational Scope</strong></summary>

### Repository Audit (`audit`) Data Boundary & Exit Semantics
- **Local-only credential boundary:** `.env` files are never opened. MCP configuration files (`env`, headers, argv, remote URLs) are scanned locally for credentials, reporting only file/server/variable/kind and a 12-hex SHA-256 prefix (or `null` for values under 8 chars or digits-only). Every outgoing API payload is screened locally for credentials before transmission; a credential in an outgoing payload blocks immediately (`secret_in_payload`) without sending.
- **Zero source code or weights uploaded:** `bom` sends existing BOM files or declared package names/constraints/PURLs; `pqc_cbom` sends declared algorithm names, relative filenames, and declared config hosts (never scanning MCP server configs); `agent_shield` sends locally redacted MCP command/egress actions; `model_admission` reads only the `.safetensors` JSON header (excluding `__metadata__`) and file size (up to 8 files). User home MCP configs (`~/.mcp.json`, `~/.cursor/mcp.json`, `~/.codex/config.toml`) are only read with explicit `--scan-user-mcp`.
- **Fail-closed completeness:** Walks up to 2,000 files (`--max-files`), 1 MiB per file, never following symlinks outside the audited directory. Any unreadable file, truncation, unsupported constraint, or unassessed check populates `coverage_gaps` and exits `1` with verdict `incomplete` (including with `--offline`). Verdicts: `ready` / `local_only` / `action_required` exit `0`; `incomplete` / `blocked` exit `1`; usage errors exit `2`.

### MCP Firewall Proxy (`proxy`), Session Tapes (`.ptape`) & Selective Undo (`undo`)
- **Strict framing & fail-closed enforcement:** Governs `tools/list` and `tools/call` on stdio JSON-RPC (one message per line; batches refused on client input and oversized/inexact server responses settled as `unknown`). `PRESENCIS_API_KEY` is never passed to the proxied server. Without `--offline-policy`, tool argument texts are sent to `api.presencis.dev` for shielding; pass `--offline-policy` where zero network egress is required. The proxy governs MCP stdio traffic only and cannot intercept direct OS syscalls or out-of-band network sockets opened by the child server itself.
- **Resource serialization & symlinks:** Writes (`reversibility !== "read_only"`) to the same canonical workspace path (resolving in-workspace symlinks and `#field` suffixes, rejecting escapes/loops) are serialized one at a time in arrival order (5-minute wait / 64-call queue limit -> `resource_busy`).
- **Tape integrity & undo safety:** Tapes (`presencis-mcp-session-tape-v1`) are written to disk only with `--tape <file>` (never overwriting an existing file; `{session}` expands to the session ID). Anchor `head_entry_sha256` externally to detect whole-file rewrites. `undo` verifies the tape offline first and refuses with `unknown_execution_outcome` if any non-read-only forwarded call has an `unknown` or missing outcome, `ambiguous_write_order` if concurrent writes overlapped on the same resource, or `secret_in_session_id` / `secret_in_agent_id` / `secret_in_resource` if a foreign tape carries credential-shaped identifiers. `rollback_executed` is always `false`.

### Offline Verification Modes & Request Binding
- **Complete response (default):** `presencis-mcp verify-receipt ./saved-response.json --keys ./presencis-verify-keys.json` verifies the RFC 8785 JCS SHA-256 digest, key window, dual Ed25519 + NIST FIPS 204 ML-DSA-65 signatures, and every digest-bound side artifact issued beside the receipt (`redacted_text`, `redacted_dicom_tags`, `rehydration_map`, `shards`, `payload_b64`, `export_payload`, `blind_mapping`, `pack`, `review_envelope`, `cbom`, `redacted_payloads`). Missing required artifacts fail closed with `missing_required_artifact`; mismatches fail closed with `side_artifact_mismatch`.
- **Receipt-only mode (`--receipt-only`):** Checks receipt signatures and digest commitments without verifying accompanying files. For bare `presencis-metered-receipt-v1` receipts without the outer response envelope, pass `--policy envelope --key-id <hex>` (otherwise verification refuses with `missing_key_id`).
- **Request binding:** Pass `--expected-operation <api-slug> --request-file ./request.json` (or MCP `expected_operation` + `expected_document`) to bind a saved receipt to its exact input request.
- **Exit codes vs. business verdicts:** Exit code `0` confirms receipt authenticity and integrity; inspect `verdict`, `overall_verdict`, `compliant`, `risk_decision`, or `quorum_reached` before acting (`reconstruct-erasure` exits `1` on `payload_digest_mismatch`).

### Ledger Completeness & Size Bounds
- **Sequential ledgers (`provenance`, `privacy`, `procurement`, `policy-drift`, `vcg-tax`, `threshold-custody`):** Without `--head`, `verify-tape` verifies continuity as `genesis_anchored_prefix` or `page_continuity`. Supplying an independently held trusted head via `--head` and `--tenant` verifies `complete_ledger` (proving no trailing entries were omitted).
- **Spend mandates & Living VSBOM ratchet:** Spend-mandate tapes verify hash-chained balance/cap invariants (`anchored`, no `--head` flag). The Living VSBOM ratchet stores the full submitted BOM document alongside each signed entry and is queried via `ratchet_head`.
- **Policy-drift bounds:** String states `<= 128` UTF-8 bytes; `controls` / `observed_controls` `<= 8 KiB` canonical JSON; signed receipts `<= 32 KiB`.
- **TFPAK001 limits:** Hosted API `<= 4 MiB` JSON envelope; MCP stdio offline `~11 MiB` raw pack; local CLI `verify-tfpak-offline` up to `64 MiB` payload (`67,179,885 B` total pack) with zero network egress.

### Per-Domain Operational Scope (Audit-Resistant Boundaries)
- **Clinical & Healthcare (`polypharmacy`, `clinical-triage`, `ai-proposal-gate`, `duty-escalation`, `ehds-access`, `life-safety-redirect`):** Deterministic decision support over declared structured inputs; never replaces licensed clinicians, places emergency calls, writes directly to EHRs (`authoritative: false`, `applied_to_record: false`), or grants statutory Health Data Access Body permits. `life-safety-redirect` screens published English red-flag wording and fails closed (`refused_fail_closed`, `hops: 0`) if `emergency_route_declared: true` is omitted on an emergency.
- **Finance, KYB & Governance (`kyb-resolve`, `payee-shield`, `procurement`, `policy-drift`, `vcg-tax`, `reg-impact`, `fairness-matrix`, `commerce-margin`, `decimal-migration`):** Pure deterministic calculation, format/checksum validation, and comparison against caller-supplied directories/baselines/scores — no external bank CoP, sanctions, or registry queries, no money movement, and not legal or tax advice.
- **Security, Privacy & Custody (`pii-scrub`, `erasure-dispersal`, `residency-siem`, `attestation`, `model-admission`, `pqc-cbom`, `doc-quarantine`, `spreadsheet-audit`, `agent-shield`, `decision-gate`, `sovereignty-dial`, `causal-undo`, `token-diet`, `licence-verify`, `policy-replay`, `threshold-custody`):** Deterministic evaluation of declared structured metadata and policies. `pii-scrub` matches structural rules and `custom_literals` (not full DICOM anonymisation; request `rehydration_map` only when reversal is needed). `erasure-dispersal` splits unencrypted bytes without storing shards. `attestation` checks declared values and Ed25519 quote signatures (not hardware vendor X.509 chains). `threshold-custody` collects individual participant Ed25519 approvals without receiving private keys. `licence-verify` runs hosted evaluation against the caller-supplied issuer key with no revocation-list lookup.

</details>

---

## Glama MCP Directory & Online Inspector

[![Presencis Global API Platform MCP server](https://glama.ai/mcp/servers/Presencis-com/presencis-mcp/badges/score.svg)](https://glama.ai/mcp/servers/Presencis-com/presencis-mcp)

View [Presencis Global API Platform on Glama](https://glama.ai/mcp/servers/Presencis-com/presencis-mcp) to:

- browse the server's tools and check its quality score
- test the server online using [MCP Inspector](https://glama.ai/mcp/inspector)

---

## Official MCP Registry & Discovery Links

- **Official MCP Registry ID:** `dev.presencis/verification` (`@presencis/mcp`, npm, `stdio`)
- **Platform Library & Live Playground:** [presencis.dev/apis/](https://presencis.dev/apis/)
- **Security & Trust Posture:** [presencis.dev/security/](https://presencis.dev/security/) · [SECURITY.md](SECURITY.md)
- **Agent & LLM Discovery (`llms.txt` + Domain Shards):** [llms.txt](https://presencis.dev/llms.txt) · [llms-mcp.txt](https://presencis.dev/llms-mcp.txt) · [llms-apis-agents.txt](https://presencis.dev/llms-apis-agents.txt) · [llms-apis-security.txt](https://presencis.dev/llms-apis-security.txt) · [llms-apis-compliance.txt](https://presencis.dev/llms-apis-compliance.txt) · [llms-apis-clinical.txt](https://presencis.dev/llms-apis-clinical.txt)
- **Machine Server Card:** [presencis.dev/.well-known/mcp/server-card.json](https://presencis.dev/.well-known/mcp/server-card.json)
- **Developer Console (Passkey Sign-In & Keys):** [console.presencis.dev/login](https://console.presencis.dev/login)
- **Enterprise Licensing & Sovereign Residency Desk:** [presencis.dev/licensing/#offer-desk](https://presencis.dev/licensing/#offer-desk)
- **OpenAPI 3.1.0 Specification:** [api.presencis.dev/v1/openapi.json](https://api.presencis.dev/v1/openapi.json)
- **Published Verification Keys:** [api.presencis.dev/.well-known/presencis-verify-keys.json](https://api.presencis.dev/.well-known/presencis-verify-keys.json)
- **Standalone Offline Verifier:** [`@presencis/verify`](https://www.npmjs.com/package/@presencis/verify) · [presencis.dev/verify/](https://presencis.dev/verify/)

## License

Apache-2.0 — Copyright 2026 Presencis Ltd.
