# Presencis Global API Platform (`@presencis/mcp`)

**Deterministic solvers, AI agent guardrails, one-command repository & MCP perimeter auditing, and a fail-closed MCP firewall with cryptographic flight recording** — accessible natively over the **Model Context Protocol (MCP)** (`stdio`) or as a **headless CLI** (`npx -y @presencis/mcp`), with automatic offline **Ed25519 + NIST FIPS 204 ML-DSA-65** signature verification inside a pinned 128 KB WebAssembly verifier (`@presencis/verify`).

[![npm @presencis/mcp](https://img.shields.io/npm/v/@presencis/mcp?label=%40presencis%2Fmcp)](https://www.npmjs.com/package/@presencis/mcp)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Presencis Global API Platform MCP server](https://glama.ai/mcp/servers/Presencis-com/presencis-mcp/badges/score.svg)](https://glama.ai/mcp/servers/Presencis-com/presencis-mcp)

Version `0.10.1` covers 57 live Verification & Compute APIs with 85 MCP tools. 49 of the APIs are in the public sandbox, and 8 need a Licensed Tier-1 key.

---

## Three Superpowers in One Zero-Bloat Package

### 1. One-Command Repository & MCP Perimeter Audit (`audit`)
Run a zero-signup audit over any repository — checking package manifests / BOMs, declared post-quantum cryptography (CycloneDX 1.6 PQC CBOM), `.safetensors` model headers, and MCP server configurations — with strict local-only credential detection and automatic offline verification of every dual-signed receipt:

```bash
# Audit the current directory (public sandbox, no API key required; zero source code or model weights uploaded)
npx -y @presencis/mcp audit .

# Human-readable summary + complete audit bundle (containing every dual-signed API receipt)
npx -y @presencis/mcp audit . --format text --out ./presencis-audit.json

# Strict zero-network local extraction & credential scan (use preinstalled presencis-mcp to avoid npx contacting npm)
presencis-mcp audit . --offline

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

- **Rug-pull lock:** SHA-256 pins every tool's canonical name, description, input schema, and annotations (`--write-pins` / `--tool-pins`, or session-first pin). With default `strict_tools: true`, any changed or unexpected tool locks the session immediately and blocks all subsequent tool calls (`-32001`); `strict_tools: false` permits newly added tools while still locking on any changed tool.
- **Fail-closed pre-execution gating:** Every `tools/call` is evaluated against [Agent Command, Egress & Secret Shield](https://presencis.dev/apis/agent-shield/) (or locally with `--offline-policy`, which applies the shielding rules without calling `api.presencis.dev`). Unreachable APIs or unverified signatures deny cleanly (`-32001`); malformed JSON-RPC requests return standard JSON-RPC errors (`-32700`, `-32600`, `-32602`, or `-32603`) and `tools/call` notifications without an `id` are dropped silently — none ever pass through.
- **Tamper-evident `.ptape` flight recorder & selective multi-agent undo:** Writes to the same declared resource (resolving in-workspace symlinks and `#field` sub-resources, including across tools that map to that resource via `tool_resources`) are serialized deterministically, recorded with chained downstream outcomes, verified offline in 128 KB WASM, and fed into [Selective Multi-Agent Undo Planner](https://presencis.dev/apis/causal-undo/) (`rollback_executed: false` — your runtime executes each verified reversal step).

### 3. 57 Live Deterministic APIs Across 85 MCP Tools
- **Zero-signup public sandbox:** 49 stateless APIs, `audit`, `proxy`, and all offline verification tools work immediately with no account or API key required. Supply `PRESENCIS_API_KEY` from [console.presencis.dev/login](https://console.presencis.dev/login) for a separate allowance (25 weighted Compute Credits/day on Free Evaluation, or 10,000–500,000+/month on paid plans), or a **Licensed Tier-1 key** from [presencis.dev/licensing/#offer-desk](https://presencis.dev/licensing/#offer-desk) to unlock 8 persistent sovereign custody ledgers (EU-resident live today; US & additional regions via enterprise residency plans).
- **Automatic offline post-quantum verification:** Every signed receipt from `api.presencis.dev` carries both classical **Ed25519** and post-quantum **NIST FIPS 204 ML-DSA-65** signatures over the RFC 8785 JCS canonical receipt digest — verified locally inside the pinned `128,499 B` zero-import WebAssembly core (`@presencis/verify`, `SHA-256: 523cf4ee412363ed66595c11b78b08836f58504d069dc6fd1eeb9d21e1314d71`).
- **Built for strict security perimeters:** Native Node.js 20+ ESM with a single dependency (`@presencis/verify`), strict environment-only `PRESENCIS_API_KEY` handling (never passed through tool arguments or child servers; HTTP redirects rejected), exact-integer input validation on raw JSON text (never silently rounded), and automatic local SHA-256 verification of digest-bound side artifacts.

---

## Quickstart — MCP Clients

### Claude Code

```bash
claude mcp add presencis -- npx -y @presencis/mcp

# With PRESENCIS_API_KEY exported in your shell profile or secrets manager
claude mcp add presencis -e 'PRESENCIS_API_KEY=${PRESENCIS_API_KEY}' -- npx -y @presencis/mcp
```

### Codex CLI (`~/.codex/config.toml`)

```toml
[mcp_servers.presencis]
command = "npx"
args = ["-y", "@presencis/mcp"]
# Optional: env = { PRESENCIS_API_KEY = "pk_live_..." }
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

*(For zero-network local shielding, install `@presencis/mcp` globally, set `"command": "presencis-mcp"`, start `"args"` with `["proxy", "--offline-policy", ...]` without `"-y", "@presencis/mcp"`, and point `--` at a preinstalled child server binary.)*

---

## Core Capability Domains

| Domain | What You Can Automate Today | Key Commands / Tools |
| :--- | :--- | :--- |
| **MCP Firewall, Repo Audit & Agent Guardrails** | Repo & MCP perimeter audit, fail-closed MCP firewall proxy with rug-pull pinning and `.ptape` flight recording, formally verified decision gates (`DECISION-GATE 1.0`), pre-execution command/egress/secret shielding, command grammar & ambiguity guarding, workspace sovereignty egress gating, selective multi-agent undo planning, context token diets, and policy regression replay | `audit`, `proxy`, `verify-session-tape`, `undo`, `evaluate_decision_gate`, `check_agent_shield`, `check_command_grammar`, `check_sovereignty_dial`, `plan_causal_undo`, `plan_token_diet`, `arbitrate_decision`, `replay_policy` |
| **Parsers, Supply Chain, BOM & Post-Quantum Security** | CycloneDX 1.4–1.6 / SPDX 2.2–2.3 & Living VSBOM verification, SBOM Cyber Resilience Act rubric grading, CycloneDX 1.6 PQC CBOM risk fusion, SafeTensors/GGUF header layout & model admission auditing, WebAssembly structure & memory bounds gating, TPM 2.0 quote/PCR & enclave attestation, industrial/hospital wire protocol guarding, proof-script axiom auditing, document macro quarantine, dual-signed releases, and Cauchy erasure dispersal | `verify_bom`, `grade_sbom_cra`, `audit_pqc_cbom`, `screen_model_admission`, `audit_model_header`, `audit_wasm_bounds`, `verify_tpm_quote`, `guard_wire_frame`, `audit_proof_axioms`, `quarantine_document`, `sign_release`, `verify_attestation`, `verify_tfpak`, `disperse_erasure` |
| **Governance, Finance & Privacy** | EU AI Act / DORA / NIS2 regulatory impact propagation, cross-framework control evidence resolution, shadow AI reconciliation, board assurance evidence packs, exact drift & LP optimality certificates, 24-jurisdiction KYB resolution, BEC payee-impersonation & award-concentration screening, exact-decimal spreadsheet & ledger migration auditing, commerce margin cliffs, PII & DICOM confidentiality gating, and OCSF/CEF/SARIF SIEM exports | `propagate_reg_impact`, `resolve_control_evidence`, `reconcile_shadow_ai`, `assemble_board_pack`, `monitor_optimality_drift`, `resolve_kyb`, `check_payee_shield`, `screen_procurement_awards`, `audit_spreadsheet`, `audit_commerce_margin`, `check_decimal_migration`, `scrub_pii`, `gate_dicom_phi`, `resolve_residency`, `export_siem` |
| **Clinical & Healthcare Safety** | Pre-model life-safety redirect, multi-hop FHIR R4 polypharmacy & bundle integrity/allergy gating, HL7v2 NEWS2/qSOFA triage routing, clinician-in-the-loop AI proposal gates, rota duty escalation, and EHDS secondary-use access screening | `check_life_safety_redirect`, `screen_polypharmacy`, `gate_fhir_bundle`, `triage_clinical`, `review_ai_proposal`, `route_duty_escalation`, `assess_ehds_access` |
| **Sovereign Custody & Audit Ledgers** | Non-rewindable Merkle provenance chains, Living VSBOM ratchets, non-custodial agent spend mandates, Rényi-DP privacy budget accounting, supplier procurement screening, regulatory policy-drift baselines, VCG clearing & spatial tax, and `t`-of-`n` quorum custody ceremonies | `ratchet_*`, `mandate_*`, `provenance_*`, `privacy_*`, `procurement_*`, `policy_*`, `vcg_clear`, `spatial_tax_calculate`, `custody_*` |

---

## Quickstart — Headless CLI & Zero-Network Offline Verification

Exit codes: `0` = verified / successful, `1` = verification failure, blocking audit finding, or API error, `2` = usage error.

```bash
# Check live API health, published keys, and local 128 KB WASM digest parity
npx -y @presencis/mcp health

# Inspect workspace plan, scopes, and quota for your API key (uses 0 credits)
PRESENCIS_API_KEY=pk_live_... npx -y @presencis/mcp whoami

# Run a repo audit or verify individual documents
npx -y @presencis/mcp audit .
npx -y @presencis/mcp verify-bom ./release-vsbom.json
npx -y @presencis/mcp audit-pqc-cbom ./crypto-inventory.json
npx -y @presencis/mcp check-agent-shield ./actions.json
npx -y @presencis/mcp evaluate-decision-gate ./gates.json
```

### Air-Gapped / CI Offline Verification (Zero Network Egress)

```bash
# Install once while online and archive a snapshot of the published keyset
npm install -g @presencis/mcp
presencis-mcp keys > ./presencis-verify-keys.json

# Run completely offline (zero network egress):
# 1. Verify a complete saved API response (receipt + all digest-bound accompanying files)
presencis-mcp verify-receipt ./saved-response.json --keys ./presencis-verify-keys.json
#    Bind verification to the original request too:
presencis-mcp verify-receipt ./saved-response.json --expected-operation commerce_margin --request-file ./order.json --keys ./presencis-verify-keys.json

# 2. Verify an MCP firewall session tape (.ptape) hash chain + all embedded dual-signed receipts
presencis-mcp verify-session-tape ./session.ptape.json --keys ./presencis-verify-keys.json

# 3. Verify a TFPAK001 binary release pack up to 64 MiB from local disk
presencis-mcp verify-tfpak-offline ./dist/release.tfpak ./publisher-pins.json

# 4. Verify a saved sequential-ledger audit tape (add --head + --tenant for complete_ledger proof)
presencis-mcp verify-tape ./saved-procurement-tape.json --ledger supplier-ledger-01 --head ./trusted-head.json --tenant your-tenant-id --keys ./presencis-verify-keys.json
```

---

## Security & Non-Custodial Guarantees

- **Zero-Execution Isolation:** Security, parser, document, spreadsheet, model, repository audit, and agent checks run deterministically on declared structured inputs — Presencis never executes untrusted shell commands, office macros, WebAssembly modules, or model weights (`commands_executed: false`, `macros_executed: false`, `weights_inspected: false`, `llm_invoked: false`).
- **Non-Custodial by Design:** Payment, commerce, undo-planning, and threshold-custody APIs never initiate bank transfers, hold participant private keys, or mutate external ledgers (`payment_initiated: false`, `payment_moved: false`, `rollback_executed: false`).
- **Deterministic & Fail-Closed:** Out-of-domain decision-gate inputs return explicit signed refusals (`refuse_out_of_domain`), audit coverage gaps fail closed (exit `1` as `incomplete`, or `blocked` when a blocking defect is also present), and integer contract fields are validated on raw JSON text before transmission.
- **Zero Payload Training & Sovereign Custody:** Stateless APIs evaluate requests in memory without storing payloads or training models (`ai-train=no`). Persistent custody ledgers run in EU-resident sovereign custody today, with US and additional sovereign regions available via enterprise residency plans.

---

## Glama MCP Directory & Online Inspector

[![Presencis Global API Platform MCP server](https://glama.ai/mcp/servers/Presencis-com/presencis-mcp/badges/score.svg)](https://glama.ai/mcp/servers/Presencis-com/presencis-mcp)

View [Presencis Global API Platform on Glama](https://glama.ai/mcp/servers/Presencis-com/presencis-mcp) to browse the server's tools, inspect its security grade, and test online using [MCP Inspector](https://glama.ai/mcp/inspector).

---

## Official MCP Registry & Discovery Links

- **Official MCP Registry ID:** `dev.presencis/verification` (`@presencis/mcp`, npm, `stdio`)
- **Platform Library & Live Playground:** [presencis.dev/apis/](https://presencis.dev/apis/)
- **Security & Trust Posture:** [presencis.dev/security/](https://presencis.dev/security/) · [SECURITY.md](https://github.com/Presencis-com/presencis-mcp/blob/main/SECURITY.md)
- **Agent & LLM Discovery (`llms.txt` + Domain Shards):** [llms.txt](https://presencis.dev/llms.txt) · [llms-mcp.txt](https://presencis.dev/llms-mcp.txt) · [llms-apis-agents.txt](https://presencis.dev/llms-apis-agents.txt) · [llms-apis-security.txt](https://presencis.dev/llms-apis-security.txt) · [llms-apis-compliance.txt](https://presencis.dev/llms-apis-compliance.txt) · [llms-apis-clinical.txt](https://presencis.dev/llms-apis-clinical.txt)
- **Machine Server Card:** [presencis.dev/.well-known/mcp/server-card.json](https://presencis.dev/.well-known/mcp/server-card.json)
- **Developer Console (Passkey Sign-In & Keys):** [console.presencis.dev/login](https://console.presencis.dev/login)
- **Enterprise Licensing & Sovereign Residency Desk:** [presencis.dev/licensing/#offer-desk](https://presencis.dev/licensing/#offer-desk)
- **OpenAPI 3.1.0 Specification:** [api.presencis.dev/v1/openapi.json](https://api.presencis.dev/v1/openapi.json)
- **Published Verification Keys:** [api.presencis.dev/.well-known/presencis-verify-keys.json](https://api.presencis.dev/.well-known/presencis-verify-keys.json)
- **Standalone Offline Verifier:** [`@presencis/verify`](https://www.npmjs.com/package/@presencis/verify) · [presencis.dev/verify/](https://presencis.dev/verify/)

---

<details>
<summary><strong>Complete Reference: All 57 Live APIs, 85 MCP Tools &amp; 46 Stateless Compute CLI Commands</strong></summary>

## Live Verification & Compute APIs (57)

| API | Access | MCP tools |
| :--- | :--- | :--- |
| [BOM & Inventory Verification](https://presencis.dev/apis/bom/) | Public sandbox or key | `verify_bom` |
| [Compute & Energy Attestation](https://presencis.dev/apis/compute/) | Public sandbox or key | `attest_compute` |
| [Signed Pack Verification (TFPAK001)](https://presencis.dev/apis/tfpak/) | Public sandbox or key | `verify_tfpak`, `verify_tfpak_offline` |
| [Dual-Signed Artifact & Model Release](https://presencis.dev/apis/release/) | Public sandbox or key | `sign_release` |
| [Causal ADMG & Citation Verification](https://presencis.dev/apis/causal/) | Public sandbox or key | `verify_causal` |
| [Hardware & Enclave Attestation Verification](https://presencis.dev/apis/attestation/) | Public sandbox or key | `verify_attestation` |
| [PII & Secret Scrubbing](https://presencis.dev/apis/pii-scrub/) | Public sandbox or key | `scrub_pii` |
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
| [Verified Decision Gate](https://presencis.dev/apis/decision-gate/) | Public sandbox or key | `evaluate_decision_gate` |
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
| [WebAssembly Structure & Memory Bounds Gate](https://presencis.dev/apis/wasm-bounds-gate/) | Public sandbox or key | `audit_wasm_bounds` |
| [Command Grammar & Ambiguity Guard](https://presencis.dev/apis/command-grammar-guard/) | Public sandbox or key | `check_command_grammar` |
| [SafeTensors & GGUF Header Layout Audit](https://presencis.dev/apis/model-header-audit/) | Public sandbox or key | `audit_model_header` |
| [Industrial & Hospital Wire Protocol Guard](https://presencis.dev/apis/wire-protocol-guard/) | Public sandbox or key | `guard_wire_frame` |
| [DICOM Confidentiality Tag Gate](https://presencis.dev/apis/dicom-phi-gate/) | Public sandbox or key | `gate_dicom_phi` |
| [TPM 2.0 Quote & PCR Verification](https://presencis.dev/apis/tpm-quote-verify/) | Public sandbox or key | `verify_tpm_quote` |
| [FHIR R4 Bundle Integrity & Allergy Conflict Gate](https://presencis.dev/apis/fhir-bundle-gate/) | Public sandbox or key | `gate_fhir_bundle` |
| [SBOM Cyber Resilience Act Baseline Rubric](https://presencis.dev/apis/sbom-cra-rubric/) | Public sandbox or key | `grade_sbom_cra` |
| [Proof Script Trust Hole & Axiom Audit](https://presencis.dev/apis/proof-axiom-audit/) | Public sandbox or key | `audit_proof_axioms` |
| [Cross-Framework Control Evidence Resolver](https://presencis.dev/apis/control-evidence-resolve/) | Public sandbox or key | `resolve_control_evidence` |
| [Award Integrity & Concentration Screen](https://presencis.dev/apis/procurement-screen-stateless/) | Public sandbox or key | `screen_procurement_awards` |
| [Exact Drift Monitor & LP Optimality Certificate](https://presencis.dev/apis/optimality-drift-monitor/) | Public sandbox or key | `monitor_optimality_drift` |
| [Shadow AI Declaration & Traffic Reconciliation](https://presencis.dev/apis/shadow-reconcile-diff/) | Public sandbox or key | `reconcile_shadow_ai` |
| [Board Assurance Evidence Pack](https://presencis.dev/apis/board-assurance-pack/) | Public sandbox or key | `assemble_board_pack` |
| [Living VSBOM Ratchet Ledger](https://presencis.dev/apis/ratchet/) | Licensed Tier-1 key | `ratchet_append`, `ratchet_head` |
| [Non-Custodial Spend Mandate](https://presencis.dev/apis/mandates/) | Licensed Tier-1 key | `mandate_open`, `mandate_reserve`, `mandate_settle`, `mandate_abort`, `mandate_refund`, `mandate_tape` |
| [Provenance & Merkle Audit-Chain](https://presencis.dev/apis/provenance/) | Licensed Tier-1 key | `provenance_append`, `provenance_head`, `provenance_tape`, `provenance_proof` |
| [Rényi-DP Privacy Budget Accountant](https://presencis.dev/apis/privacy/) | Licensed Tier-1 key | `privacy_create_budget`, `privacy_charge`, `privacy_tape` |
| [Verified Procurement & Supplier Fraud Screening](https://presencis.dev/apis/procurement/) | Licensed Tier-1 key | `procurement_screen`, `procurement_head`, `procurement_tape` |
| [Independent Regulatory Drift & Policy Monitor](https://presencis.dev/apis/policy-drift/) | Licensed Tier-1 key | `policy_create_baseline`, `policy_check_drift`, `policy_tape` |
| [VCG Clearing & Spatial Tax Engine](https://presencis.dev/apis/vcg-tax/) | Licensed Tier-1 key | `vcg_clear`, `spatial_tax_calculate`, `commerce_tape` |
| [Threshold Custody & Quorum Approval](https://presencis.dev/apis/threshold-custody/) | Licensed Tier-1 key | `custody_open_ceremony`, `custody_approve_ceremony`, `custody_tape` |

### MCP Resources (10) & Prompts (4)
- **Resources:** `presencis://apis`, `presencis://keys`, `presencis://openapi`, and all 7 SchemaStore `#7009` Draft 2020-12 JSON Schemas (`presencis://schemas/{ai-bom,cbom,vsbom,living-vsbom,bom-composition,lip-compute,metered-receipt}`).
- **Prompts:** `integrate_bom_ci`, `integrate_spend_mandate`, `verify_release_pack`, `integrate_privacy_budget`.

### Stateless Compute CLI Commands & Digest-Bound Side Artifacts

```bash
presencis-mcp scrub-pii ./text.json
presencis-mcp disperse-erasure ./payload.json
presencis-mcp reconstruct-erasure ./shards.json
presencis-mcp resolve-residency ./destinations.json
presencis-mcp export-siem ./findings.json
presencis-mcp resolve-kyb ./company.json
presencis-mcp screen-polypharmacy ./medications.json
presencis-mcp triage-clinical ./observations.json
presencis-mcp propagate-reg-impact ./changed-controls.json
presencis-mcp report-fairness ./groups.json
presencis-mcp compare-vendor-matrix ./matrix.json
presencis-mcp compile-knowledge-pack ./documents.json
presencis-mcp review-ai-proposal ./proposal.json
presencis-mcp route-duty-escalation ./rota.json
presencis-mcp assess-ehds-access ./dossier.json
presencis-mcp check-life-safety-redirect ./message.json
presencis-mcp screen-model-admission ./model-header.json
presencis-mcp audit-pqc-cbom ./crypto-inventory.json
presencis-mcp analyze-graph-phi ./graph.json
presencis-mcp evaluate-decision-gate ./gates.json
presencis-mcp audit-spreadsheet ./cells.json
presencis-mcp quarantine-document ./document-parts.json
presencis-mcp check-payee-shield ./payment.json
presencis-mcp check-sovereignty-dial ./action.json
presencis-mcp audit-commerce-margin ./order.json
presencis-mcp check-decimal-migration ./records.json
presencis-mcp check-agent-shield ./actions.json
presencis-mcp plan-causal-undo ./action-log.json
presencis-mcp arbitrate-decision ./review.json
presencis-mcp plan-token-diet ./context.json
presencis-mcp verify-licence ./licence.json
presencis-mcp replay-policy ./replay.json
presencis-mcp audit-wasm-bounds ./plugin.json
presencis-mcp check-command-grammar ./command.json
presencis-mcp audit-model-header ./header.json
presencis-mcp guard-wire-frame ./frame.json
presencis-mcp gate-dicom-phi ./study.json
presencis-mcp verify-tpm-quote ./quote.json
presencis-mcp gate-fhir-bundle ./bundle.json
presencis-mcp grade-sbom-cra ./sbom.json
presencis-mcp audit-proof-axioms ./proof.json
presencis-mcp resolve-control-evidence ./evidence.json
presencis-mcp screen-procurement-awards ./awards.json
presencis-mcp monitor-optimality-drift ./monitor.json
presencis-mcp reconcile-shadow-ai ./traffic.json
presencis-mcp assemble-board-pack ./board.json
```

| Command | Signed receipt `kind` | Returned beside the receipt | Checked against |
| :--- | :--- | :--- | :--- |
| `scrub-pii` | `pii_scrub` | `redacted_text` when `text` was sent, `redacted_dicom_tags` when `dicom_tags` was | `output_sha256`, one digest over both |
| | | `rehydration_map`, only with `include_rehydration_map: true` | `token_map_sha256` |
| `disperse-erasure` | `erasure_disperse` | `shards` | `shard_digests` and `merkle_root_sha256` |
| `reconstruct-erasure` | `erasure_reconstruct` | `payload_b64` | `payload_sha256` |
| `resolve-residency` | `sovereignty_residency` | — | — |
| `export-siem` | `siem_export` | `export_payload` | `export_sha256` |
| `resolve-kyb` | `kyb_resolution` | — | — |
| `screen-polypharmacy` | `clinical_polypharmacy` | — | — |
| `triage-clinical` | `clinical_triage` | — | — |
| `propagate-reg-impact` | `regulatory_impact` | — | — |
| `report-fairness` | `fairness_report` | — | — |
| `compare-vendor-matrix` | `vendor_matrix` | `blind_mapping`, only with `blind_mode: true` | `blind_mapping_sha256` |
| `compile-knowledge-pack` | `knowledge_pack` | `pack` | `pack_sha256` |
| `review-ai-proposal` | `ai_proposal_gate` | `review_envelope` | `review_envelope_sha256` |
| `route-duty-escalation` | `duty_escalation` | — | — |
| `assess-ehds-access` | `ehds_access` | — | — |
| `check-life-safety-redirect` | `life_safety_redirect` | — | — |
| `screen-model-admission` | `model_admission` | — | — |
| `audit-pqc-cbom` | `pqc_cbom` | `cbom` | `cbom_sha256` |
| `analyze-graph-phi` | `graph_phi` | — | — |
| `evaluate-decision-gate` | `decision_gate` | — | — |
| `audit-spreadsheet` | `spreadsheet_audit` | — | — |
| `quarantine-document` | `doc_quarantine` | — | — |
| `check-payee-shield` | `payee_shield` | — | — |
| `check-sovereignty-dial` | `sovereignty_dial` | — | — |
| `audit-commerce-margin` | `commerce_margin` | — | — |
| `check-decimal-migration` | `decimal_migration` | — | — |
| `check-agent-shield` | `agent_shield` | `redacted_payloads`, an empty list when no payload was sent | `redacted_payloads_sha256` |
| `plan-causal-undo` | `causal_undo` | — | — |
| `arbitrate-decision` | `decision_arbiter` | — | — |
| `plan-token-diet` | `token_diet` | — | — |
| `verify-licence` | `licence_verify` | — | — |
| `replay-policy` | `policy_replay` | — | — |
| `audit-wasm-bounds` | `wasm_bounds_gate` | — | — |
| `check-command-grammar` | `command_grammar_guard` | — | — |
| `audit-model-header` | `model_header_audit` | — | — |
| `guard-wire-frame` | `wire_protocol_guard` | — | — |
| `gate-dicom-phi` | `dicom_phi_gate` | — | — |
| `verify-tpm-quote` | `tpm_quote_verify` | — | — |
| `gate-fhir-bundle` | `fhir_bundle_gate` | — | — |
| `grade-sbom-cra` | `sbom_cra_rubric` | — | — |
| `audit-proof-axioms` | `proof_axiom_audit` | — | — |
| `resolve-control-evidence` | `control_evidence_resolve` | — | — |
| `screen-procurement-awards` | `procurement_screen_stateless` | — | — |
| `monitor-optimality-drift` | `optimality_drift_monitor` | — | — |
| `reconcile-shadow-ai` | `shadow_reconcile_diff` | — | — |
| `assemble-board-pack` | `board_assurance_pack` | — | — |

## MCP Tools (85)

| Tool | Endpoint / Mode | Auth Required | Offline Signature Check |
| :--- | :--- | :--- | :--- |
| `list_apis` | Local catalog | None | — |
| `api_health` | `GET /v1/health` + keys | None | Measures local WASM SHA-256 |
| `whoami` | `GET /v1/whoami` | Any `PRESENCIS_API_KEY` | None (unsigned account metadata) |
| `verify_bom` | `POST /v1/verify/bom` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `attest_compute` | `POST /v1/compute/attest` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `verify_tfpak` | `POST /v1/verify/tfpak` | Optional | Local JCS + WASM (signed `200` and `422`) |
| `sign_release` | `POST /v1/release/sign` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `verify_causal` | `POST /v1/causal/verify` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `verify_attestation` | `POST /v1/attestation/verify` | Optional | Local JCS + WASM (signed `verified` and `rejected`) |
| `scrub_pii` | `POST /v1/privacy/pii-scrub` | Optional | Local JCS + WASM + scrubbed output and `rehydration_map` digests |
| `disperse_erasure` | `POST /v1/custody/disperse` | Optional | Local JCS + WASM + shard digests and Merkle root |
| `reconstruct_erasure` | `POST /v1/custody/reconstruct` | Optional | Local JCS + WASM + payload digest |
| `resolve_residency` | `POST /v1/sovereignty/residency` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `export_siem` | `POST /v1/sovereignty/siem-export` | Optional | Local JCS + WASM + export digest |
| `resolve_kyb` | `POST /v1/corporate/kyb-resolve` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `screen_polypharmacy` | `POST /v1/clinical/polypharmacy` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `triage_clinical` | `POST /v1/clinical/triage` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `propagate_reg_impact` | `POST /v1/regulatory/impact` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `report_fairness` | `POST /v1/governance/fairness-report` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `compare_vendor_matrix` | `POST /v1/governance/vendor-matrix` | Optional | Local JCS + WASM + `blind_mapping` digest |
| `compile_knowledge_pack` | `POST /v1/knowledge/compile-pack` | Optional | Local JCS + WASM + pack digest |
| `review_ai_proposal` | `POST /v1/clinical/ai-proposal` | Optional | Local JCS + WASM + `review_envelope` digest and fixed statements |
| `route_duty_escalation` | `POST /v1/clinical/duty-escalation` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `assess_ehds_access` | `POST /v1/clinical/ehds-access` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `check_life_safety_redirect` | `POST /v1/safety/life-safety-redirect` | Optional | Local JCS + WASM + fixed statement |
| `screen_model_admission` | `POST /v1/security/model-admission` | Optional | Local JCS + WASM + fixed statements |
| `audit_pqc_cbom` | `POST /v1/security/pqc-cbom` | Optional | Local JCS + WASM + CBOM digest |
| `analyze_graph_phi` | `POST /v1/compute/graph-phi` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `evaluate_decision_gate` | `POST /v1/compute/decision-gate` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `audit_spreadsheet` | `POST /v1/compute/spreadsheet-audit` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `quarantine_document` | `POST /v1/security/doc-quarantine` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `check_payee_shield` | `POST /v1/finance/payee-shield` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `check_sovereignty_dial` | `POST /v1/governance/sovereignty-dial` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `audit_commerce_margin` | `POST /v1/compute/commerce-margin` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `check_decimal_migration` | `POST /v1/compute/decimal-migration` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `check_agent_shield` | `POST /v1/compute/agent-shield` | Optional | Local JCS + WASM + `redacted_payloads` digest |
| `plan_causal_undo` | `POST /v1/compute/causal-undo` | Optional | Local JCS + WASM + plan digest |
| `arbitrate_decision` | `POST /v1/compute/decision-arbiter` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `plan_token_diet` | `POST /v1/compute/token-diet` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `verify_licence` | `POST /v1/compute/licence-verify` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `replay_policy` | `POST /v1/compute/policy-replay` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `audit_wasm_bounds` | `POST /v1/security/wasm-bounds` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `check_command_grammar` | `POST /v1/safety/command-grammar` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `audit_model_header` | `POST /v1/security/model-header` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `guard_wire_frame` | `POST /v1/industrial/wire-protocol` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `gate_dicom_phi` | `POST /v1/clinical/dicom-phi` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `verify_tpm_quote` | `POST /v1/attestation/tpm-quote` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `gate_fhir_bundle` | `POST /v1/clinical/fhir-bundle` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `grade_sbom_cra` | `POST /v1/supply-chain/sbom-cra` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `audit_proof_axioms` | `POST /v1/assurance/proof-audit` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `resolve_control_evidence` | `POST /v1/governance/control-evidence` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `screen_procurement_awards` | `POST /v1/finance/procurement-screen` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `monitor_optimality_drift` | `POST /v1/compute/optimality-drift` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `reconcile_shadow_ai` | `POST /v1/governance/shadow-reconcile` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `assemble_board_pack` | `POST /v1/governance/board-assurance` | Optional | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `ratchet_append` | `POST /v1/vsbom/ratchet` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `ratchet_head` | `GET /v1/vsbom/ratchet/{subject}` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local JCS + WASM (`body_or_legacy`) |
| `mandate_open` | `POST /v1/mandates` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local JCS + WASM (`envelope` key binding) |
| `mandate_reserve` | `POST /v1/mandates/{id}/reserve` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local JCS + WASM (`envelope` key binding) |
| `mandate_settle` | `POST /v1/mandates/{id}/settle` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local JCS + WASM (`envelope` key binding) |
| `mandate_abort` | `POST /v1/mandates/{id}/abort` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local JCS + WASM (`envelope` key binding) |
| `mandate_refund` | `POST /v1/mandates/{id}/refund` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local JCS + WASM (`envelope` key binding) |
| `mandate_tape` | `GET /v1/mandates/{id}/tape` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local chain + WASM sigs (1 page, up to 50) |
| `provenance_append` | `POST /v1/provenance/chains/{chain_id}/events` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `provenance_head` | `GET /v1/provenance/chains/{chain_id}/head` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `provenance_tape` | `GET /v1/provenance/chains/{chain_id}/tape` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local seq + chain + WASM sigs |
| `provenance_proof` | `GET /v1/provenance/chains/{chain_id}/proof/{seq}` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local RFC 6962 Merkle path + WASM sigs |
| `privacy_create_budget` | `POST /v1/privacy/budgets` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `privacy_charge` | `POST /v1/privacy/budgets/{budget_id}/charge` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local JCS + WASM + cap invariant |
| `privacy_tape` | `GET /v1/privacy/budgets/{budget_id}/tape` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local seq + chain + WASM sigs |
| `procurement_screen` | `POST /v1/procurement/ledgers/{ledger_id}/screen` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `procurement_head` | `GET /v1/procurement/ledgers/{ledger_id}/head` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `procurement_tape` | `GET /v1/procurement/ledgers/{ledger_id}/tape` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local seq + chain + WASM sigs |
| `policy_create_baseline` | `POST /v1/policy/baselines` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `policy_check_drift` | `POST /v1/policy/baselines/{baseline_id}/check` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `policy_tape` | `GET /v1/policy/baselines/{baseline_id}/tape` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local seq + chain + baseline-first order + WASM sigs |
| `vcg_clear` | `POST /v1/commerce/clearings/{clearing_id}/vcg` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `spatial_tax_calculate` | `POST /v1/commerce/clearings/{clearing_id}/tax` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `commerce_tape` | `GET /v1/commerce/clearings/{clearing_id}/tape` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local seq + chain + WASM sigs |
| `custody_open_ceremony` | `POST /v1/custody/ceremonies` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `custody_approve_ceremony` | `POST /v1/custody/ceremonies/{ceremony_id}/approve` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local JCS + WASM `Ed25519` + `ML-DSA-65` |
| `custody_tape` | `GET /v1/custody/ceremonies/{ceremony_id}/tape` | Licensed Tier-1 `PRESENCIS_API_KEY` | Local seq + chain + opening-first order + WASM sigs |
| `verify_receipt_offline` | Local verification (complete response with `artifacts`, or `receipt_only: true`) | None | Zero-network by default |
| `verify_tape_offline` | Local verification (all 7 audit-tape ledger types) | None | Zero-network by default |
| `verify_tfpak_offline` | Local WASM (`@presencis/verify`) | None | Zero-network (~11 MiB MCP; 64 MiB CLI) |

</details>

<details>
<summary><strong>Auditor &amp; Integrator Reference: Anonymous Allowance, Receipt Grading, Policy Bounds, Audit/Proxy Scope &amp; Operational Boundaries</strong></summary>

### Anonymous Public Sandbox Allowance & Key Quotas
A compute call made without a key counts against an allowance of 25 attempted calls per UTC day for each /24 IPv4 or /48 IPv6 network. An invalid or malformed attempt that the API refuses with HTTP `400` or `422` counts toward the 25 as well. Once they are spent, such calls return HTTP `429` `public_daily_quota_exceeded` with a `Retry-After` header until the next UTC midnight, and a call refused with that `429` consumes no further allowance. A call with `PRESENCIS_API_KEY` is metered by a separate allowance (25 weighted Compute Credits/day on Free Evaluation, or 10,000–500,000+/month on paid plans) and never by the anonymous IP allowance.

### Receipt Grade & Policy-Drift Bounds
The twenty-two commerce, agent, parser, and assurance receipts, `commerce_margin` through `board_assurance_pack`, must also state their grade: `attestation_tier` as one of the four published tiers, `public_sandbox`, `sandbox_key`, `test_billing_sandbox`, or `licensed_tier1`, and `production_audit_eligible` as `true` only for `licensed_tier1` and `false` for `public_sandbox`, `sandbox_key`, and `test_billing_sandbox`. One without either member, or whose two members contradict each other, is refused with `receipt_grade_contradiction`.

Policy drift limits: a string `required_state` or observed state is at most 128 UTF-8 bytes, `controls` and `observed_controls` are each at most 8 KiB of canonical JSON, and a signed receipt is at most 32 KiB. A full 50-receipt tape page stays under 2 MiB, inside the 4 MiB limit of the client and `verify-tape`.

### Offline Verification, Request Binding & Ledger Completeness
- **Complete response vs. `--receipt-only`:** By default `verify-receipt` checks the RFC 8785 JCS SHA-256 digest, key window, dual Ed25519 + ML-DSA-65 signatures, and every digest-bound side artifact (`missing_required_artifact` / `side_artifact_mismatch` fail closed). With `--receipt-only`, bare `presencis-metered-receipt-v1` receipts without an outer response envelope also require `--policy envelope --key-id <hex>`. For stateless compute operations, supply `--expected-operation <api-slug> --request-file ./request.json` to bind a saved receipt to its exact input request.
- **Sequential ledgers (`provenance`, `privacy`, `procurement`, `policy-drift`, `vcg-tax`, `threshold-custody`):** Without `--head`, `verify-tape` verifies continuity as `genesis_anchored_prefix` or `page_continuity`; supplying a trusted head via `--head` and `--tenant` verifies `complete_ledger`. Spend-mandate tapes verify dual signatures and hash-chain continuity (`anchored`, no `--head`; balance invariants are verified on live transitions). Living VSBOM ratchet entries are queried via `ratchet-head`.
- **TFPAK001 size limits:** Hosted API `<= 4 MiB` JSON envelope; MCP stdio offline `~11 MiB` raw pack; preinstalled local CLI `verify-tfpak-offline` up to `64 MiB` payload (`67,179,885 B` total pack).

### Repository Audit (`audit`) & MCP Firewall Proxy (`proxy`) Scope
- **Local-only credential boundary (`audit`):** `.env` files are never opened. MCP configs (`env`, headers, argv, remote URLs) are scanned locally (12-hex SHA-256 prefix only; `null` for values under 8 chars or digits-only). Every outgoing API payload is screened locally before transmission (`secret_in_payload` blocks without sending). Walks up to 2,000 files (`--max-files`), 1 MiB per file, never following symlinks outside the directory; user home configs are read only with `--scan-user-mcp`. Coverage gaps fail closed (exit `1` as `incomplete`, or `blocked` when a blocking defect is also present).
- **Firewall proxy & `.ptape` (`proxy`, `verify-session-tape`, `undo`):** Governs stdio JSON-RPC `tools/list` and `tools/call` (one message per line; refuses client batches and rejects oversized/inexact server answers as `unknown`). `PRESENCIS_API_KEY` is never passed to the child server. Without `--offline-policy`, tool argument texts go to `api.presencis.dev` for shielding; pass `--offline-policy` for zero network egress. The proxy sees MCP stdio traffic only and cannot intercept direct OS syscalls or out-of-band sockets opened by the child server. Tapes are written only with `--tape <file>` (never overwriting existing files). Anchor `head_entry_sha256` externally to detect whole-file rewrites. `undo` refuses altered tapes, `unknown_execution_outcome`, `ambiguous_write_order`, and credential-shaped identifiers (`secret_in_session_id`, `secret_in_agent_id`, `secret_in_resource`); `rollback_executed` is always `false`.

### Fixed Receipt Statements Checked Automatically

Some receipts make a fixed statement about themselves, and this package refuses one that does not (`receipt_invariant_violated`), even when its signatures are valid:

| Receipt `kind` | Must state |
| :--- | :--- |
| `ai_proposal_gate`, and its `review_envelope` | `authoritative: false` and `applied_to_record: false` |
| `life_safety_redirect` | `llm_invoked: false`, the same route in `verdict` and `dispatch_route`, `model_pipeline` only when there is no emergency and no red flag, and `refused_fail_closed` with `hops: 0` for an emergency without a declared route |
| `model_admission` | `model_executed: false` and `weights_inspected: false` |
| `decision_gate` | `hardware_synthesized: false` and `inputs_verified_externally: false`, counts that match the outcomes in `steps`, a published `reason` in each step that fits its `outcome`, `in_proved_domain: false` for `refuse_out_of_domain` and for no other outcome, `fallback_required` exactly when `out_of_domain_count` is above zero, and the `verdict` those counts give |
| `spreadsheet_audit` | `macros_executed: false` and `workbook_binary_parsed: false`, a known `ref`, `kind`, and `status` for every cell, `error_cells`, `mismatch_cells`, and `float_drift_cells` that name exactly the cells with those statuses (a cell that is both wrong and drifted is in both lists), counts that match them, and the `verdict` those counts give |
| `doc_quarantine` | `document_executed: false`, `macros_executed: false`, and `raw_bytes_inspected: false`, counts that match `findings` (at most 256 are listed), the published severity for every finding code, `finding_codes` that name the codes found, a `citation_summary` that adds up, a critical finding for unequal digests and for every failed citation, and the `verdict` those counts give |
| `payee_shield` | `payment_initiated: false` and `bank_cop_queried: false`, counts that match `findings`, the published severity for every finding code, `finding_codes` that name the codes found, a critical finding when `rail_valid` is false, `cooling_period_active` when `cooling_satisfied` is false, the `verdict` those counts give, and `payee_impersonation_bank_mismatch` with `block_payment` when `directory_match` is `matched_name_rail_changed` and `cooling_satisfied` is null |
| `sovereignty_dial` | `network_enforced: false` and `model_invoked: false`, an `effective_risk_tier` no lower than the rank of the document, each reason in `deny_reasons` that its position, action, destination, classification, and tiers call for and none that they do not, and the `verdict` that `deny_reasons`, `redaction_reasons`, and `confirmation_reasons` give, in that order |
| `commerce_margin` | `payment_moved: false`, line figures and tax by rate that add up, the margin that revenue and cost give, a whole-number cost for every line, costs of at most `900000000000` minor units, no margin at all when `unknown_cost_skus` names an article, a safe discount that ends right before the first breach, the ten `audit_steps` in order, and the `verdict` those findings give |
| `decimal_migration` | `source_code_inspected: false`, a known `root_cause` in every record that stands among its `consistent_causes`, counts that match the records, a `scale` of at most `8`, sums and drifts that its records add up to exactly, `sums_conserved` only when all three sums are equal, and the `verdict` those counts give |
| `agent_shield` | `commands_executed: false` and `network_contacted: false`, a `decision` in every action that its `reasons` give, counts and `reason_codes` that match the actions, a digest for every credential, and the `verdict` of the strictest decision |
| `causal_undo` | `rollback_executed: false`, a `plan_sha256` that is the digest of its own plan, every targeted action exactly once among reversals, conflicts, and outside effects, one conflict per resource with an action that blocks it, a remedy that fits each effect, and the `verdict` the plan gives |
| `decision_arbiter` | `human_decision_made: false`, a confidence of at most `9800` and of `0` beside a blocking defect, a leading plan without one, counts that match the citations and decisions, and the `verdict` they give |
| `token_diet` | `content_read: false` and `content_forwarded: false`, savings that add up to `bytes_saved`, sizes and `fits_context` to match, a known reason for every violation, and the `verdict` they give |
| `licence_verify` | `revocation_list_consulted: false` and `issuer_key_source: caller_supplied`, the seven checks in order, `failed_checks` that name the ones that failed, `claims_authenticated` only with a valid signature, a `validity_window` that passes only when `evaluated_at` is not after `expires_at`, and the `verdict` of the first failed check |
| `wasm_bounds_gate` | `module_executed: false` |
| `command_grammar_guard` | `command_executed: false` |
| `model_header_audit` | `weights_inspected: false` |
| `wire_protocol_guard` | `frame_forwarded: false` |
| `dicom_phi_gate` | `pixels_inspected: false` |
| `policy_replay` | `rules_promoted: false`, flips, mistakes, and incidents that match their event identifiers, no event that is both allowed and denied, `false_negatives` equal to `historical_false_negatives` less the incidents prevented plus those introduced, rule matches that add up to `total_events`, and the `verdict` that the counts and your two limits give |

### Per-Domain Operational Scope

What these receipts do not claim:

- **Attestation** checks declared values against your policy, plus an Ed25519 quote signature when supplied. It does not validate hardware vendor X.509 certificate chains.
- **Procurement** decisions are signals for human review, not findings of fraud.
- **Policy drift** compares the control states you report. It does not inspect the assessed system and is not a certification or legal advice.
- **Tax** receipts are calculation records, not tax advice.
- **Custody** collects separate Ed25519 participant approvals, not one combined threshold signature, and never receives a participant private key.
- **Scrubbing** recognises values by exact structural rule. A name in free text is left in place unless you list it in `custom_literals`. The raw text is sent to the API to be scrubbed.
- **Erasure shards** are not encrypted, and the API does not store them. Keeping them confidential and apart is up to you.
- **Residency** names the legal nationality of an operator, not where a byte was written. An operator outside the catalog is reported as `not_assessed`, never as a pass.
- **Security exports** attest a faithful translation of your findings, not that the findings are true.
- **KYB** checks identifiers by their published rules. It queries no register and performs no sanctions or adverse media screening.
- **Clinical** results are decision support. They never replace a prescriber, pharmacist, or attending clinician. An unmapped medicine has not been cleared, and a verdict or risk band of `incomplete` is never a pass. The sepsis pathway is selected only when you declare `suspected_infection`; the qSOFA score alone does not select it.
- **Regulatory impact** is a routing aid, not legal advice. A derived status is capped at `partial`.
- **Fairness** screening uses the four-fifths ratio, which is a heuristic and not a legal finding. A suppressed group was withheld, not cleared, and `insufficient_evidence` means the screen could not run.
- **Vendor rankings** restate the scores and weights you submit.
- **Knowledge packs** record links as declared and never check them for truth.
- **AI proposal reviews** are decision support. The API returns a service-signed receipt of a declared clinician review: the signatures are its own, and it does not verify a cryptographic signature or credential of the clinician. A proposal is never authoritative and is never written to a record, even when the review accepts it. The API authenticates no reviewer and does not judge clinical accuracy: it compares the names, roles, and times you submit.
- **Duty routing** is decision support. It knows only the rota you submit and reports an empty or disputed role as a gap. It sends no message and places no call.
- **EHDS dossier checks** are decision support, not legal advice. `permit_dossier_ready` means that no gap checked here was found. Only the national Health Data Access Body can grant a permit. A withheld group was suppressed either because its count fell below the threshold or as complementary suppression to protect another withheld count; the receipt intentionally does not distinguish which applies to a given row, and a withheld group is not cleared. `suppression_threshold` must be at least `3`, and is `5` if you leave it out.
- **Life-safety screening** is decision support, never a diagnosis. Send `emergency_route_declared: true` explicitly if your system has an emergency route: when it is left out, an emergency fails closed with `refused_fail_closed` and `hops: 0`. The screen matches published red-flag wording in English only. A message with no match has not been found safe, no call is placed, and nobody is notified. In an emergency, contact the local emergency services.
- **Model admission** reads the structure you extracted from the file. It does not run the model or inspect its weights, so `admit` is not proof that the model behaves safely.
- **Cryptographic inventories** are classified as declared, and nothing is scanned. The quantum horizon is an assumption, not a forecast. An operator outside the catalog is reported as `not_assessed`, never as safe.
- **Graph analysis** describes the graph you submit, not the live network behind it.
- **Decision gates** are evaluated in software. No hardware is run, and the inputs are taken as you state them, so `allow` is only as good as the observations behind it. `refuse_out_of_domain` means that the rule has nothing to say about that input. It is neither a pass nor a denial.
- **Spreadsheet audits** recalculate the cells you submit. No workbook file is opened, no macro is run, and a sheet that you leave out is not looked at.
- **Document quarantine** screens what you extracted from the file and never the file itself, so `admit` means only that none of the listed hazards was found. A quotation of part of a source span is checked for its position alone.
- **Payee screening** checks the arithmetic and format of bank coordinates and compares the payee with the directory you supply. It starts no payment, queries no bank, confirmation-of-payee service, or sanctions list, and does not establish who holds an account. The United Kingdom check is of format alone. The receipt has a mask and a digest in place of each account, but someone able to try every number could still work an account number out from its digest.
- **Sovereignty decisions** are policy evaluations, not controls. They call no model and block no traffic. Your runtime still has to enforce the verdict, redact, and ask the user.
- **Commerce margins** are worked out from the prices, landed costs, and tax rates you submit. The margin is that of the order before refunds. Cumulative partial refunds are checked separately, to the penny, against what the buyer paid. Nothing is looked up, no money moves, and the answer is not tax advice. A line without a landed cost is refused and never counted as free.
- **Decimal migrations** compare results. No source program is read or run, and a cause is the explanation that fits the figures. Records that you leave out are not covered.
- **Agent checks** are static. No command is run and no host is contacted, so `allow` means only that no rule objected, and your runtime still has to stop what is denied. A credential that is found is named by its place and digest and never repeated.
- **Undo plans** revert nothing. A dependency that you did not declare is not seen, and an effect that has left the system is never called undone.
- **Decision reviews** rank and compare. They do not judge whether a source is true, and a person still has to decide.
- **Token diets** work on sizes, digests, and labels. A system message is never left out. No content is read, so a wrong label is not noticed, and your runtime does the trimming.
- **Licence checks** by this tool are a hosted evaluation and need a connection. An air-gapped site checks the licence locally, in its own binary or with an offline Ed25519 library, and the receipt of a hosted check can be verified offline. The issuer key comes from your request: `valid` proves who signed only if you already held that key from the issuer. No revocation list is consulted.
- **Policy replays** speak for the events you submit and for no others. `safe_to_promote` is not an approval, and no rule is put into use.
- **Parser gates** (`audit_wasm_bounds`, `check_command_grammar`, `audit_model_header`, `guard_wire_frame`, `gate_dicom_phi`) read the bytes or words you send and nothing else: no module or command is executed, no weight or pixel is inspected, and no frame is forwarded. `admit` means that none of the published findings applies, not that the input is safe.
- **FHIR bundle gates** are NHS clinical-safety-aligned design (DCB0129/0160); decision-support evidence — does not replace licensed clinical judgement or constitute a CSO-approved clinical safety case.
- **TPM quotes** are checked against the register values, the nonce, and the key that you state. No certificate is checked, so `verified` does not show that the key belongs to a genuine TPM.
- **Assurance and governance results** (`grade_sbom_cra`, `audit_proof_axioms`, `resolve_control_evidence`, `screen_procurement_awards`, `monitor_optimality_drift`, `reconcile_shadow_ai`, `assemble_board_pack`) speak for what you submit: an SBOM grade is not a conformity assessment, a clean proof audit does not prove a theorem, readiness is not an audit, a procurement signal is not a finding of fraud, a reconciliation is as complete as your telemetry, and a board pack is an evidence artifact for the stated coverage, never a certification.

</details>

## License

Apache-2.0 — Copyright 2026 Presencis Ltd.
