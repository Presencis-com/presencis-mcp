# Presencis Global API Platform (`@presencis/mcp`)

Standard **Model Context Protocol (MCP)** server and **headless CLI** for the **[Presencis Global API Platform](https://presencis.dev/apis/)** (`api.presencis.dev`) — deterministic enterprise & agent APIs, solvers, AI guardrails, proof-carrying APIs, a deep range of MCP tools (`npx -y @presencis/mcp`), EU-resident and multi-region sovereign custody ledgers (EU live today; US & additional regions via enterprise residency plans), and automatic offline **Ed25519 + NIST FIPS 204 ML-DSA-65** signature verification inside the pinned 128 KB WebAssembly verifier (`@presencis/verify`). Published open specs (Zenodo DOIs, SchemaStore `#7009`), direct procurement.

- **Zero framework bloat:** Native Node.js 20+ ESM with a single dependency (`@presencis/verify`). Supports MCP protocol versions `2025-03-26` (including JSON-RPC batches) and `2024-11-05`.
- **Offline verification by default:** For every signed receipt returned by `api.presencis.dev` (including signed HTTP `422` `TFPAK001` pack refusals and paginated spend-mandate audit tapes), RFC 8785 JCS canonicalization, SHA-256 hashing, and key-window bounds are checked locally in Node.js while both `Ed25519` and `ML-DSA-65` signatures are verified inside the pinned `128,499 B` zero-import WebAssembly core (`SHA-256: 523cf4ee412363ed66595c11b78b08836f58504d069dc6fd1eeb9d21e1314d71`).
- **Strict credential boundary:** `PRESENCIS_API_KEY` is read strictly from the server environment — never passed through LLM tool arguments, never echoed in errors, and HTTP redirects are rejected (`redirect: "error"`).
- **Returned files are checked too:** scrubbed text and tags, shards, reconstructed payloads, security exports, knowledge packs, mapping tables, review envelopes, redacted agent payloads, and cryptographic inventories (CBOMs) travel beside the receipt, not inside it. Each one is hashed locally and compared with the digest in the signed receipt. One changed bit gives `ok: false`, and the altered file is never handed back.
- **Public sandbox works immediately:** `verify_bom`, `attest_compute`, `verify_tfpak`, `sign_release`, `verify_causal`, `verify_attestation`, all 32 [compute tools](#compute-apis), and all offline verification tools run with zero signup or API key.
- **Exact integers, never rounded:** amounts, auction capacities and demands, tax rates, custody thresholds, attestation age limits, TCB components, shard counts, ownership shares, clinical observations, group counts, vendor scores, rota precedence, cohort counts, tensor shapes and offsets, key lengths, edge weights, spreadsheet decimal places, document sizes and byte offsets, cooling-off hours, and risk tiers are checked on the raw JSON text. The commerce, migration, agent, licence, and policy requests take no fraction at all, so every number in them is held to the same rule, and amounts with decimals travel as text. Text, a boolean, a list, or an object where their contract has a whole number, such as `"unit_landed_cost_minor": {}`, is refused before anything is sent or compared. A `null` there is passed on, because a cost that is `null` is one you do not know. A tensor `shape` or `data_offsets` may hold nothing but exact non-negative integers, so `[null]`, `[0, "4"]`, and `[-1]` are refused before anything is sent. A value such as `9007199254740993` or `1.00000000000000001` is refused locally instead of being silently rounded. Text, `null`, a boolean, a list, or an object in place of such an integer is refused locally as well: `"decimal_places": "2"` and `"amount_minor_units": null` are never sent. The same goes for anything but an object in place of `tcb_version`, `min_tcb_version`, the `scores` of a vendor, or the `inputs` of a decision gate, so `"inputs": null` and `"inputs": [1.5]` are never sent. Those `inputs` take booleans and exact integers and nothing else. They are the one place where a negative integer, or one above `4294967295`, is let through: the API answers it with a signed `refuse_out_of_domain`.

Release `0.8.0` ships 43 live APIs across 71 MCP tools: 35 work immediately in the public sandbox with zero signup or API key, and 8 persistent sovereign custody ledgers unlock with a Licensed Tier-1 key.

---

## Quickstart — MCP Clients

### Claude Code

```bash
claude mcp add presencis -- npx -y @presencis/mcp
```

With an API key — use a free 14-day evaluation key from [console.presencis.dev/login](https://console.presencis.dev/login) for higher stateless API quotas, or a **Licensed Tier-1 key** from [presencis.dev/licensing/#offer-desk](https://presencis.dev/licensing/#offer-desk) to unlock EU-resident stateful custody ledgers (US & additional regions available via enterprise residency plans: `ratchet_*`, `mandate_*`, `provenance_*`, `privacy_*`, `procurement_*`, `policy_*`, `vcg_clear` / `spatial_tax_calculate` / `commerce_tape`, `custody_*`):

```bash
# Export PRESENCIS_API_KEY in your shell profile or secrets manager first
# (avoids storing the live key in shell command history):
claude mcp add presencis -e 'PRESENCIS_API_KEY=${PRESENCIS_API_KEY}' -- npx -y @presencis/mcp
```

### Codex CLI (`~/.codex/config.toml`)

```toml
[mcp_servers.presencis]
command = "npx"
args = ["-y", "@presencis/mcp"]
# Optional: evaluation key (stateless APIs) or Licensed Tier-1 key (EU ledgers)
# env = { PRESENCIS_API_KEY = "pk_live_..." }
```

### Cursor / Windsurf / Claude Desktop / Gemini CLI (`mcp.json`)

```json
{
  "mcpServers": {
    "presencis": {
      "command": "npx",
      "args": ["-y", "@presencis/mcp"],
      "env": {
        "PRESENCIS_API_KEY": "pk_live_optional"
      }
    }
  }
}
```

*(Omit `env` completely to use the free public sandbox and zero-network offline verification tools.)*

---

## Quickstart — Headless CLI

The same package runs headless shell commands with deterministic JSON output and clean exit codes (`0` = verified/ok, `1` = verification failure / API error, `2` = usage error):

```bash
# Check live API health, published keys, and measured local 128 KB WASM digest parity
npx -y @presencis/mcp health

# Show the workspace, plan, API scopes, and quota behind your key (any key; uses no verification units)
PRESENCIS_API_KEY=pk_live_... npx -y @presencis/mcp whoami

# Verify an AI-BOM, CBOM, VSBOM, CycloneDX 1.4-1.6, or SPDX 2.2-2.3 document
# (preserves exact input bytes for CycloneDX/SPDX inventory Merkle roots)
npx -y @presencis/mcp verify-bom ./release-vsbom.json

# Check LIP-COMPUTE 1.0 energy telemetry and parity fields
npx -y @presencis/mcp attest-compute ./compute-run.json

# Append to a Tier-1 EU Living VSBOM Ratchet ledger (Licensed Tier-1 key required)
PRESENCIS_API_KEY=pk_live_... npx -y @presencis/mcp ratchet-append ./living-vsbom.json

# Open a non-custodial Spend Mandate and verify one audit tape page (up to 50 receipts;
# repeat with --after <next_after> --prev <lastReceiptSha256> until next_after is null)
PRESENCIS_API_KEY=pk_live_... npx -y @presencis/mcp mandate-open ./mandate.json
PRESENCIS_API_KEY=pk_live_... npx -y @presencis/mcp mandate-tape demo-mandate-001 --after 0

# Check enclave or TPM attestation claims (no key required; exits 1 when the signed verdict is "rejected")
npx -y @presencis/mcp verify-attestation ./enclave-quote.json
```

Commands for the procurement, policy, commerce, and custody ledgers (Licensed Tier-1 key in `PRESENCIS_API_KEY`; replace `presencis-mcp` with `npx -y @presencis/mcp` if the package is not installed):

```bash
# Screen a supplier invoice, then read the ledger head and its audit tape
presencis-mcp procurement-screen supplier-ledger-01 ./invoice.json
presencis-mcp procurement-head supplier-ledger-01
presencis-mcp procurement-tape supplier-ledger-01

# Open an immutable control baseline, then check observed control states against it
presencis-mcp policy-create-baseline ./baseline.json
presencis-mcp policy-check-drift credit-engine-baseline ./observed-controls.json
presencis-mcp policy-tape credit-engine-baseline

# Clear a sealed auction and calculate tax; both receipts share one chained sequence
presencis-mcp vcg-clear clearing-2026-12 ./auction-round.json
presencis-mcp spatial-tax clearing-2026-12 ./tax-line.json
presencis-mcp commerce-tape clearing-2026-12

# Open a t-of-n approval ceremony and submit participant approvals (never a private key)
presencis-mcp custody-open ./ceremony.json
presencis-mcp custody-approve release-ceremony-01 ./approval-alice.json
presencis-mcp custody-tape release-ceremony-01
```

On these ledgers, exit code `0` means the call succeeded and its receipt verified. It does not mean the outcome was favourable: read `risk_decision`, `compliant`, or `quorum_reached` on the receipt before acting.

Policy drift limits: a string `required_state` or observed state is at most 128 UTF-8 bytes, `controls` and `observed_controls` are each at most 8 KiB of canonical JSON, and a signed receipt is at most 32 KiB. A full 50-receipt tape page therefore stays under 2 MiB, inside the 4 MiB limit of the client and `verify-tape`. The API refuses anything larger with HTTP `422`.

### Compute APIs

Stateless compute commands do the work and return a dual-signed receipt for it. None needs a key or stores anything. Each takes one JSON file, or `-` for stdin:

```bash
# Replace personal data and secrets with stable tokens
presencis-mcp scrub-pii ./text.json

# Split bytes into n shards, then rebuild them from any k
presencis-mcp disperse-erasure ./payload.json
presencis-mcp reconstruct-erasure ./shards.json

# Screen destinations against a residency policy; export findings as OCSF, CEF, or SARIF
presencis-mcp resolve-residency ./destinations.json
presencis-mcp export-siem ./findings.json

# Check company identifiers and trace beneficial ownership
presencis-mcp resolve-kyb ./company.json

# Clinical decision support: medication interactions and early-warning scores
presencis-mcp screen-polypharmacy ./medications.json
presencis-mcp triage-clinical ./observations.json

# Trace a changed control across frameworks; report group outcomes; rank vendors
presencis-mcp propagate-reg-impact ./changed-controls.json
presencis-mcp report-fairness ./groups.json
presencis-mcp compare-vendor-matrix ./matrix.json

# Compile documents into addressable, digest-checked spans
presencis-mcp compile-knowledge-pack ./documents.json

# Healthcare decision support: hold an AI proposal for its clinician, and find who is on duty
presencis-mcp review-ai-proposal ./proposal.json
presencis-mcp route-duty-escalation ./rota.json

# Healthcare decision support: check a health-data dossier, and screen a message before any model reads it
presencis-mcp assess-ehds-access ./dossier.json
presencis-mcp check-life-safety-redirect ./message.json

# Screen a model file's declared structure; classify cryptography and get a CycloneDX 1.6 CBOM
presencis-mcp screen-model-admission ./model-header.json
presencis-mcp audit-pqc-cbom ./crypto-inventory.json

# Find the weak points of a declared network graph
presencis-mcp analyze-graph-phi ./graph.json

# Evaluate one to four verified decision gates; decide whether an action may leave the workspace
presencis-mcp evaluate-decision-gate ./gates.json
presencis-mcp check-sovereignty-dial ./action.json

# Recalculate spreadsheet cells exactly; screen what was extracted from a document
presencis-mcp audit-spreadsheet ./cells.json
presencis-mcp quarantine-document ./document-parts.json

# Screen a payee before a payment is released
presencis-mcp check-payee-shield ./payment.json

# Find the discount at which an order stops making money; compare an old and a new ledger to the penny
presencis-mcp audit-commerce-margin ./order.json
presencis-mcp check-decimal-migration ./records.json

# Check what an agent wants to run, call, and send; plan how to take back one agent and keep the rest
presencis-mcp check-agent-shield ./actions.json
presencis-mcp plan-causal-undo ./action-log.json

# Turn a blocked queue into one question; list what a model call can leave out
presencis-mcp arbitrate-decision ./review.json
presencis-mcp plan-token-diet ./context.json

# Verify a signed licence without a licence server; run new rules over past decisions
presencis-mcp verify-licence ./licence.json
presencis-mcp replay-policy ./replay.json
```

For example, `payload.json` for `disperse-erasure`:

```json
{ "payload_b64": "AQIDBA==", "k": 2, "n": 4, "object_id": "case-file-1" }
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

A returned file that does not match is refused with `side_artifact_mismatch`. One that is absent when it should be there is refused with `missing_required_artifact`, and one that should not be there with `unexpected_side_artifact`. In all three cases the output has neither the file nor the receipt.

Some receipts make a fixed statement about themselves, and this package refuses one that does not, even when its signatures are valid:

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
| `policy_replay` | `rules_promoted: false`, flips, mistakes, and incidents that match their event identifiers, no event that is both allowed and denied, `false_negatives` equal to `historical_false_negatives` less the incidents prevented plus those introduced, rule matches that add up to `total_events`, and the `verdict` that the counts and your two limits give |

A receipt that breaks its statement is refused with `receipt_invariant_violated`, live and offline, with or without `--receipt-only`. A `review_envelope` that matches its digest but breaks the statement is refused with `invalid_side_artifact`.

The eight commerce and agent receipts, `commerce_margin` through `policy_replay`, must also state their grade: `attestation_tier` as one of the four published tiers, `public_sandbox`, `sandbox_key`, `test_billing_sandbox`, or `licensed_tier1`, and `production_audit_eligible` as `true` only for `licensed_tier1` and `false` for `public_sandbox`, `sandbox_key`, and `test_billing_sandbox`. One without either member, or whose two members contradict each other, is refused with `receipt_grade_contradiction`. A receipt of any other kind is refused with the same code when it states a grade that contradicts itself.

A `payee_shield` receipt may carry bank coordinates only as a mask and a digest. When you submit a payment, a receipt that repeats an IBAN, sort code, account number, or routing number from your request is refused with `receipt_binding_mismatch`, whatever separators or letter case it uses, and `rail_sha256` and `payee_name_sha256` must be the digests of the account and the name you sent. That covers every member of the receipt, `payment_id` and `matched_known_payee_id` included, so give payments and payees identifiers of their own and never an account number.

The live answer is also held to what you sent: a gate with an integer outside `0` to `4294967295` must end in `refuse_out_of_domain`, each cell must have the `ref`, kind, and `declared_result` you submitted, `digest_check` must follow from your two digests, a matched payee must be one from your directory, `effective_risk_tier` must be the highest of your three, and an action that leaves the tenant for a `target_jurisdiction` outside your `allowed_jurisdictions` must be denied with `target_jurisdiction_not_allowed` (without a list of yours, the EEA states, `CH`, and `GB` are allowed). A licence must pass its `validity_window` exactly when `evaluated_at` lies between `not_before` and `expires_at`, both included, and every event in a policy replay must be one you sent, with the recorded decision that the flip turns round. Each line of an order must carry the landed cost that its quantity and your unit costs give, and an undo plan must take back exactly the actions that your log allows, newest first, while each conflict in it must name exactly the later writes that meet its resource and stay. These checks need your request. They run on every live answer, and on a saved receipt when you supply the request with it.

When the API refuses a request, the output has its `error` text and `details` and nothing else from the response. An answer without a signed receipt is refused with `missing_receipt`, and nothing from that response is repeated.

A receipt or audit tape that fails its offline check is never repeated either. The output then has `signed: false`, a `code`, an `error`, and the result of the check in `offline_verification`.

The same goes for an authentic receipt that this package cannot accept: one that does not answer your exact request (`receipt_binding_mismatch`), one that breaks its fixed statement, or one that came with a wrong or missing file. It may belong to another request, so the output has `signed: true` and the reason, and never the `receipt`, its `key_id`, or anything that came with it. `verify-receipt` gives a refused saved receipt the same treatment: it says why, and names neither the key nor the receipt digest.

Exit code `0` means the receipt is authentic, answers your exact request, and matches everything returned with it. It does not mean the finding was favourable: read `verdict`, `overall_verdict`, `risk_flags`, or `adverse_impact_groups` on the receipt. `check-life-safety-redirect` exits `0` for an emergency too, `screen-model-admission` and `quarantine-document` exit `0` for a rejected file, `check-payee-shield` exits `0` for a blocked payment, and `check-sovereignty-dial` and `check-agent-shield` exit `0` for a denied action. So do `audit-commerce-margin` for a breached floor, `verify-licence` for a licence that fails, and `replay-policy` for a regression. The one exception is `reconstruct-erasure`, which exits `1` with `payload_digest_mismatch` when the result is not the payload named by `expected_payload_sha256`.

Scrubbed output can still hold personal data that no rule recognised, so it is never part of the signed receipt. You can keep the receipt as an audit record without keeping the text. `rehydration_map` holds the original personal values. Ask for it only when you need to reverse the tokens, and keep it out of logs and chat transcripts.

### Verify a Saved Response

To check a saved response later, pass the whole CLI output to `verify-receipt`. The response must be complete: every file its receipt requires has to be there and match its signed digest.

```bash
presencis-mcp disperse-erasure ./payload.json > ./dispersed.json
presencis-mcp verify-receipt ./dispersed.json --keys ./presencis-verify-keys.json
```

If you kept only the receipt, say so with `--receipt-only`:

```bash
presencis-mcp verify-receipt ./receipt.json --receipt-only --keys ./presencis-verify-keys.json
```

A passing result always says which of the two was done:

| | Default: complete response | `--receipt-only` |
| :--- | :--- | :--- |
| Receipt digest, key window, and both signatures | Checked | Checked |
| The receipt has a well-formed digest for each file it must commit to | Checked | Checked |
| Files returned beside the receipt | Checked | Not checked |
| A required file is absent | Refused with `missing_required_artifact` | Listed in `missing_artifacts` |
| `verification_scope` | `complete_response` | `receipt_only` |
| `artifacts_checked` | `true` | `false` |

Neither of the two shows which request a receipt answers, and `request_binding_checked` is `false` in both. To check that as well, supply the original request:

```bash
presencis-mcp audit-commerce-margin ./order.json > ./margin.json
presencis-mcp verify-receipt ./margin.json --expected-operation commerce_margin --request-file ./order.json --keys ./presencis-verify-keys.json
```

`--expected-operation` is the API slug that `list-apis` gives. The receipt is then held to the request exactly as the live answer was: its digest, kind, and schema, every member that it repeats, and every figure that the request settles. A passing result has `request_binding_checked: true`, and a receipt for any other request is refused with `receipt_binding_mismatch`. The two flags work with and without `--receipt-only`, and one without the other is refused. A request that cannot be used, such as one with `4500.00000000000000001` where only a whole number may stand, is refused with `invalid_argument` and `request_binding_checked: false`, and is never rounded. They cover the stateless compute APIs.

A receipt that requires no file, such as one from `resolve-kyb`, is a complete response by itself. `artifacts.checked` lists the files that were compared. With `--receipt-only`, `unchecked_artifacts` lists any files that were in the input but were not compared.

A receipt must commit to the files issued with it even when you check it alone. One whose digest is missing or malformed, such as an `ai_proposal_gate` receipt without a 64-character `review_envelope_sha256` or a `pqc_cbom` receipt without `cbom_sha256`, is refused with `invalid_artifact_commitment`, with or without `--receipt-only`.

A scrub receipt states whether `rehydration_map` was issued with it. `rehydration_map_included` is `true` only when you sent `include_rehydration_map: true`, and `token_map_sha256` is then a digest; otherwise it is `null`. A saved response that has lost its map is refused like any other incomplete one, and that includes the empty map `{}` of a scrub that redacted nothing. A receipt in which the two fields contradict each other is refused with `invalid_artifact_commitment`, with or without `--receipt-only`.

The MCP tool `verify_receipt_offline` works the same way: pass the returned files in `artifacts`, or set `receipt_only: true`. It refuses the two together, and it refuses a `receipt_only` that is not a boolean. The request goes in `expected_operation` and `expected_document`.

### Check Which Workspace a Key Belongs To

`presencis-mcp whoami` (MCP tool `whoami`) calls `GET /v1/whoami` with the key in `PRESENCIS_API_KEY`. It works with any evaluation or Licensed Tier-1 key and uses no verification units. It takes no arguments, so a key never appears in command arguments or tool calls.

| Fields | Meaning |
| :--- | :--- |
| `tenant_id`, `workspace_slug`, `display_name` | The workspace. `workspace_slug` and `display_name` are `null` until they are set |
| `key_label`, `key_prefix`, `created_by_email` | The key. `key_prefix` and `created_by_email` are `null` when not recorded; the full key is never returned |
| `tier`, `plan`, `allowed_apis`, `expires_at` | What the key may call, and until when (`null` means no expiry) |
| `test_billing`, `production_audit_eligible` | Whether receipts issued to the key count as production evidence |
| `daily_quota`, `used_today` | Daily verification units |
| `monthly_unit_quota`, `used_month`, `topup_unit_balance` | Monthly pool (`0` means no monthly pool) and prepaid units |

The answer is account metadata, not a signed receipt. A response is refused with `invalid_response` when a field is missing or malformed, when `tier`, `test_billing`, and `production_audit_eligible` contradict each other, when an evaluation key lists an API outside the 35 stateless ones, or when a field carries a complete API key, webhook secret, or bearer token. A quota or usage counter that is not an exact non-negative integer is refused with `invalid_json_response`. Fields not listed above are dropped. An invalid, revoked, or expired key exits `1` with the API error code in `code`; an unrecognised error code is reported as `whoami_failed`. A missing key reports `missing_api_key` without sending a request.

### Zero-Network Offline Verification (Air-Gapped / CI)

For strict zero-network workflows, install `@presencis/mcp` once during image build and invoke the local `presencis-mcp` binary directly (avoiding `npx`, which may query npm):

```bash
# Install once while online
npm install -g @presencis/mcp

# Save a keys snapshot once (optional; verify-receipt accepts either raw keys or CLI output)
presencis-mcp keys > ./presencis-verify-keys.json

# Run completely offline (zero network egress):
# 1. Verify a TFPAK001 binary pack up to 64 MiB payload from local disk
presencis-mcp verify-tfpak-offline ./dist/release.tfpak ./publisher-pins.json

# 2. Verify a previously saved API response offline against the saved keys snapshot
#    (add --receipt-only if you kept only the receipt of a response that came with files)
presencis-mcp verify-receipt ./saved-response.json --keys ./presencis-verify-keys.json
#    (add --expected-operation <api-slug> --request-file ./request.json to check that it answers that request)

# 3. Verify a saved audit tape page offline (exactly one ledger identifier per call)
presencis-mcp verify-tape ./saved-mandate-tape.json --mandate demo-mandate-001 --keys ./presencis-verify-keys.json
presencis-mcp verify-tape ./saved-provenance-tape.json --chain release-pipeline-01 --keys ./presencis-verify-keys.json
presencis-mcp verify-tape ./saved-privacy-tape.json --budget clinical-cohort-2026 --keys ./presencis-verify-keys.json
presencis-mcp verify-tape ./saved-procurement-tape.json --ledger supplier-ledger-01 --keys ./presencis-verify-keys.json
presencis-mcp verify-tape ./saved-policy-tape.json --baseline credit-engine-baseline --keys ./presencis-verify-keys.json
presencis-mcp verify-tape ./saved-commerce-tape.json --clearing clearing-2026-12 --keys ./presencis-verify-keys.json
presencis-mcp verify-tape ./saved-custody-tape.json --ceremony release-ceremony-01 --keys ./presencis-verify-keys.json

# 4. Prove the tape is complete, not just unbroken: supply a head receipt you already trust
presencis-mcp verify-tape ./saved-procurement-tape.json --ledger supplier-ledger-01 \
  --head ./trusted-head.json --tenant your-tenant-id --keys ./presencis-verify-keys.json
```

Without `--head`, a passing tape reports `genesis_anchored_prefix` or `page_continuity`: the receipts shown are authentic and unbroken, but other entries could be missing. Only a matching trusted head reports `complete_ledger`. `--head` and `--tenant` are not available for mandate tapes.

Paging options are strict. Only an omitted `after` means the first page: an explicit `null` for `after` or `genesis_anchored` is refused. Every saved page needs its `next_after` value, where `null` marks the last page.

Live tape responses are strict too, exactly as in the browser playground. A mandate tape must be `{ tape, key_ids, next_after }` and every other tape `{ tape, next_after }`. An undeclared field, even one set to `null`, is refused with `invalid_response`, and a missing field, or a `tape` or `key_ids` that is not an array, with `invalid_tape_envelope`.

### TFPAK001 Size Limits by Mode

| Mode | Maximum Input Size | Network Egress |
| :--- | :--- | :--- |
| Hosted `POST /v1/verify/tfpak` (`verify_tfpak` / `verify-tfpak`) | 4 MiB full JSON request envelope | Calls `api.presencis.dev` |
| MCP stdio `verify_tfpak_offline` | ~11 MiB raw pack (base64 inside 16 MiB stdio line limit) | Zero network |
| Preinstalled local CLI `presencis-mcp verify-tfpak-offline` | Up to 64 MiB payload (`67,179,885 B` total pack) from disk | Zero network |

---

## Live Platform APIs (Release 0.8.0)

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
| [Living VSBOM Ratchet Ledger](https://presencis.dev/apis/ratchet/) | Licensed Tier-1 key | `ratchet_append`, `ratchet_head` |
| [Non-Custodial Spend Mandate](https://presencis.dev/apis/mandates/) | Licensed Tier-1 key | `mandate_open`, `mandate_reserve`, `mandate_settle`, `mandate_abort`, `mandate_refund`, `mandate_tape` |
| [Provenance & Merkle Audit-Chain](https://presencis.dev/apis/provenance/) | Licensed Tier-1 key | `provenance_append`, `provenance_head`, `provenance_tape`, `provenance_proof` |
| [Rényi-DP Privacy Budget Accountant](https://presencis.dev/apis/privacy/) | Licensed Tier-1 key | `privacy_create_budget`, `privacy_charge`, `privacy_tape` |
| [Verified Procurement & Supplier Fraud Screening](https://presencis.dev/apis/procurement/) | Licensed Tier-1 key | `procurement_screen`, `procurement_head`, `procurement_tape` |
| [Independent Regulatory Drift & Policy Monitor](https://presencis.dev/apis/policy-drift/) | Licensed Tier-1 key | `policy_create_baseline`, `policy_check_drift`, `policy_tape` |
| [VCG Clearing & Spatial Tax Engine](https://presencis.dev/apis/vcg-tax/) | Licensed Tier-1 key | `vcg_clear`, `spatial_tax_calculate`, `commerce_tape` |
| [Threshold Custody & Quorum Approval](https://presencis.dev/apis/threshold-custody/) | Licensed Tier-1 key | `custody_open_ceremony`, `custody_approve_ceremony`, `custody_tape` |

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

## MCP Tools (71)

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

*(Note: production `presencis-metered-receipt-v1` receipts sign aggregate mandate balances, cap invariants, and `dvp_state` transitions and do not echo `reservation_id`; client-side binding checks therefore verify aggregate balance lower bounds, cap invariants, and state transitions rather than reservation identity.)*

## MCP Resources (10)

- `presencis://apis` — structured catalog of all 43 live APIs, endpoints, and tools
- `presencis://keys` — validated `/.well-known/presencis-verify-keys.json` public key registry
- `presencis://openapi` — live OpenAPI 3.1.0 contract from `api.presencis.dev/v1/openapi.json`
- `presencis://schemas/ai-bom` — AI-BOM Draft 2020-12 JSON Schema
- `presencis://schemas/cbom` — Cryptographic BOM (CBOM) Draft 2020-12 JSON Schema
- `presencis://schemas/vsbom` — Verified Software BOM (VSBOM) Draft 2020-12 JSON Schema
- `presencis://schemas/living-vsbom` — Living VSBOM 1.0 Draft 2020-12 JSON Schema
- `presencis://schemas/bom-composition` — BOM Composition Draft 2020-12 JSON Schema
- `presencis://schemas/lip-compute` — LIP-COMPUTE 1.0 Draft 2020-12 JSON Schema
- `presencis://schemas/metered-receipt` — Metered Receipt 1.0 Draft 2020-12 JSON Schema

## MCP Prompts (4)

- `integrate_bom_ci` — generate a CI/CD step validating a BOM and verifying the Ed25519 + ML-DSA-65 receipt offline (`bom_path`, `ci_platform`)
- `integrate_spend_mandate` — generate a non-custodial agent spend-mandate integration with audit tape pagination (`language`, `currency`)
- `verify_release_pack` — walk through zero-network offline verification of a `TFPAK001` release pack and saved receipts (`pack_path`, `pins_path`)
- `integrate_privacy_budget` — generate a fail-closed debit-before-release Rényi-DP privacy budget workflow (`budget_id`, `mechanism`)

## Glama MCP Directory & Online Inspector

[![Presencis Global API Platform MCP server](https://glama.ai/mcp/servers/Presencis-com/presencis-mcp/badges/score.svg)](https://glama.ai/mcp/servers/Presencis-com/presencis-mcp)

View [Presencis Global API Platform on Glama](https://glama.ai/mcp/servers/Presencis-com/presencis-mcp) to:

- browse the server's tools and check its quality score
- test the server online using [MCP Inspector](https://glama.ai/mcp/inspector)

---

## Official MCP Registry

- Server name: `dev.presencis/verification`
- Package: `@presencis/mcp` (npm, stdio transport)

---

## Links

- Presencis Global API Platform & Live Playground: [presencis.dev/apis/](https://presencis.dev/apis/)
- Agent & LLM Discovery (`llms.txt` + Domain Shards): [llms.txt](https://presencis.dev/llms.txt) · [llms-mcp.txt](https://presencis.dev/llms-mcp.txt) · [llms-apis-agents.txt](https://presencis.dev/llms-apis-agents.txt) · [llms-apis-security.txt](https://presencis.dev/llms-apis-security.txt) · [llms-apis-compliance.txt](https://presencis.dev/llms-apis-compliance.txt) · [llms-apis-clinical.txt](https://presencis.dev/llms-apis-clinical.txt)
- Machine Server Card: [presencis.dev/.well-known/mcp/server-card.json](https://presencis.dev/.well-known/mcp/server-card.json)
- Developer Console (Passkey Sign-In, Evaluation & Licensed Keys): [console.presencis.dev/login](https://console.presencis.dev/login)
- Enterprise Licensing & Sovereign Residency Desk: [presencis.dev/licensing/#offer-desk](https://presencis.dev/licensing/#offer-desk)
- OpenAPI 3.1.0 Specification: [api.presencis.dev/v1/openapi.json](https://api.presencis.dev/v1/openapi.json)
- Published Verification Keys: [api.presencis.dev/.well-known/presencis-verify-keys.json](https://api.presencis.dev/.well-known/presencis-verify-keys.json)
- Standalone Offline Verifier: [`@presencis/verify`](https://www.npmjs.com/package/@presencis/verify) · [presencis.dev/verify/](https://presencis.dev/verify/)
- Source Repository: [github.com/Presencis-com/presencis-mcp](https://github.com/Presencis-com/presencis-mcp)

## License

Apache-2.0 — Copyright 2026 Presencis Ltd.
