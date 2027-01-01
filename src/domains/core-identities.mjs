const words = text => Object.freeze(text.trim().split(/\s+/));
const table = (text, row) => Object.freeze(text.trim().split('\n').map(line => Object.freeze(row(line.split(/ +/)))));
const schema = family => `presencis-${family}-v1`;
export const CORE_COMPUTE = table(`
privacy/pii-scrub scrub_pii
custody/disperse disperse_erasure erasure_dispersal erasure_disperse erasure
custody/reconstruct reconstruct_erasure erasure_dispersal erasure_reconstruct erasure
sovereignty/residency resolve_residency residency_siem sovereignty_residency residency
sovereignty/siem-export export_siem residency_siem siem_export
corporate/kyb-resolve resolve_kyb - kyb_resolution kyb
clinical/polypharmacy screen_polypharmacy - clinical_polypharmacy polypharmacy
clinical/triage triage_clinical clinical_triage
regulatory/impact propagate_reg_impact reg_impact regulatory_impact reg-impact
governance/fairness-report report_fairness fairness_matrix fairness_report fairness
governance/vendor-matrix compare_vendor_matrix fairness_matrix vendor_matrix
knowledge/compile-pack compile_knowledge_pack knowledge_compiler knowledge_pack
clinical/ai-proposal review_ai_proposal ai_proposal_gate
clinical/duty-escalation route_duty_escalation
clinical/ehds-access assess_ehds_access
safety/life-safety-redirect check_life_safety_redirect
security/model-admission screen_model_admission
security/pqc-cbom audit_pqc_cbom
compute/graph-phi analyze_graph_phi
compute/decision-gate evaluate_decision_gate
compute/spreadsheet-audit audit_spreadsheet
security/doc-quarantine quarantine_document
finance/payee-shield check_payee_shield
governance/sovereignty-dial check_sovereignty_dial
compute/commerce-margin audit_commerce_margin
compute/decimal-migration check_decimal_migration
compute/agent-shield check_agent_shield
compute/causal-undo plan_causal_undo
compute/decision-arbiter arbitrate_decision
compute/token-diet plan_token_diet
compute/licence-verify verify_licence
compute/policy-replay replay_policy
security/wasm-bounds audit_wasm_bounds wasm_bounds_gate - wasm-bounds
safety/command-grammar check_command_grammar command_grammar_guard - command-grammar
security/model-header audit_model_header model_header_audit - model-header
industrial/wire-protocol guard_wire_frame wire_protocol_guard - wire-protocol
clinical/dicom-phi gate_dicom_phi dicom_phi_gate - dicom-phi
attestation/tpm-quote verify_tpm_quote tpm_quote_verify - tpm-quote
clinical/fhir-bundle gate_fhir_bundle fhir_bundle_gate - fhir-bundle
supply-chain/sbom-cra grade_sbom_cra sbom_cra_rubric - sbom-cra
assurance/proof-audit audit_proof_axioms proof_axiom_audit - proof-audit
governance/control-evidence resolve_control_evidence control_evidence_resolve - control-evidence
finance/procurement-screen screen_procurement_awards procurement_screen_stateless - procurement-screen
compute/optimality-drift monitor_optimality_drift optimality_drift_monitor - optimality-drift
governance/shadow-reconcile reconcile_shadow_ai shadow_reconcile_diff - shadow-reconcile
governance/board-assurance assemble_board_pack board_assurance_pack - board-assurance
clinical/snomed-subsumption verify_snomed_subsumption
`, ([path, tool, scope = '-', receipt = '-', family = '-']) => {
  const api = scope === '-' ? path.split('/').at(-1).replaceAll('-', '_') : scope;
  const kind = receipt === '-' ? api : receipt;
  return [api, '/v1/' + path, kind, schema(family === '-' ? kind.replaceAll('_', '-') : family), tool];
});

export const CORE_OTHER_ROUTES = table(`
verify/bom bom bom_verification
compute/attest compute compute_attestation
verify/tfpak tfpak tfpak_verification
release/sign release release_attestation release-attestation
causal/verify causal causal_verification causal-verification
attestation/verify attestation attestation_verification attestation
`, ([path, api, kind, family]) => ['/v1/' + path, api, kind, ...(family ? [schema(family)] : [])]);

export const CORE_LEDGERS = table(`
vsbom/ratchet ratchet VSBOM_RATCHET
mandates mandates MANDATE_LEDGER mandate_id
provenance/chains provenance PROVENANCE_LEDGER chain_id
privacy/budgets privacy PRIVACY_LEDGER budget_id
procurement/ledgers procurement PROCUREMENT_LEDGER ledger_id
policy/baselines policy_drift POLICY_DRIFT_LEDGER baseline_id
commerce/clearings vcg_tax COMMERCE_CLEARING clearing_id
custody/ceremonies threshold_custody CUSTODY_CEREMONY ceremony_id
`, ([path, ...row]) => ['/v1/' + path, ...row]);

export const CORE_RECEIPT_FAMILIES = table(`
erasure erasure_disperse erasure_reconstruct
privacy-budget privacy_budget_created privacy_budget_charge
policy-drift policy_baseline_created policy_drift_check
commerce-clearing vcg_clearing spatial_tax_calculation
custody custody_ceremony_opened custody_ceremony_approval
provenance-spine provenance_event
provenance-proof provenance_inclusion_proof
procurement procurement_screening
metered-receipt
proof-tile
- vsbom_ratchet
`, ([family, ...kinds]) => [family === '-' ? null : schema(family), ...kinds]);

export const LEGACY_API = 'proof_tile';
export const REGISTRY_DOMAINS = Object.freeze([
  'clinical', 'security-pqc', 'agent-safety', 'fiscal-commerce', 'solvers-migration', 'ai-surgery', 'science-silicon',
]);
export const CORE_ARTIFACTS = words(`
kind schema doc_sha256 observed_at attestation_tier production_audit_eligible receipt_sha256 signatures
receipt checkpoint redacted_text redacted_dicom_tags rehydration_map shards payload_b64 export_payload
blind_mapping pack review_envelope cbom redacted_payloads
output_sha256 token_map_sha256 shard_digests merkle_root_sha256 payload_sha256 export_sha256
blind_mapping_sha256 pack_sha256 review_envelope_sha256 cbom_sha256 redacted_payloads_sha256
tape key_ids next_after idempotent http_status signed offline_verification artifact_verification
error details limit used reset_at retry_after_seconds upgrade_url
service status signing_configured supported_schemas pinned_wasm_sha256 links linkset
key_id signing_domain ed25519_pk_hex mldsa65_pk_hex algorithms valid_from valid_until active_key_id keys
ledger_sandbox_enabled turnstile_site_key turnstile_action session_ttl_seconds max_rows_per_chain rate_limit_per_minute sandbox_session
ok tenant_id workspace_slug display_name key_prefix key_label created_by_email tier plan test_billing
allowed_apis expires_at daily_quota used_today monthly_unit_quota used_month topup_unit_balance
ledger_jurisdiction ledger_jurisdiction_locked label key_hash api_key suspended policy_revision revoke_before_rev
min_session_epoch max_active_keys max_mints_per_day max_mints_lifetime revoked_keys synced_keys grant_id units
day tenant_used month tenant limits mode summary by_day by_api by_month rows truncated topup_grants meter scope_revision
shard active_keys completed_shards total_shards complete seeded_tenants routes
from to cleaned existed deleted_unused revoked mint_cap_restored expired
needs_global_claim is_managed_pointer seeded tenants scanned_keys next_shard after_tenant
`);
export const CORE_LEDGER_IDS = words(`
actor_id bidder_id check_id control_id operation_id participant_id record_id reservation_id
round_id subject supplier_id system_id tx_id seq chain_prev_sha256 previous_sha256 event_receipt_sha256
`);
export const OFFLINE_SELECTORS = words(`
receipt keys_document expected_key_id key_id_policy event_receipt artifacts expected_operation
expected_document receipt_only fetch_keys ledger_type tape key_ids after expected_prev_sha256
expected_tenant_id genesis_anchored expected_head next_after pack_base64 pins require_human_crafted
`);
export const CORE_TOOLS = words(`
list_apis api_health whoami verify_bom attest_compute verify_tfpak ratchet_append ratchet_head
mandate_open mandate_reserve mandate_settle mandate_abort mandate_refund mandate_tape
verify_receipt_offline verify_tape_offline verify_tfpak_offline sign_release verify_causal
provenance_append provenance_head provenance_tape provenance_proof privacy_create_budget
privacy_charge privacy_tape verify_attestation procurement_screen procurement_head procurement_tape
policy_create_baseline policy_check_drift policy_tape vcg_clear spatial_tax_calculate commerce_tape
custody_open_ceremony custody_approve_ceremony custody_tape
`);
export const CORE_COMMANDS = Object.freeze([
  ...CORE_TOOLS.map(tool => tool.replaceAll('_', '-')),
  ...words(`
--help --version -h -v audit custody-approve custody-open health help keys mcp proxy serve
spatial-tax undo verify-receipt verify-session-tape verify-tape version
`),
]);
export const CORE_FLAGS = words(`
--after --agent --agent-id --allow-unverified --api-key --auth --base-url --baseline --budget
--ceremony --chain --ci --clearing --event
--expected-operation --fetch-keys --force --format --genesis-anchored --head --help --key-id --keys
--json --keys-file --ledger --mandate --max-files --offline --offline-policy --out --permissive --policy
--presencis-api-key --prev --quiet --receipt-only --request-file --scan-user-mcp --shelf-life-years
--tape --tenant --tool-pins --url --verbose --version --write-ci --write-pins -h -v -V
`);
const camel = name => name.replace(/_([a-z])/g, (_, letter) => letter.toUpperCase());
export const CORE_CLIENT_NAMES = Object.freeze([
  ...CORE_COMPUTE.map(row => camel(row[4])),
  ...CORE_TOOLS.map(camel),
  ...words('constructor observedBy _send hasApiKey _requestJson getKeysDocument getOpenApiDocument getSchemaDocument health _verifyReceiptWithAutoRefresh _callSignedEndpoint _mandateTransition _fetchSequentialTape _ledgerWrite _compute then apiBase schemasBase timeoutMs _explicitApiKey _fetch _keysCache _observer'),
]);
export const CORE_ROUTE_ROOTS = Object.freeze(words(`
admin account accounts discovery sandbox whoami health keys openapi.json pricing
jobs catalog billing pipelines
`).map(name => '/v1/' + name));
export const CORE_LEDGER_READ_ACTIONS = words('head tape proof state receipt audit');
export const MAX_UNIT_COST = 100;
export const CLASS_B_WRITE_UNITS = 5;
