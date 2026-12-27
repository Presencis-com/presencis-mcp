// Public programmatic API for @presencis/mcp.

export {
  ALL_APIS,
  COMPUTE_OPERATIONS,
  DEFAULT_API_BASE,
  DEFAULT_SCHEMAS_BASE,
  DEFAULT_TIMEOUT_MS,
  KEYS_CACHE_TTL_MS,
  LIVE_APIS,
  MAX_PACK_RESPONSE_BYTES,
  MAX_RESPONSE_BYTES,
  MAX_STANDARD_BODY_BYTES,
  MAX_TFPAK_BODY_BYTES,
  PresencisApiClient,
  SANDBOX_APIS,
  SCHEMA_SLUGS,
  resolveApiBase,
  validatePathParam,
} from './client.mjs';

export {
  MAX_BATCH_SIZE,
  MAX_LINE_BYTES,
  PACKAGE_VERSION,
  SERVER_NAME,
  SUPPORTED_PROTOCOL_VERSIONS,
  createMcpServer,
} from './mcp-server.mjs';

export {
  PROMPTS,
  RESOURCES,
  SUPPORTED_CURRENCIES,
  TOOLS,
  dispatchTool,
  getPrompt,
  hasPrompt,
  hasTool,
  readResource,
} from './tools.mjs';

export {
  MAX_MCP_OFFLINE_TFPAK_BYTES,
  MAX_OFFLINE_TFPAK_BYTES,
  MAX_PINS_JSON_BYTES,
  SIDE_ARTIFACTS,
  SIGNING_DOMAIN,
  WASM_BYTES,
  WASM_SHA256,
  canonicalize,
  compareTime,
  computeProvenanceLeafHash,
  decodeStrictBase64,
  getWasmCore,
  isExactNonNegSafeIntegerToken,
  isExactSafeIntegerToken,
  isLowerHex,
  measureLocalWasm,
  merkleRootSha256,
  parseJsonStrict,
  rfc6962LeafHash,
  sha256Bytes,
  sha256Hex,
  timestamp,
  validateKeysDocument,
  verifyApiReceipt,
  verifyApiTape,
  verifyProvenanceProofReceipt,
  verifyReceiptArtifacts,
  verifyRfc6962AuditPath,
  verifySavedArtifacts,
  verifySequentialTape,
  verifyTfpakOffline,
} from './verifier.mjs';

export {
  AUDIT_SCHEMA,
  CI_WORKFLOW_PATH,
  MAX_AUDIT_FILES,
  MAX_FILE_READ_BYTES,
  buildCiWorkflow,
  extractRepoAudit,
  formatAuditText,
  runRepoAudit,
  writeCiWorkflow,
} from './audit.mjs';

export {
  AGENT_META_KEY,
  FIREWALL_ERROR_CODE,
  TOOL_PINS_SCHEMA,
  computeToolPins,
  createMcpFirewallProxy,
  planSessionUndo,
  runMcpProxy,
  verifySessionTape,
} from './proxy.mjs';

export { runCli } from './cli.mjs';
