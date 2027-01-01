// Headless CLI and MCP entrypoint dispatcher for @presencis/mcp.

import { isDeepStrictEqual, types } from 'node:util';
import { parseAgentFlags, resolveAgentOptions } from './agent-options.mjs';
import { DOMAIN_LEDGER_READS, DOMAIN_LEDGER_WRITES, DOMAIN_TAPE_LEDGERS, DOMAIN_OPERATIONS } from './domains/index.mjs';
import { domainUsage, immutableJson } from './domains/registry.mjs';
import { readFileSync, statSync } from 'node:fs';
import {
  MAX_AUDIT_FILES,
  assertCiTarget,
  buildCiWorkflow,
  formatAuditText,
  runRepoAudit,
  writeCiWorkflow,
} from './audit.mjs';
import {
  COMPUTE_OPERATIONS,
  LEDGER_INTEGER_POLICIES,
  MAX_STANDARD_BODY_BYTES,
  MAX_TFPAK_BODY_BYTES,
  OPERATION_CATALOG,
  PresencisApiClient,
  bindingArgumentRefusal,
  deriveClientView,
  getClientAgentOptions,
  readExpectedDocument,
  savedReceiptNumberRefusal,
  savedRequestBinding,
} from './client.mjs';
import { readManifest } from './manifests.mjs';
import { holdsCredential, isSecretText } from './mcp-config.mjs';
import { PACKAGE_VERSION, createMcpServer } from './mcp-server.mjs';
import { runMcpProxy } from './proxy.mjs';
import { apiDiscovery } from './tools.mjs';
import { assertWritableTarget, resolveRoot, writeFileAtomic } from './safe-files.mjs';
import { MAX_TAPE_BYTES, planSessionUndo, verifySessionTape } from './session-tape.mjs';
import { createStreamGuard } from './stream-guard.mjs';
import {
  MAX_OFFLINE_TFPAK_BYTES,
  MAX_PINS_JSON_BYTES,
  SIDE_ARTIFACTS,
  computeProvenanceLeafHash,
  isPlainObject,
  parseJsonStrict,
  verifyApiReceipt,
  verifyApiTape,
  verifyProvenanceProofReceipt,
  verifyRfc6962AuditPath,
  verifySavedArtifacts,
  verifySequentialTape,
  verifyTfpakOffline,
} from './verifier.mjs';

const COMPUTE_COMMANDS = new Map(COMPUTE_OPERATIONS.map((operation) => [operation.command, operation]));
const DOMAIN_LEDGER_COMMANDS = new Map([...DOMAIN_LEDGER_WRITES, ...DOMAIN_LEDGER_READS].map(op => [op.command, op]));
Object.freeze(readManifest.prototype);
const LOCAL_CLI_HELPERS = Object.freeze({
  readManifest: Object.freeze(readManifest),
  holdsCredential: Object.freeze(holdsCredential),
  isSecretText: Object.freeze(isSecretText),
});

function domainHelp(op) {
  return [`  ${domainUsage(op)}`, `    ${op.cli?.help ?? op.help}`,
    ...(op.cli?.flags ?? []).map(flag => `    ${flag.name}  ${flag.description}`)].join('\n');
}

const DOMAIN_COMMANDS_HELP = DOMAIN_OPERATIONS.length === 0 ? '' :
  '\nCommands (Domain APIs):\n' + DOMAIN_OPERATIONS.map(domainHelp).join('\n') + '\n';
// A saved response keeps its side artifact, and the CLI saves it indented.
const MAX_SAVED_RECEIPT_BYTES = 16 * 1024 * 1024;

const HOSTED_COMMANDS = new Map(OPERATION_CATALOG.operations.map(op => [op.command, op]));

const HELP_TEXT = `@presencis/mcp ${PACKAGE_VERSION} — MCP server & headless CLI for api.presencis.dev

Usage:
  presencis-mcp                       Start MCP JSON-RPC 2.0 server on stdio (default)
  presencis-mcp serve [--verbose]     Start MCP JSON-RPC 2.0 server on stdio
  presencis-mcp <command> [args...]   Run a single headless CLI command (JSON output)

Commands (Public Sandbox & Discovery — no API key required):
  list-apis                           List all live Verification APIs & offline tools
  health                              Check api.presencis.dev health, keys & measured local WASM pin
  keys                                Fetch and validate /.well-known/presencis-verify-keys.json
  verify-bom <file|->                 POST /v1/verify/bom (preserves exact input bytes) + offline check
  attest-compute <file|->             POST /v1/compute/attest + offline signature check
  verify-tfpak <pack> <pins> [--permissive]
                                      POST /v1/verify/tfpak (4 MiB JSON envelope) + offline check
  sign-release <file|->               POST /v1/release/sign + offline signature check
  verify-causal <file|->              POST /v1/causal/verify + offline signature check
  verify-attestation <file|->         POST /v1/attestation/verify + offline signature check (exit 1 if rejected)

Commands (Stateless Compute — no API key required; anything returned beside the receipt must match its signed digest):
  scrub-pii <file|->                  POST /v1/privacy/pii-scrub + offline check of receipt, scrubbed output, and
                                      rehydration_map
  disperse-erasure <file|->           POST /v1/custody/disperse + offline check of receipt, shards, and Merkle root
  reconstruct-erasure <file|->        POST /v1/custody/reconstruct + offline check of receipt and payload
                                      (exit 1 if the payload is not the expected one)
  resolve-residency <file|->          POST /v1/sovereignty/residency + offline signature check
  export-siem <file|->                POST /v1/sovereignty/siem-export + offline check of receipt and export
  resolve-kyb <file|->                POST /v1/corporate/kyb-resolve + offline signature check
  screen-polypharmacy <file|->        POST /v1/clinical/polypharmacy + offline signature check
  triage-clinical <file|->            POST /v1/clinical/triage + offline signature check
  propagate-reg-impact <file|->       POST /v1/regulatory/impact + offline signature check
  report-fairness <file|->            POST /v1/governance/fairness-report + offline signature check
  compare-vendor-matrix <file|->      POST /v1/governance/vendor-matrix + offline check of receipt and blind_mapping
  compile-knowledge-pack <file|->     POST /v1/knowledge/compile-pack + offline check of receipt and pack
  review-ai-proposal <file|->         POST /v1/clinical/ai-proposal + offline check of receipt and review_envelope
                                      (decision support only; nothing is written to a record)
  route-duty-escalation <file|->      POST /v1/clinical/duty-escalation + offline signature check
                                      (decision support only; no message is sent)
  assess-ehds-access <file|->         POST /v1/clinical/ehds-access + offline signature check
                                      (decision support only; the health data access body decides on the permit)
  check-life-safety-redirect <file|-> POST /v1/safety/life-safety-redirect + offline signature check
                                      (decision support only; no call is placed, and no match does not mean safe)
  screen-model-admission <file|->     POST /v1/security/model-admission + offline signature check
  audit-pqc-cbom <file|->             POST /v1/security/pqc-cbom + offline check of receipt and cbom
  analyze-graph-phi <file|->          POST /v1/compute/graph-phi + offline signature check
  evaluate-decision-gate <file|->     POST /v1/compute/decision-gate + offline signature check
                                      (evaluated in software from the inputs as stated)
  audit-spreadsheet <file|->          POST /v1/compute/spreadsheet-audit + offline signature check
                                      (recalculates the submitted cells; no workbook file is opened)
  quarantine-document <file|->        POST /v1/security/doc-quarantine + offline signature check
                                      (screens what was extracted; admit means no listed hazard was found)
  check-payee-shield <file|->         POST /v1/finance/payee-shield + offline signature check
                                      (no payment is started and no bank is asked)
  check-sovereignty-dial <file|->     POST /v1/governance/sovereignty-dial + offline signature check
                                      (a decision only; the calling runtime enforces it)
  audit-commerce-margin <file|->      POST /v1/compute/commerce-margin + offline signature check
                                      (order margin before refunds; partial refunds checked separately; no money moves)
  check-decimal-migration <file|->    POST /v1/compute/decimal-migration + offline signature check
                                      (compares results; no source program is read or run)
  check-agent-shield <file|->         POST /v1/compute/agent-shield + offline signature check
                                      (also checks redacted_payloads; nothing is run or contacted)
  plan-causal-undo <file|->           POST /v1/compute/causal-undo + offline signature check
                                      (a plan only; nothing is reverted)
  arbitrate-decision <file|->         POST /v1/compute/decision-arbiter + offline signature check
                                      (ranks and checks; a person still has to decide)
  plan-token-diet <file|->            POST /v1/compute/token-diet + offline signature check
                                      (works on sizes and labels; no content is read)
  verify-licence <file|->             POST /v1/compute/licence-verify + offline signature check
                                      (needs a connection; valid proves the issuer only if you already held its key)
  replay-policy <file|->              POST /v1/compute/policy-replay + offline signature check
                                      (speaks for the submitted events; no rule is put into use)
  audit-wasm-bounds <file|->          POST /v1/security/wasm-bounds + offline signature check
                                      (static audit; the module is not executed)
  check-command-grammar <file|->      POST /v1/safety/command-grammar + offline signature check
                                      (checks the words over the lexicon; nothing is executed)
  audit-model-header <file|->         POST /v1/security/model-header + offline signature check
                                      (send the start of the file; no weight is read)
  guard-wire-frame <file|->           POST /v1/industrial/wire-protocol + offline signature check
                                      (nothing is authenticated or forwarded to a device)
  gate-dicom-phi <file|->             POST /v1/clinical/dicom-phi + offline signature check
                                      (pixel data is not inspected)
  verify-tpm-quote <file|->           POST /v1/attestation/tpm-quote + offline signature check
                                      (registers, nonce, and key as stated; no certificate is checked)
  gate-fhir-bundle <file|->           POST /v1/clinical/fhir-bundle + offline signature check
                                      (decision-support evidence; does not replace clinical judgement)
  grade-sbom-cra <file|->             POST /v1/supply-chain/sbom-cra + offline signature check
                                      (grades the document; not a conformity assessment)
  audit-proof-axioms <file|->         POST /v1/assurance/proof-audit + offline signature check
                                      (lexical audit; no proof is checked or run)
  resolve-control-evidence <file|->   POST /v1/governance/control-evidence + offline signature check
                                      (readiness only; the evidence is taken as described)
  screen-procurement-awards <file|->  POST /v1/finance/procurement-screen + offline signature check
                                      (a statistical screen, not a finding of fraud)
  monitor-optimality-drift <file|->   POST /v1/compute/optimality-drift + offline signature check
                                      (exact integers over the figures reported)
  reconcile-shadow-ai <file|->        POST /v1/governance/shadow-reconcile + offline signature check
                                      (as complete as the telemetry submitted)
  assemble-board-pack <file|->        POST /v1/governance/board-assurance + offline signature check
                                      (evidence for the stated coverage, never a certification)
  verify-snomed-subsumption <file|->  POST /v1/clinical/snomed-subsumption + offline signature check
                                      (active IS-A ancestry in the submitted snapshot only)

Commands (Repository Audit — no API key required):
  audit [dir] [--offline] [--format json|text] [--out <file>] [--ci] [--write-ci [--force]] [--scan-user-mcp]
        [--max-files N] [--policy <policy.json>] [--shelf-life-years N]
                                      Audit package manifests, declared cryptography, MCP server configs, and .safetensors
                                      headers, and verify each signed receipt offline. Findings reflect declared or extracted
                                      metadata, not runtime execution or an analysis of the source code. No source code, model
                                      weights, environment values, or credentials are sent. --offline sends nothing at all.
                                      Exit 1: a hardcoded secret, a file or receipt that fails, a blocking verdict, an expired
                                      BOM, or incomplete coverage: a file or directory that cannot be read, a limit that was
                                      reached, or anything else that was not assessed. That is never reported as a pass

Commands (MCP Firewall & Flight Recorder — no API key required):
  proxy [--policy <policy.json>] [--tool-pins <pins.json>] [--write-pins <pins.json>] [--tape <session.ptape.json>]
        [--agent-id <id>] [--offline-policy] -- <cmd> [args...]
                                      Run an MCP server behind a fail-closed firewall: pin its tool manifest, and judge every
                                      tools/call before the server sees it. Each well-formed call (valid JSON-RPC framing, an
                                      id, exact numbers, parameters of the right shape, and a valid agent id) goes onto a
                                      hash-chained tape with the decision. A malformed one is refused at once and not recorded.
                                      Writes to one resource are forwarded one at a time, each after the one before has ended.
                                      A forwarded call gets a second entry when the server answers or exits: succeeded,
                                      tool_error, rpc_error, or unknown.
                                      Only --tape writes a file. Without it the tape is kept in memory and lost on exit.
                                      It governs the JSON-RPC traffic that passes through it, and cannot hold back system calls
                                      that the server makes by itself. The text of each call is sent to the API to be judged,
                                      unless --offline-policy judges it on this machine. {session} in --tape is the session id
  verify-session-tape <session.ptape.json|-> [--keys <keys.json> | --fetch-keys]
                                      Verify the hash chain of a tape and every signed receipt on it offline (exit 1 if altered)
  undo <session.ptape.json|-> --agent <agent-id> [--out <plan.json>]
                                      Verify a tape, then POST /v1/compute/causal-undo for a plan that takes back one agent's
                                      calls and keeps the rest (a plan only: rollback_executed is false, and nothing is reverted).
                                      Calls that failed or only read are left out. Exit 1 without a plan if any forwarded call
                                      that is not read_only has an unknown execution outcome, or if two such calls on one
                                      resource overlapped, so that the order of the writes is ambiguous

Commands (Account — requires any PRESENCIS_API_KEY, evaluation or Licensed Tier-1):
  whoami                              GET /v1/whoami: workspace, plan, API scopes, and quota behind the key
                                      (uses no verification units)

Commands (Tier-1 EU Ledgers — requires Licensed Tier-1 PRESENCIS_API_KEY):
  ratchet-append <file|->             POST /v1/vsbom/ratchet + offline signature check
  ratchet-head <subject>              GET /v1/vsbom/ratchet/{subject} + offline signature check
  mandate-open <file|->               POST /v1/mandates + offline signature check
  mandate-reserve <id> <file|->       POST /v1/mandates/{id}/reserve + offline signature check
  mandate-settle <id> <file|->        POST /v1/mandates/{id}/settle + offline signature check
  mandate-abort <id> <file|->         POST /v1/mandates/{id}/abort + offline signature check
  mandate-refund <id> <file|->        POST /v1/mandates/{id}/refund + offline signature check
  mandate-tape <id> [--after N] [--prev <hex>]
                                      GET /v1/mandates/{id}/tape (one page, up to 50 receipts) + offline check
  provenance-append <chain> <file|->  POST /v1/provenance/chains/{chain}/events + offline check
  provenance-head <chain>             GET /v1/provenance/chains/{chain}/head + offline check
  provenance-tape <chain> [--after N] [--prev <hex>]
                                      GET /v1/provenance/chains/{chain}/tape + offline chain check
  provenance-proof <chain> <seq>      GET /v1/provenance/chains/{chain}/proof/{seq} + offline Merkle check
  privacy-create-budget <file|->      POST /v1/privacy/budgets + offline signature check
  privacy-charge <budget> <file|->    POST /v1/privacy/budgets/{budget}/charge + offline check
  privacy-tape <budget> [--after N] [--prev <hex>]
                                      GET /v1/privacy/budgets/{budget}/tape + offline chain check
  procurement-screen <ledger> <file|->
                                      POST /v1/procurement/ledgers/{ledger}/screen + offline check
  procurement-head <ledger>           GET /v1/procurement/ledgers/{ledger}/head + offline check
  procurement-tape <ledger> [--after N] [--prev <hex>]
                                      GET /v1/procurement/ledgers/{ledger}/tape + offline chain check
  policy-create-baseline <file|->     POST /v1/policy/baselines + offline signature check
  policy-check-drift <baseline> <file|->
                                      POST /v1/policy/baselines/{baseline}/check + offline check
  policy-tape <baseline> [--after N] [--prev <hex>]
                                      GET /v1/policy/baselines/{baseline}/tape + offline chain check
  vcg-clear <clearing> <file|->       POST /v1/commerce/clearings/{clearing}/vcg + offline check
  spatial-tax <clearing> <file|->     POST /v1/commerce/clearings/{clearing}/tax + offline check
  commerce-tape <clearing> [--after N] [--prev <hex>]
                                      GET /v1/commerce/clearings/{clearing}/tape + offline chain check
  custody-open <file|->               POST /v1/custody/ceremonies + offline signature check
  custody-approve <ceremony> <file|->
                                      POST /v1/custody/ceremonies/{ceremony}/approve + offline check
  custody-tape <ceremony> [--after N] [--prev <hex>]
                                      GET /v1/custody/ceremonies/{ceremony}/tape + offline chain check

Commands (Zero-Network Offline Verification — install once, run presencis-mcp directly):
  verify-tfpak-offline <pack> <pins> [--permissive]
                                      Verify a TFPAK001 pack up to 64 MiB payload locally offline
  verify-receipt <file|-> [--keys <keys.json> | --fetch-keys] [--policy body|envelope|body_or_legacy] [--key-id <hex>] [--event <event.json>] [--expected-operation <api-slug> --request-file <request.json>] [--receipt-only]
                                      Verify a saved response offline (accepts raw or CLI keys JSON): the dual-signed receipt
                                      and every scrubbed output, shard, pack, export, payload, map, review envelope, or CBOM it
                                      requires. A missing one fails. --receipt-only checks the receipt alone and reports that scope.
                                      With --expected-operation (such as commerce_margin) and --request-file, the receipt must also
                                      answer that request. Without them the result says request_binding_checked: false
  verify-tape <file|-> (--mandate <id> | --chain <id> | --budget <id> | --ledger <id> | --baseline <id> | --clearing <id> | --ceremony <id>) [--keys <keys.json> | --fetch-keys] [--head <head.json>] [--tenant <id>] [--after N] [--prev <hex>] [--genesis-anchored]
                                      Verify a saved audit tape page offline: mandate, provenance (--chain), privacy
                                      (--budget), procurement (--ledger), policy (--baseline), commerce (--clearing),
                                      or custody (--ceremony). Exactly one identifier; --head / --tenant not for mandates.

Environment:
  PRESENCIS_API_KEY                   Bearer token (pk_live_...) — evaluation key for stateless APIs,
                                      or Licensed Tier-1 key for EU ledgers (ratchet / mandates / provenance / privacy /
                                      procurement / policy / commerce / custody)
  PRESENCIS_API_BASE                  Optional API origin override (default: https://api.presencis.dev)
  PRESENCIS_MCP_SUITE                  Limit API access to one suite
  PRESENCIS_MCP_MODE                  Server mode: full or compact
  PRESENCIS_MAX_CREDITS               Local credit cap

Agent options:
  --suite <suite>                     Limit API access to one suite
  --mode <full|compact>               Select the server tool view
  --max-credits <N>                   Set a local credit cap
  --idempotency-key <key>              Attach a key to one hosted submission
  Each submission reserves credits, including retries using the same idempotency key.
  Billing deduplication is controlled by the upstream service.

Docs & Licensing:
  https://presencis.dev/apis/  ·  https://console.presencis.dev/login  ·  https://presencis.dev/licensing/#offer-desk
`;

function readStreamBytes(stream, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let failed = false;
    stream.on('data', (chunk) => {
      if (failed) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.byteLength;
      if (total > maxBytes) {
        failed = true;
        reject(new Error(`Input exceeds maximum allowed size (${maxBytes} bytes).`));
        return;
      }
      chunks.push(buf);
    });
    stream.on('end', () => {
      if (!failed) resolve(Buffer.concat(chunks, total));
    });
    stream.on('error', (err) => {
      if (!failed) reject(err);
    });
  });
}

async function readBoundedFileOrStdin(pathArg, maxBytes, stdin = process.stdin) {
  if (!pathArg) throw new Error('Missing file path (or "-" for stdin).');
  if (pathArg === '-') {
    return readStreamBytes(stdin, maxBytes);
  }
  const st = statSync(pathArg);
  if (!st.isFile()) throw new Error(`Not a regular file: ${pathArg}`);
  if (st.size > maxBytes) throw new Error(`File exceeds maximum allowed size (${maxBytes} bytes): ${pathArg}`);
  return readFileSync(pathArg);
}

async function readJsonFileOrStdin(
  pathArg,
  maxBytes,
  stdin = process.stdin,
  {
    monetary = false, exactIntFields = null, exactIntObjects = null, exactIntArrays = null,
    exactSignedIntOrBoolObjects = null, openObjects = null, exactNumbers = false,
  } = {},
) {
  const bytes = await readBoundedFileOrStdin(pathArg, maxBytes, stdin);
  return parseJsonStrict(bytes.toString('utf8'), {
    monetary, exactIntFields, exactIntObjects, exactIntArrays, exactSignedIntOrBoolObjects, openObjects, exactNumbers,
  });
}

function unwrapKeysDocument(input) {
  if (isPlainObject(input) && isPlainObject(input.keys_document) && !Object.hasOwn(input, 'keys')) {
    return input.keys_document;
  }
  return input;
}

// The value right behind an option. Another option is never taken for it, so a value that was left out is noticed before anything is
// done. With stdin: true the flag names a file to read, and "-" stands for standard input.
function valueBehind(args, idx, stdin) {
  const value = args[idx + 1];
  if (value === undefined || value === '' || (value.startsWith('-') && !(stdin && value === '-'))) throw new Error(`Missing value after ${args[idx]}`);
  return value;
}

// Reads the options of a command in one pass from left to right, so that each value is the one behind its own option, whatever
// comes later. files are the options that name a file to read. Returns { options, places }, or null when an option is not known or is
// given twice.
function readOptions(args, { values = [], files = [], switches = [], integers = [] }) {
  const options = {};
  const places = [];
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    const takesValue = values.includes(arg) || files.includes(arg);
    if (!takesValue && !switches.includes(arg)) {
      if (arg.startsWith('-') && arg !== '-') return null;
      places.push(arg);
      continue;
    }
    if (Object.hasOwn(options, arg)) return null;
    options[arg] = takesValue ? (integers.includes(arg) ? args[index + 1] : valueBehind(args, index, files.includes(arg))) : true;
    if (takesValue) index += 1;
  }
  return { options, places };
}

function takeFlagValue(args, flag, { stdin = false } = {}) {
  const idx = args.indexOf(flag);
  if (idx === -1) return { present: false, value: null, rest: args };
  const value = valueBehind(args, idx, stdin);
  const rest = [...args.slice(0, idx), ...args.slice(idx + 2)];
  return { present: true, value, rest };
}

function takeBoolFlag(args, flag) {
  const idx = args.indexOf(flag);
  if (idx === -1) return { present: false, rest: args };
  const rest = [...args.slice(0, idx), ...args.slice(idx + 1)];
  return { present: true, rest };
}

function parseNonNegInt(raw, name) {
  if (!/^\d+$/.test(raw) || !Number.isSafeInteger(Number(raw))) {
    throw new Error(`${name} must be a non-negative safe integer.`);
  }
  return Number(raw);
}

// The published keys for an offline check: from a file, or fetched when that was asked for. Returns { refused } with the answer of a
// failed fetch, and { keysDoc: null } when neither was asked for.
async function readKeysOption({ '--keys': file, '--fetch-keys': isFetched = false }, apiClient, stdin) {
  if (file !== undefined) return { keysDoc: unwrapKeysDocument(await readJsonFileOrStdin(file, MAX_STANDARD_BODY_BYTES, stdin)) };
  if (!isFetched) return { keysDoc: null };
  const fetched = await apiClient.getKeysDocument({ forceRefresh: false });
  return fetched.ok ? { keysDoc: fetched.keys_document } : { refused: fetched };
}

const AUDIT_USAGE = 'Usage: presencis-mcp audit [dir] [--offline] [--format json|text] [--out <file>] [--ci] [--write-ci [--force]] [--scan-user-mcp] [--max-files N] [--policy <policy.json>] [--shelf-life-years N]';

function parseAuditArgs(args) {
  const read = readOptions(args, {
    values: ['--format', '--out', '--max-files', '--shelf-life-years'],
    files: ['--policy'],
    switches: ['--offline', '--ci', '--write-ci', '--force', '--scan-user-mcp'],
  });
  // Anything left over gets fixed text and is never quoted back.
  if (read === null) throw new Error(AUDIT_USAGE);
  const {
    '--format': format = 'json', '--out': out = null, '--policy': policy = null, '--max-files': maxFiles, '--shelf-life-years': shelfLifeYears,
    '--offline': isOffline = false, '--ci': isCi = false, '--write-ci': writesCi = false, '--force': isForced = false,
    '--scan-user-mcp': scanUserMcp = false,
  } = read.options;
  const [directory = '.', ...others] = read.places;
  if (others.length > 0 || directory === '-' || !['json', 'text'].includes(format) || (isForced && !writesCi)) throw new Error(AUDIT_USAGE);
  return {
    directory,
    format,
    out,
    policy,
    isOffline,
    showsCi: isCi || writesCi,
    writesCi,
    isForced,
    scanUserMcp,
    maxFiles: maxFiles === undefined ? MAX_AUDIT_FILES : parseNonNegInt(maxFiles, '--max-files'),
    ...(shelfLifeYears === undefined ? {} : { shelfLifeYears: parseNonNegInt(shelfLifeYears, '--shelf-life-years') }),
  };
}

// Parse "<id> [--after N] [--prev <hex>]" for the ledger tape commands.
function parseLedgerTapeArgs(args, cmd, idLabel) {
  const afterFlag = takeFlagValue(args, '--after');
  const prevFlag = takeFlagValue(afterFlag.rest, '--prev');
  if (prevFlag.rest.length !== 1) throw new Error(`Usage: presencis-mcp ${cmd} <${idLabel}> [--after N] [--prev <hex>]`);
  return {
    id: prevFlag.rest[0],
    opts: {
      after: afterFlag.present ? parseNonNegInt(afterFlag.value, '--after') : 0,
      expected_prev_sha256: prevFlag.present ? prevFlag.value : null,
    },
  };
}

// verify-tape identifier flags and the receipt field each one names. Exactly one may be supplied.
const VERIFY_TAPE_ID_FLAGS = Object.freeze([
  ['--mandate', 'mandate_id'],
  ['--chain', 'chain_id'],
  ['--budget', 'budget_id'],
  ['--ledger', 'ledger_id'],
  ['--baseline', 'baseline_id'],
  ['--clearing', 'clearing_id'],
  ['--ceremony', 'ceremony_id'],
  ...DOMAIN_TAPE_LEDGERS.map(plugin => Object.freeze([plugin.idFlag, plugin.idField])),
]);

function domainOptions(op, args) {
  const contract = op.cli.flags ?? [];
  const parsed = readOptions(args, {
    values: contract.filter(flag => flag.type !== 'boolean').map(flag => flag.name),
    switches: contract.filter(flag => flag.type === 'boolean').map(flag => flag.name),
    integers: contract.filter(flag => flag.type === 'integer').map(flag => flag.name),
  });
  if (!parsed) return null;
  const { options } = parsed;
  for (const { name, type, required, values, minimum = -Infinity, maximum = Infinity } of contract) {
    if (!Object.hasOwn(options, name)) {
      if (required) return null;
    } else if (type === 'integer') {
      const raw = options[name], number = Number(raw);
      if (/^-?(?:0|[1-9][0-9]*)$/.exec(raw)?.[0] !== raw || !Number.isSafeInteger(number) ||
          number < minimum || number > maximum) return null;
      options[name] = number;
    } else if (type === 'enum' && !values.includes(options[name])) return null;
  }
  return parsed;
}

function localArguments(op, args) {
  try {
    if (args.every(arg => typeof arg === 'string' && !arg.includes('\0')) && domainOptions(op, args)) {
      return Object.freeze(args);
    }
  } catch {
    // A missing value uses the same diagnostic as any other invalid option.
  }
  throw new Error('Invalid options for local command.');
}

function domainArguments(op, args) {
  const parsed = domainOptions(op, args);
  const member = op.location === 'member';
  if (!parsed || parsed.places.length !== (member ? 2 : 1)) throw new Error(`Usage: presencis-mcp ${domainUsage(op)}`);
  const { options, places } = parsed;
  return { flags: Object.freeze(options), file: places.at(-1), id: member ? places[0] : null };
}

async function domainDocument(op, args, stdin) {
  const { file, flags, id } = domainArguments(op, args);
  const document = await readJsonFileOrStdin(file, MAX_STANDARD_BODY_BYTES, stdin, op);
  if (!op.cli.applyFlags) return { document, id };
  if (!isPlainObject(document)) throw new Error('Domain command requires a JSON object.');
  try {
    const applyFlags = op.cli.applyFlags;
    const original = immutableJson(document);
    const updated = applyFlags(original, flags);
    if (updated instanceof Promise) void updated.catch(() => {});
    if (!isPlainObject(updated)) throw new TypeError();
    if (Object.keys(original).some(key => !Object.hasOwn(updated, key) || !isDeepStrictEqual(updated[key], original[key]))) {
      throw new TypeError();
    }
    return { document: updated, id };
  } catch {
    throw new Error('Domain flags conflict with the request document or could not be applied.');
  }
}

export async function runCli(
  argv,
  { stdin = process.stdin, stdout = process.stdout, stderr = process.stderr, client = null, budget } = {},
) {
  let cmd, rest, config, agent, selectedClient;
  try {
    const parsed = parseAgentFlags(argv);
    [cmd, ...rest] = parsed.args;
    agent = parsed.options;
    const serve = !cmd || cmd === 'serve' || cmd === 'mcp';
    if (serve) {
      if (agent.idempotencyKey !== undefined) throw new TypeError();
      const server = createMcpServer({ ...agent, client, budget });
      await server.runStdio({ input: stdin, output: stdout, error: stderr,
        verbose: rest.includes('--verbose') || rest.includes('-V') });
      return 0;
    }
    config = resolveAgentOptions({ ...agent, client, budget });
    if (agent.mode !== undefined) throw new TypeError();
    const operation = HOSTED_COMMANDS.get(cmd);
    if (agent.idempotencyKey !== undefined &&
        (!operation || COMPUTE_COMMANDS.get(cmd)?.cli?.run || DOMAIN_LEDGER_COMMANDS.get(cmd)?.cli?.run ||
         rest.includes('--help') || rest.includes('-h'))) throw new TypeError();
    if (operation && config.suite && !operation.suites.includes(config.suite)) throw new TypeError();
    selectedClient = config.client;
    const tracked = getClientAgentOptions(selectedClient);
    const narrowsSuite = tracked && config.suite !== undefined && config.suite !== tracked.suite;
    if (narrowsSuite || agent.idempotencyKey !== undefined) {
      selectedClient = deriveClientView(selectedClient ?? new PresencisApiClient(config), {
        suite: config.suite, idempotencyKey: agent.idempotencyKey,
      });
    }
  } catch {
    const guard = createStreamGuard(stderr);
    guard.write('Error: Invalid agent configuration.\n');
    await guard.drainAndDetach();
    return 2;
  }

  // The firewall owns both streams for as long as its session lasts.
  if (cmd === 'proxy') {
    const proxyClient = selectedClient ?? (config.suite !== undefined || config.maxCredits !== undefined || config.budget !== undefined
      ? new PresencisApiClient(config) : null);
    return runMcpProxy(rest, { stdin, stdout, stderr, client: proxyClient });
  }

  const outGuard = createStreamGuard(stdout);
  const errGuard = createStreamGuard(stderr);
  const safeWrite = (text) => outGuard.write(text);
  const safeWriteErr = (text) => errGuard.write(text);

  try {
    if (cmd === '--help' || cmd === '-h' || cmd === 'help') {
      const tapeFlags = DOMAIN_TAPE_LEDGERS.map(plugin => ` | ${plugin.idFlag} <id>`).join('');
      safeWrite(HELP_TEXT.replace('--ceremony <id>)', `--ceremony <id>${tapeFlags})`) + DOMAIN_COMMANDS_HELP);
      return 0;
    }
    if (cmd === '--version' || cmd === '-v' || cmd === 'version') {
      safeWrite(`@presencis/mcp ${PACKAGE_VERSION}\n`);
      return 0;
    }

    const writeJson = (obj) => {
      safeWrite(JSON.stringify(obj, null, 2) + '\n');
      return obj?.ok ? 0 : 1;
    };

    const compute = COMPUTE_COMMANDS.get(cmd);
    const op = compute?.lane ? compute : DOMAIN_LEDGER_COMMANDS.get(cmd);
    const getClient = () => (selectedClient ??= new PresencisApiClient(config));
    if (op && rest.length === 1 && ['--help', '-h'].includes(rest[0])) {
      safeWrite(domainHelp(op) + '\n');
      return 0;
    }
    if (op?.cli?.run) {
      const args = localArguments(op, rest);
      const runLocal = op.cli.run;
      const code = await runLocal(args, Object.freeze({
        get client() { return getClient(); },
        stdin, stdout, stderr, write: safeWrite, writeErr: safeWriteErr,
        usage: domainUsage(op), flags: op.cli.flags ?? [],
        helpers: LOCAL_CLI_HELPERS,
      }));
      return [0, 1, 2].includes(code) ? code : 1;
    }

    const apiClient = getClient();
    if (op) {
      if (op.cli) {
        const { document, id } = await domainDocument(op, rest, stdin);
        return writeJson(await (id === null ? apiClient[op.method](document) : apiClient[op.method](id, document)));
      }
      if (op.action === 'tape') {
        const { id, opts } = parseLedgerTapeArgs(rest, cmd, op.idField);
        return writeJson(await apiClient[op.method](id, opts));
      }
      if (rest.length !== 1) throw new Error(`Usage: presencis-mcp ${domainUsage(op)}`);
      return writeJson(await apiClient[op.method](rest[0]));
    }
    if (compute !== undefined) {
      if (rest.length !== 1) throw new Error(`Usage: presencis-mcp ${compute.command} <file|->`);
      const doc = await readJsonFileOrStdin(rest[0], MAX_STANDARD_BODY_BYTES, stdin, compute);
      return writeJson(await apiClient[compute.method](doc));
    }

    switch (cmd) {
      case 'list-apis':
        return writeJson(apiDiscovery(types.isProxy(apiClient) ? new PresencisApiClient(config) : apiClient));

      case 'health':
        return writeJson(await apiClient.health());

      case 'keys':
        return writeJson(await apiClient.getKeysDocument({ forceRefresh: true }));

      case 'whoami':
        // Never quote the extra argument: it may be an API key.
        if (rest.length !== 0) throw new Error('Usage: presencis-mcp whoami (the key is read from PRESENCIS_API_KEY only)');
        return writeJson(await apiClient.whoami());

      case 'verify-bom': {
        if (rest.length !== 1) throw new Error('Usage: presencis-mcp verify-bom <file|->');
        // Preserve exact UTF-8 bytes (including any leading UTF-8 BOM) so CycloneDX/SPDX
        // inventory Merkle roots bind the original file bytes verbatim.
        const rawBytes = await readBoundedFileOrStdin(rest[0], MAX_STANDARD_BODY_BYTES, stdin);
        const rawText = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(rawBytes);
        const parsed = parseJsonStrict(rawText);
        if (!isPlainObject(parsed)) throw new Error('BOM document must be a JSON object.');
        return writeJson(await apiClient.verifyBom(rawText));
      }

      case 'attest-compute': {
        if (rest.length !== 1) throw new Error('Usage: presencis-mcp attest-compute <file|->');
        const doc = await readJsonFileOrStdin(rest[0], MAX_STANDARD_BODY_BYTES, stdin);
        return writeJson(await apiClient.attestCompute(doc));
      }

      case 'verify-tfpak': {
        const perm = takeBoolFlag(rest, '--permissive');
        if (perm.rest.length !== 2) throw new Error('Usage: presencis-mcp verify-tfpak <pack-file> <pins-json> [--permissive]');
        const [packPath, pinsPath] = perm.rest;
        if (packPath === '-' && pinsPath === '-') throw new Error('Only one argument may read from stdin ("-").');
        const packBuf = await readBoundedFileOrStdin(packPath, MAX_TFPAK_BODY_BYTES, stdin);
        const pins = await readJsonFileOrStdin(pinsPath, MAX_PINS_JSON_BYTES, stdin);
        return writeJson(await apiClient.verifyTfpak({
          pack_base64: packBuf.toString('base64'),
          pins,
          require_human_crafted: !perm.present,
        }));
      }

      case 'verify-tfpak-offline': {
        const perm = takeBoolFlag(rest, '--permissive');
        if (perm.rest.length !== 2) throw new Error('Usage: presencis-mcp verify-tfpak-offline <pack-file> <pins-json> [--permissive]');
        const [packPath, pinsPath] = perm.rest;
        if (packPath === '-' && pinsPath === '-') throw new Error('Only one argument may read from stdin ("-").');
        const packBuf = await readBoundedFileOrStdin(packPath, MAX_OFFLINE_TFPAK_BYTES, stdin);
        const pins = await readJsonFileOrStdin(pinsPath, MAX_PINS_JSON_BYTES, stdin);
        const packBytes = new Uint8Array(packBuf.buffer, packBuf.byteOffset, packBuf.byteLength);
        return writeJson(await verifyTfpakOffline(packBytes, pins, { requireHumanCrafted: !perm.present }));
      }

      case 'ratchet-append': {
        if (rest.length !== 1) throw new Error('Usage: presencis-mcp ratchet-append <file|->');
        const doc = await readJsonFileOrStdin(rest[0], MAX_STANDARD_BODY_BYTES, stdin);
        return writeJson(await apiClient.ratchetAppend(doc));
      }

      case 'ratchet-head': {
        if (rest.length !== 1) throw new Error('Usage: presencis-mcp ratchet-head <subject>');
        return writeJson(await apiClient.ratchetHead(rest[0]));
      }

      case 'mandate-open': {
        if (rest.length !== 1) throw new Error('Usage: presencis-mcp mandate-open <file|->');
        const doc = await readJsonFileOrStdin(rest[0], MAX_STANDARD_BODY_BYTES, stdin, { monetary: true });
        return writeJson(await apiClient.mandateOpen(doc));
      }

      case 'mandate-reserve': {
        if (rest.length !== 2) throw new Error('Usage: presencis-mcp mandate-reserve <mandate-id> <file|->');
        const doc = await readJsonFileOrStdin(rest[1], MAX_STANDARD_BODY_BYTES, stdin, { monetary: true });
        return writeJson(await apiClient.mandateReserve(rest[0], doc));
      }

      case 'mandate-settle': {
        if (rest.length !== 2) throw new Error('Usage: presencis-mcp mandate-settle <mandate-id> <file|->');
        const doc = await readJsonFileOrStdin(rest[1], MAX_STANDARD_BODY_BYTES, stdin, { monetary: true });
        return writeJson(await apiClient.mandateSettle(rest[0], doc));
      }

      case 'mandate-abort': {
        if (rest.length !== 2) throw new Error('Usage: presencis-mcp mandate-abort <mandate-id> <file|->');
        const doc = await readJsonFileOrStdin(rest[1], MAX_STANDARD_BODY_BYTES, stdin);
        return writeJson(await apiClient.mandateAbort(rest[0], doc));
      }

      case 'mandate-refund': {
        if (rest.length !== 2) throw new Error('Usage: presencis-mcp mandate-refund <mandate-id> <file|->');
        const doc = await readJsonFileOrStdin(rest[1], MAX_STANDARD_BODY_BYTES, stdin);
        return writeJson(await apiClient.mandateRefund(rest[0], doc));
      }

      case 'mandate-tape': {
        const afterFlag = takeFlagValue(rest, '--after');
        const prevFlag = takeFlagValue(afterFlag.rest, '--prev');
        if (prevFlag.rest.length !== 1) throw new Error('Usage: presencis-mcp mandate-tape <mandate-id> [--after N] [--prev <hex>]');
        const after = afterFlag.present ? parseNonNegInt(afterFlag.value, '--after') : 0;
        return writeJson(await apiClient.mandateTape(prevFlag.rest[0], {
          after,
          expected_prev_sha256: prevFlag.present ? prevFlag.value : null,
        }));
      }

      case 'sign-release': {
        if (rest.length !== 1) throw new Error('Usage: presencis-mcp sign-release <file|->');
        const doc = await readJsonFileOrStdin(rest[0], MAX_STANDARD_BODY_BYTES, stdin);
        return writeJson(await apiClient.signRelease(doc));
      }

      case 'verify-causal': {
        if (rest.length !== 1) throw new Error('Usage: presencis-mcp verify-causal <file|->');
        const doc = await readJsonFileOrStdin(rest[0], MAX_STANDARD_BODY_BYTES, stdin);
        return writeJson(await apiClient.verifyCausal(doc));
      }

      case 'provenance-append': {
        if (rest.length !== 2) throw new Error('Usage: presencis-mcp provenance-append <chain-id> <file|->');
        const doc = await readJsonFileOrStdin(rest[1], MAX_STANDARD_BODY_BYTES, stdin);
        return writeJson(await apiClient.provenanceAppend(rest[0], doc));
      }

      case 'provenance-head': {
        if (rest.length !== 1) throw new Error('Usage: presencis-mcp provenance-head <chain-id>');
        return writeJson(await apiClient.provenanceHead(rest[0]));
      }

      case 'provenance-tape': {
        const afterFlag = takeFlagValue(rest, '--after');
        const prevFlag = takeFlagValue(afterFlag.rest, '--prev');
        if (prevFlag.rest.length !== 1) throw new Error('Usage: presencis-mcp provenance-tape <chain-id> [--after N] [--prev <hex>]');
        const after = afterFlag.present ? parseNonNegInt(afterFlag.value, '--after') : 0;
        return writeJson(await apiClient.provenanceTape(prevFlag.rest[0], {
          after,
          expected_prev_sha256: prevFlag.present ? prevFlag.value : null,
        }));
      }

      case 'provenance-proof': {
        if (rest.length !== 2) throw new Error('Usage: presencis-mcp provenance-proof <chain-id> <seq>');
        const seq = parseNonNegInt(rest[1], 'seq');
        if (seq < 1) throw new Error('seq must be >= 1.');
        return writeJson(await apiClient.provenanceProof(rest[0], seq));
      }

      case 'privacy-create-budget': {
        if (rest.length !== 1) throw new Error('Usage: presencis-mcp privacy-create-budget <file|->');
        const doc = await readJsonFileOrStdin(rest[0], MAX_STANDARD_BODY_BYTES, stdin);
        return writeJson(await apiClient.privacyCreateBudget(doc));
      }

      case 'privacy-charge': {
        if (rest.length !== 2) throw new Error('Usage: presencis-mcp privacy-charge <budget-id> <file|->');
        const doc = await readJsonFileOrStdin(rest[1], MAX_STANDARD_BODY_BYTES, stdin, LEDGER_INTEGER_POLICIES.get('privacy_charge'));
        return writeJson(await apiClient.privacyCharge(rest[0], doc));
      }

      case 'privacy-tape': {
        const afterFlag = takeFlagValue(rest, '--after');
        const prevFlag = takeFlagValue(afterFlag.rest, '--prev');
        if (prevFlag.rest.length !== 1) throw new Error('Usage: presencis-mcp privacy-tape <budget-id> [--after N] [--prev <hex>]');
        const after = afterFlag.present ? parseNonNegInt(afterFlag.value, '--after') : 0;
        return writeJson(await apiClient.privacyTape(prevFlag.rest[0], {
          after,
          expected_prev_sha256: prevFlag.present ? prevFlag.value : null,
        }));
      }

      case 'verify-attestation': {
        if (rest.length !== 1) throw new Error('Usage: presencis-mcp verify-attestation <file|->');
        const doc = await readJsonFileOrStdin(rest[0], MAX_STANDARD_BODY_BYTES, stdin, LEDGER_INTEGER_POLICIES.get('verify_attestation'));
        return writeJson(await apiClient.verifyAttestation(doc));
      }

      case 'procurement-screen': {
        if (rest.length !== 2) throw new Error('Usage: presencis-mcp procurement-screen <ledger-id> <file|->');
        const doc = await readJsonFileOrStdin(rest[1], MAX_STANDARD_BODY_BYTES, stdin, LEDGER_INTEGER_POLICIES.get('procurement_screen'));
        return writeJson(await apiClient.procurementScreen(rest[0], doc));
      }

      case 'procurement-head': {
        if (rest.length !== 1) throw new Error('Usage: presencis-mcp procurement-head <ledger-id>');
        return writeJson(await apiClient.procurementHead(rest[0]));
      }

      case 'procurement-tape': {
        const { id, opts } = parseLedgerTapeArgs(rest, cmd, 'ledger-id');
        return writeJson(await apiClient.procurementTape(id, opts));
      }

      case 'policy-create-baseline': {
        if (rest.length !== 1) throw new Error('Usage: presencis-mcp policy-create-baseline <file|->');
        const doc = await readJsonFileOrStdin(rest[0], MAX_STANDARD_BODY_BYTES, stdin);
        return writeJson(await apiClient.policyCreateBaseline(doc));
      }

      case 'policy-check-drift': {
        if (rest.length !== 2) throw new Error('Usage: presencis-mcp policy-check-drift <baseline-id> <file|->');
        const doc = await readJsonFileOrStdin(rest[1], MAX_STANDARD_BODY_BYTES, stdin);
        return writeJson(await apiClient.policyCheckDrift(rest[0], doc));
      }

      case 'policy-tape': {
        const { id, opts } = parseLedgerTapeArgs(rest, cmd, 'baseline-id');
        return writeJson(await apiClient.policyTape(id, opts));
      }

      case 'vcg-clear': {
        if (rest.length !== 2) throw new Error('Usage: presencis-mcp vcg-clear <clearing-id> <file|->');
        const doc = await readJsonFileOrStdin(rest[1], MAX_STANDARD_BODY_BYTES, stdin, LEDGER_INTEGER_POLICIES.get('vcg_clear'));
        return writeJson(await apiClient.vcgClear(rest[0], doc));
      }

      case 'spatial-tax': {
        if (rest.length !== 2) throw new Error('Usage: presencis-mcp spatial-tax <clearing-id> <file|->');
        const doc = await readJsonFileOrStdin(rest[1], MAX_STANDARD_BODY_BYTES, stdin, LEDGER_INTEGER_POLICIES.get('spatial_tax_calculate'));
        return writeJson(await apiClient.spatialTaxCalculate(rest[0], doc));
      }

      case 'commerce-tape': {
        const { id, opts } = parseLedgerTapeArgs(rest, cmd, 'clearing-id');
        return writeJson(await apiClient.commerceTape(id, opts));
      }

      case 'custody-open': {
        if (rest.length !== 1) throw new Error('Usage: presencis-mcp custody-open <file|->');
        const doc = await readJsonFileOrStdin(rest[0], MAX_STANDARD_BODY_BYTES, stdin, LEDGER_INTEGER_POLICIES.get('custody_open_ceremony'));
        return writeJson(await apiClient.custodyOpenCeremony(doc));
      }

      case 'custody-approve': {
        if (rest.length !== 2) throw new Error('Usage: presencis-mcp custody-approve <ceremony-id> <file|->');
        const doc = await readJsonFileOrStdin(rest[1], MAX_STANDARD_BODY_BYTES, stdin);
        return writeJson(await apiClient.custodyApproveCeremony(rest[0], doc));
      }

      case 'custody-tape': {
        const { id, opts } = parseLedgerTapeArgs(rest, cmd, 'ceremony-id');
        return writeJson(await apiClient.custodyTape(id, opts));
      }

      case 'verify-receipt': {
        const keysFlag = takeFlagValue(rest, '--keys', { stdin: true });
        const policyFlag = takeFlagValue(keysFlag.rest, '--policy');
        const keyIdFlag = takeFlagValue(policyFlag.rest, '--key-id');
        const eventFlag = takeFlagValue(keyIdFlag.rest, '--event', { stdin: true });
        const operationFlag = takeFlagValue(eventFlag.rest, '--expected-operation');
        const requestFlag = takeFlagValue(operationFlag.rest, '--request-file', { stdin: true });
        const receiptOnlyFlag = takeBoolFlag(requestFlag.rest, '--receipt-only');
        const fetchFlag = takeBoolFlag(receiptOnlyFlag.rest, '--fetch-keys');
        const [inputPath] = fetchFlag.rest;
        // Anything left over, such as --receipt-only=true or a repeated flag, gets fixed text and is never quoted back.
        if (fetchFlag.rest.length !== 1 || inputPath.startsWith('--')) {
          throw new Error('Usage: presencis-mcp verify-receipt <file|-> [--keys <keys.json> | --fetch-keys] [--policy body|envelope|body_or_legacy] [--key-id <hex>] [--event <event-receipt.json>] [--expected-operation <api-slug> --request-file <request.json>] [--receipt-only] (--receipt-only takes no value)');
        }
        const stdinCount = Number(inputPath === '-')
          + Number(requestFlag.present && requestFlag.value === '-')
          + Number(keysFlag.present && keysFlag.value === '-')
          + Number(eventFlag.present && eventFlag.value === '-');
        if (stdinCount > 1) {
          throw new Error('Only one argument may read from stdin ("-").');
        }
        const rawInputText = (await readBoundedFileOrStdin(inputPath, MAX_SAVED_RECEIPT_BYTES, stdin)).toString('utf8');
        const savedMembers = [];
        let overflow = false;
        const input = parseJsonStrict(rawInputText, {
          allowOverflow: true,
          onNumber({ value }) { if (!Number.isFinite(value)) overflow = true; },
          onMember({ field, depth, start, end }) {
            if (depth === 1 && (field === 'receipt' || (!receiptOnlyFlag.present && SIDE_ARTIFACTS.includes(field)))) {
              savedMembers.push({ field, start, end });
            }
          },
        });
        const wrapped = isPlainObject(input) && isPlainObject(input.receipt) && !Object.hasOwn(input, 'receipt_sha256');
        const receiptObj = wrapped ? input.receipt : input;
        const expectedOperation = operationFlag.present ? operationFlag.value.replaceAll('-', '_') : undefined;
        if (wrapped) {
          for (const { field, start, end } of savedMembers) {
            const numberRefusal = savedReceiptNumberRefusal(receiptObj, expectedOperation, rawInputText.slice(start, end),
              { isArtifact: field !== 'receipt' });
            if (numberRefusal !== null) return writeJson(numberRefusal);
          }
        } else {
          const numberRefusal = savedReceiptNumberRefusal(receiptObj, expectedOperation, rawInputText, { isArtifact: false });
          if (numberRefusal !== null) return writeJson(numberRefusal);
        }
        if (overflow) throw new SyntaxError('invalid_json');

        let keysDoc = null;
        if (keysFlag.present) {
          keysDoc = unwrapKeysDocument(await readJsonFileOrStdin(keysFlag.value, MAX_STANDARD_BODY_BYTES, stdin));
        } else if (fetchFlag.present) {
          const fetched = await apiClient.getKeysDocument({ forceRefresh: false });
          if (!fetched.ok) return writeJson(fetched);
          keysDoc = fetched.keys_document;
        } else {
          throw new Error('Supply --keys <keys.json> for zero-network offline verification, or pass --fetch-keys to load /.well-known/presencis-verify-keys.json.');
        }

        const expectedKeyId = keyIdFlag.present
          ? keyIdFlag.value
          : (wrapped && typeof input.key_id === 'string' ? input.key_id : null);
        const keyIdPolicy = policyFlag.present
          ? policyFlag.value
          : (wrapped && typeof input.key_id === 'string' && !Object.hasOwn(receiptObj, 'key_id') ? 'envelope' : 'body');

        let expectedEventObj = undefined;
        if (eventFlag.present) {
          const evIn = await readJsonFileOrStdin(eventFlag.value, MAX_STANDARD_BODY_BYTES, stdin);
          expectedEventObj = isPlainObject(evIn) && isPlainObject(evIn.receipt) && !Object.hasOwn(evIn, 'receipt_sha256')
            ? evIn.receipt : evIn;
          if (!isPlainObject(expectedEventObj)) {
            return writeJson({
              ok: false,
              code: 'invalid_event_receipt',
              reason: '--event must contain a JSON provenance_event receipt object.',
            });
          }
        }

        // The request is read under the integer policy of its own operation, as the live command would read it.
        const { error: requestError, document: expectedDocument } = requestFlag.present
          ? readExpectedDocument((await readBoundedFileOrStdin(requestFlag.value, MAX_STANDARD_BODY_BYTES, stdin)).toString('utf8'), expectedOperation, receiptObj)
          : { error: null, document: undefined };
        if (requestError !== null) return writeJson(bindingArgumentRefusal(requestError));
        const { error: bindingError, binding } = savedRequestBinding(receiptObj, expectedOperation, expectedDocument);
        if (bindingError !== null) return writeJson(bindingArgumentRefusal(bindingError));

        const receiptRes = await verifyApiReceipt(receiptObj, keysDoc, { expectedKeyId, keyIdPolicy });
        // Nothing was held to a request yet, whether or not one was supplied.
        if (!receiptRes.ok) {
          const { code, reason, wasmSha256, checks } = receiptRes;
          return writeJson({ ok: false, code, reason, wasmSha256, checks, request_binding_checked: false });
        }
        // Scrubbed output, shards, packs, exports, payloads, and maps sit beside the receipt, where the signatures do
        // not cover them directly, so an intact receipt alone must never vouch for one that was altered or lost.
        const savedRes = verifySavedArtifacts(receiptRes, receiptObj, wrapped ? input : {}, { receiptOnly: receiptOnlyFlag.present, binding });
        if (!savedRes.ok) return writeJson(savedRes);
        if (eventFlag.present) {
          if (receiptObj?.kind !== 'provenance_inclusion_proof') {
            return writeJson({
              ok: false,
              code: 'incompatible_receipt_kind',
              reason: '--event binding requires a provenance_inclusion_proof receipt.',
            });
          }
          const evSigRes = await verifyApiReceipt(expectedEventObj, keysDoc, { keyIdPolicy: 'body' });
          if (!evSigRes.ok) {
            return writeJson({
              ok: false,
              code: evSigRes.code,
              reason: `Expected event receipt failed verification: ${evSigRes.reason}`,
            });
          }
        }
        if (receiptObj?.kind === 'provenance_inclusion_proof') {
          const pathRes = verifyProvenanceProofReceipt(receiptObj, expectedEventObj);
          if (!pathRes.ok) return writeJson({ ok: false, code: pathRes.code, reason: pathRes.reason });
          return writeJson({ ...savedRes, merkle: pathRes });
        }
        if (receiptObj?.kind === 'provenance_event') {
          if (computeProvenanceLeafHash(receiptObj) !== receiptObj.leaf_sha256) {
            return writeJson({ ok: false, code: 'leaf_hash_mismatch', reason: 'Provenance event receipt leaf_sha256 disagrees with canonical RFC 6962 leaf digest.' });
          }
        }
        return writeJson(savedRes);
      }

      case 'audit': {
        const { directory, format, out, policy, isOffline, showsCi, writesCi, isForced, ...options } = parseAuditArgs(rest);
        const root = resolveRoot(directory);
        // Every place to write to is checked before anything is read or sent.
        if (out !== null) assertWritableTarget(out);
        if (writesCi) assertCiTarget(root, { force: isForced });
        const bundle = await runRepoAudit(root, {
          ...options,
          offline: isOffline,
          ci: showsCi,
          client: apiClient,
          ...(policy === null ? {} : { policy: await readJsonFileOrStdin(policy, MAX_STANDARD_BODY_BYTES, stdin) }),
        });
        const written = [];
        if (out !== null) written.push(writeFileAtomic(out, JSON.stringify(bundle, null, 2) + '\n'));
        if (writesCi) written.push(writeCiWorkflow(root, buildCiWorkflow(bundle.checks.bom), { force: isForced }));
        for (const file of written) safeWriteErr(`Wrote ${JSON.stringify(file)}\n`);
        if (format === 'json') return writeJson(bundle);
        safeWrite(formatAuditText(bundle));
        return bundle.ok ? 0 : 1;
      }

      case 'verify-session-tape': {
        const { options, places } = readOptions(rest, { files: ['--keys'], switches: ['--fetch-keys'] }) ?? { options: {}, places: [] };
        if (places.length !== 1 || Object.keys(options).length > 1) {
          throw new Error('Usage: presencis-mcp verify-session-tape <session.ptape.json|-> [--keys <keys.json> | --fetch-keys]');
        }
        const [inputPath] = places;
        if (inputPath === '-' && options['--keys'] === '-') throw new Error('Only one argument may read from stdin ("-").');
        const tape = await readJsonFileOrStdin(inputPath, MAX_TAPE_BYTES, stdin);
        const { keysDoc, refused } = await readKeysOption(options, apiClient, stdin);
        return writeJson(refused ?? await verifySessionTape(tape, keysDoc));
      }

      case 'undo': {
        const { options, places } = readOptions(rest, { values: ['--agent', '--out'] }) ?? { options: {}, places: [] };
        const { '--agent': agent, '--out': out } = options;
        if (agent === undefined || places.length !== 1) {
          throw new Error('Usage: presencis-mcp undo <session.ptape.json|-> --agent <agent-id> [--out <plan.json>]');
        }
        if (out !== undefined) assertWritableTarget(out);
        const tape = await readJsonFileOrStdin(places[0], MAX_TAPE_BYTES, stdin);
        const plan = await planSessionUndo(tape, agent, { client: apiClient });
        // Only a verified plan is worth keeping. A refusal is printed and written nowhere.
        if (out !== undefined && plan.ok) writeFileAtomic(out, JSON.stringify(plan, null, 2) + '\n');
        return writeJson(plan);
      }

      case 'verify-tape': {
        const selected = [];
        let remaining = rest;
        for (const [flag, field] of VERIFY_TAPE_ID_FLAGS) {
          const taken = takeFlagValue(remaining, flag);
          if (taken.present) selected.push({ idField: field, id: taken.value });
          remaining = taken.rest;
        }
        const keysFlag = takeFlagValue(remaining, '--keys', { stdin: true });
        const headFlag = takeFlagValue(keysFlag.rest, '--head', { stdin: true });
        const tenantFlag = takeFlagValue(headFlag.rest, '--tenant');
        const afterFlag = takeFlagValue(tenantFlag.rest, '--after');
        const prevFlag = takeFlagValue(afterFlag.rest, '--prev');
        const genesisAnchoredFlag = takeBoolFlag(prevFlag.rest, '--genesis-anchored');
        const fetchFlag = takeBoolFlag(genesisAnchoredFlag.rest, '--fetch-keys');
        if (fetchFlag.rest.length !== 1 || selected.length !== 1) {
          const idFlags = VERIFY_TAPE_ID_FLAGS.map(([flag]) => `${flag} <id>`).join(' | ');
          throw new Error(`Usage: presencis-mcp verify-tape <file|-> (${idFlags}) [--keys <keys.json> | --fetch-keys] [--head <head-receipt.json>] [--tenant <id>] [--after N] [--prev <hex>] [--genesis-anchored]`);
        }
        const [{ idField, id: expectedId }] = selected;
        if (idField === 'mandate_id' && (headFlag.present || tenantFlag.present)) {
          return writeJson({
            ok: false,
            code: 'unsupported_mandate_option',
            reason: '--head and --tenant are not supported with --mandate (mandate receipts do not carry tenant_id or sequential checkpoints).',
          });
        }
        const inputPath = fetchFlag.rest[0];
        const stdinCount = Number(inputPath === '-')
          + Number(keysFlag.present && keysFlag.value === '-')
          + Number(headFlag.present && headFlag.value === '-');
        if (stdinCount > 1) {
          throw new Error('Only one argument may read from stdin ("-").');
        }
        const input = await readJsonFileOrStdin(inputPath, MAX_TFPAK_BODY_BYTES, stdin);
        let keysDoc = null;
        if (keysFlag.present) {
          keysDoc = unwrapKeysDocument(await readJsonFileOrStdin(keysFlag.value, MAX_STANDARD_BODY_BYTES, stdin));
        } else if (fetchFlag.present) {
          const fetched = await apiClient.getKeysDocument({ forceRefresh: false });
          if (!fetched.ok) return writeJson(fetched);
          keysDoc = fetched.keys_document;
        } else {
          throw new Error('Supply --keys <keys.json> for zero-network offline verification, or pass --fetch-keys.');
        }
        let expectedHead = undefined;
        if (headFlag.present) {
          const rawHead = await readJsonFileOrStdin(headFlag.value, MAX_STANDARD_BODY_BYTES, stdin);
          expectedHead = isPlainObject(rawHead) && isPlainObject(rawHead.receipt) && !Object.hasOwn(rawHead, 'receipt_sha256')
            ? rawHead.receipt : rawHead;
          if (!isPlainObject(expectedHead)) {
            return writeJson({
              ok: false,
              code: 'invalid_head_checkpoint',
              reason: '--head must contain a JSON checkpoint receipt object.',
            });
          }
        }
        const after = afterFlag.present ? parseNonNegInt(afterFlag.value, '--after') : 0;
        const genesisAnchored = after === 0 ? true : genesisAnchoredFlag.present;
        const expectedTenantId = tenantFlag.present ? tenantFlag.value : undefined;
        if (!isPlainObject(input) || !Object.hasOwn(input, 'next_after')) {
          throw new Error('Tape input JSON must include required next_after field (integer or null).');
        }
        if (idField !== 'mandate_id') {
          // verifySequentialTape applies the canonical receipt kinds for idField itself.
          return writeJson(await verifySequentialTape(input.tape, keysDoc, {
            idField,
            expectedId,
            after,
            expectedPrevSha256: prevFlag.present ? prevFlag.value : null,
            expectedTenantId,
            genesisAnchored,
            nextAfter: input.next_after,
            expectedHead,
          }));
        }
        return writeJson(await verifyApiTape(input.tape, input.key_ids, keysDoc, {
          mandateId: expectedId,
          after,
          expectedPrevSha256: prevFlag.present ? prevFlag.value : null,
          genesisAnchored,
          nextAfter: input.next_after,
        }));
      }

      default:
        safeWriteErr(`Unknown command${isSecretText(cmd) ? "" : ": " + cmd}\nRun "presencis-mcp --help" for usage.\n`);
        return 2;
    }
  } catch (err) {
    safeWriteErr(`Error: ${err?.message || 'Command failed.'}\n`);
    return 2;
  } finally {
    await Promise.all([outGuard.drainAndDetach(), errGuard.drainAndDetach()]);
  }
}
