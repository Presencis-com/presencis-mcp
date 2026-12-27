// A firewall and flight recorder between an MCP client and one MCP server on stdio.
//
// The server is started without a shell. Its tool manifest is pinned, every tools/call is judged before the server sees it, and
// each decision goes onto a hash-chained tape, followed by the outcome of each call that was forwarded. A malformed call is refused
// before it is judged, and is not on the tape. The firewall fails closed: a call that cannot be judged is not forwarded, and there
// is no switch that changes this.
//
// Two calls that may change the same resource are never with the server at the same time. The later one is judged only after the
// outcome of the earlier one is on the tape, so the order on the tape is the order in which the server carried them out. After a call
// that was cancelled and never answered this is not certain. Its outcome is unknown, and no undo plan is made from such a tape.
//
// It sees the JSON-RPC traffic that passes through it. What the server does by itself, with system calls or with network
// connections of its own, is outside its reach.

import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { realpathSync } from 'node:fs';
import path from 'node:path';
import { PresencisApiClient, writesMeet } from './client.mjs';
import { isSecretText } from './mcp-config.mjs';
import { MAX_BATCH_SIZE, MAX_LINE_BYTES } from './mcp-server.mjs';
import { FileRefusal, assertWritableTarget, readContained, resolveRoot, writeFileAtomic } from './safe-files.mjs';
import {
  REDACTED_REASON, actionIdFor, bindingActionId, createSessionTape, planSessionUndo, verifySessionTape,
} from './session-tape.mjs';
import { IDENTIFIER_RE, MAX_SHIELD_ACTIONS, SECRET_EXPOSED, evaluateActions, isToolName, readPolicy, shieldPolicy } from './shield-rules.mjs';
import { createStreamGuard } from './stream-guard.mjs';
import { callActions, readToolCall, redactArguments, redactParams, repeatFinder, resourceOf, toolIdentifier } from './tool-call.mjs';
import {
  PACKAGE_VERSION, canonicalize, decodeStrictBase64, isExactDecimalToken, isExactSafeIntegerToken, isLowerHex, isPlainObject, parseJsonStrict, sha256Hex,
} from './verifier.mjs';

export { planSessionUndo, verifySessionTape };

export const TOOL_PINS_SCHEMA = 'presencis-mcp-tool-pins-v1';
export const FIREWALL_ERROR_CODE = -32001;
// A client that wants more than one agent on a tape names the agent of a call here, in the _meta member of its params.
export const AGENT_META_KEY = 'presencis.dev/agent_id';
// Stands on the tape for an agent whose name turned out to be a credential.
const REDACTED_AGENT_ID = 'redacted-agent';
export const MAX_PINNED_TOOLS = 4096;
const MAX_MANIFEST_PAGES = 100;
const MAX_QUEUED_MESSAGES = 64;
// Calls that wait for an earlier write to their resource.
const MAX_WAITING_CALLS = 64;
// Requests of the server that the client has not answered yet.
const MAX_SERVER_REQUESTS = 1024;
const MAX_CONFIG_BYTES = 1024 * 1024;

const RUG_PULL_TEXT = 'Presencis firewall blocked drifted/unpinned tool manifest';

// --- Tool pins ----------------------------------------------------------------------------------------------

const byText = (left, right) => (left < right ? -1 : left > right ? 1 : 0);

// What a client shows to its model about a tool. A member that is left out counts as null.
const toolPin = ({ name, description = null, inputSchema = null, annotations = null }) =>
  sha256Hex(canonicalize({ name, description, inputSchema, annotations }));
// Everything else a tool entry says, such as its title and output schema. It has to stay the same within a session. _meta is for
// the server's own use and may change.
const toolShape = ({ _meta: _own, ...entry }) => sha256Hex(canonicalize(entry));

function pinsDocument(pins) {
  const tools = Object.fromEntries([...pins].sort(([left], [right]) => byText(left, right)));
  return { schema: TOOL_PINS_SCHEMA, manifest_sha256: sha256Hex(canonicalize(tools)), tools };
}

const isToolList = (tools) => Array.isArray(tools) && tools.length <= MAX_PINNED_TOOLS &&
  tools.every((tool) => isPlainObject(tool) && isToolName(tool.name)) && new Set(tools.map((tool) => tool.name)).size === tools.length;

// The pins of a complete tool list: one RFC 8785 SHA-256 digest for each tool over { name, description, inputSchema,
// annotations }, and one over all of them, sorted by name.
export function computeToolPins(tools) {
  if (!isToolList(tools)) throw new Error('A tool list must hold objects with different, valid names.');
  return pinsDocument(new Map(tools.map((tool) => [tool.name, toolPin(tool)])));
}

// Reads a pins document, and refuses one whose manifest digest does not cover exactly the tools it lists.
function readToolPins(document) {
  const isPins = isPlainObject(document) && Object.keys(document).length === 3 && document.schema === TOOL_PINS_SCHEMA &&
    isPlainObject(document.tools) && Object.entries(document.tools).every(([name, digest]) => isToolName(name) && isLowerHex(digest, 64));
  const pins = isPins ? new Map(Object.entries(document.tools)) : null;
  if (pins === null || pinsDocument(pins).manifest_sha256 !== document.manifest_sha256) {
    throw new Error(`The tool pins must be a ${TOOL_PINS_SCHEMA} document whose manifest_sha256 matches its tools.`);
  }
  return pins;
}

// --- Frames -------------------------------------------------------------------------------------------------

const isRequestId = (id) => typeof id === 'string' || Number.isSafeInteger(id);
// The key of an id in a list of open requests. A malformed id, such as an object, has one too, and it is that of no request.
const idKey = (id) => String(JSON.stringify(id));
const rpcError = (id, code, message, data = undefined) => ({
  jsonrpc: '2.0', id, error: { code, message, ...(data === undefined ? {} : { data }) },
});
const hasOnly = (object, names) => Object.keys(object).every((name) => names.includes(name));
// A request or a notification, and nothing that could be read as an answer as well.
const isRequestFrame = (message) => message.jsonrpc === '2.0' && typeof message.method === 'string' &&
  hasOnly(message, ['jsonrpc', 'id', 'method', 'params']) &&
  (!Object.hasOwn(message, 'params') || isPlainObject(message.params) || Array.isArray(message.params));

// Splits a stream into lines of at most MAX_LINE_BYTES. A longer one is thrown away while it arrives and reported once.
function readLines(stream, { onLine, onOversized, onEnd }) {
  let parts = [];
  let held = 0;
  let oversized = false;
  let ended = false;
  const drop = () => {
    parts = [];
    held = 0;
  };
  const onData = (chunk) => {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    let offset = 0;
    while (offset < bytes.length) {
      const newline = bytes.indexOf(0x0a, offset);
      const part = bytes.subarray(offset, newline === -1 ? bytes.length : newline);
      if (held + part.length > MAX_LINE_BYTES) oversized = true;
      if (oversized) drop();
      else {
        parts.push(part);
        held += part.length;
      }
      if (newline === -1) return;
      offset = newline + 1;
      const line = oversized ? null : Buffer.concat(parts, held);
      drop();
      oversized = false;
      if (line === null) onOversized();
      else onLine(line);
    }
  };
  const finish = () => {
    if (ended) return;
    ended = true;
    if (oversized) onOversized();
    else if (held > 0) onLine(Buffer.concat(parts, held));
    drop();
    onEnd();
  };
  stream.on('data', onData);
  stream.on('end', finish);
  stream.on('close', finish);
  stream.on('error', finish);
  return () => {
    ended = true;
    stream.off('data', onData);
    stream.off('end', finish);
    stream.off('close', finish);
    // The error listener stays, so that a late error of a stream nobody reads any more cannot end the process.
  };
}

// The code of an error is a whole number, and is written as one: -32000, and not -32000.0.
const isWholeNumber = (rawToken, value) => /^-?\d+$/u.test(rawToken) && Number.isSafeInteger(value);

// One line as strict JSON: { text, message, badId, badCodes, inexact }, or null when it is not. Duplicate members are refused, so the
// server cannot read another message than the one that was judged. inexact says that a number would change if it were written again.
// badCodes holds the place in the batch of each message whose error has a number for a code that is no whole one, and null for a
// message that stands alone. The parsed number does not show it, because it has been rounded.
function readFrame(line) {
  let badId = false;
  let inexact = false;
  const badCodes = new Set();
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(line).trim();
    if (text === '') return { text, message: undefined };
    const message = parseJsonStrict(text, {
      allowOverflow: true,
      onNumber({ depth, rootIndex, field, parent, rawToken, value }) {
        if (field === 'code' && parent === 'error' && depth === (rootIndex === null ? 2 : 3) && !isWholeNumber(rawToken, value)) badCodes.add(rootIndex);
        if (Number.isInteger(value) ? isExactSafeIntegerToken(rawToken, value) : isExactDecimalToken(rawToken, value)) return;
        if (depth === 1 && field === 'id') badId = true;
        else inexact = true;
      },
    });
    return { text, message, badId, badCodes, inexact };
  } catch {
    return null;
  }
}

// The ids of the requests that a list of messages answers, in whatever form.
const answeredIds = (messages) => messages.filter((message) => isPlainObject(message) && !isRequestFrame(message))
  .map(({ id }) => id).filter(isRequestId);
// The same for a line which is not strict JSON, alone or in a batch, so that the callers are told instead of left waiting.
function claimedIds(line) {
  try {
    const parsed = JSON.parse(line.toString('utf8'));
    return answeredIds(Array.isArray(parsed) ? parsed : [parsed]);
  } catch {
    return [];
  }
}

// What an answer says about how a tools/call ended. Only an answer in exactly the form that MCP gives it says anything: a result with
// a list of content, each item of a type that MCP has and with the members of that type, and, if it has an isError, a boolean in it, or
// an error with a whole-number code and a message. Whatever else a server sends leaves the outcome unknown. So does a server that only
// took the call on, as a task to be asked about later. A code that was no whole number before it was rounded does not get here: see
// badCodes above.
const isValidBase64 = (value) => decodeStrictBase64(value) !== null;
function isContentItem(item) {
  if (!isPlainObject(item)) return false;
  const { type, resource } = item;
  if (type === 'text') return typeof item.text === 'string';
  if (type === 'image' || type === 'audio') {
    return isValidBase64(item.data) && typeof item.mimeType === 'string' && item.mimeType.trim() !== '';
  }
  if (type === 'resource') {
    if (!isPlainObject(resource) || typeof resource.uri !== 'string' || resource.uri.trim() === '') return false;
    const hasText = Object.hasOwn(resource, 'text');
    const hasBlob = Object.hasOwn(resource, 'blob');
    if (hasText === hasBlob) return false;
    return hasText ? typeof resource.text === 'string' : isValidBase64(resource.blob);
  }
  return type === 'resource_link' && typeof item.uri === 'string' && item.uri.trim() !== '' &&
    typeof item.name === 'string' && item.name.trim() !== '';
}
function outcomeOf(answer) {
  const { result, error } = answer;
  if (Object.hasOwn(answer, 'result') === Object.hasOwn(answer, 'error')) return 'unknown';
  if (Object.hasOwn(answer, 'error')) {
    return isPlainObject(error) && Number.isSafeInteger(error.code) && typeof error.message === 'string' ? 'rpc_error' : 'unknown';
  }
  if (!isPlainObject(result) || !Array.isArray(result.content) || !result.content.every(isContentItem) || Object.hasOwn(result, 'task')) return 'unknown';
  if (!Object.hasOwn(result, 'isError') || result.isError === false) return 'succeeded';
  return result.isError === true ? 'tool_error' : 'unknown';
}

const sleep = (ms) => new Promise((resolve) => {
  setTimeout(resolve, ms);
});

// Waits for a promise that never rejects, and for ms at most.
async function within(promise, ms) {
  let timer;
  await Promise.race([promise, new Promise((resolve) => {
    timer = setTimeout(resolve, ms);
  })]);
  clearTimeout(timer);
}

// --- The firewall -------------------------------------------------------------------------------------------

// Creates the firewall around one server. start() runs it until the client or the server ends the session and resolves to a
// summary. stop() ends it early. toolPins is a pins document, and writePins and tapePath are files that must not exist yet.
export function createMcpFirewallProxy({
  command,
  args = [],
  policy: policyDocument = {},
  agentId = null,
  toolPins = null,
  writePins = null,
  tapePath = null,
  offlinePolicy = false,
  client = null,
  input = process.stdin,
  output = process.stdout,
  error = process.stderr,
  env = process.env,
  cwd = process.cwd(),
  sessionId = `session-${randomUUID()}`,
  now = () => new Date(),
  // Milliseconds of a clock that is never set back.
  elapsedMs = () => performance.now(),
  manifestTimeoutMs = 30_000,
  answerGraceMs = 30_000,
  writeWaitMs = 300_000,
  exitGraceMs = 5_000,
  killGraceMs = 2_000,
} = {}) {
  if (typeof command !== 'string' || command === '' || !Array.isArray(args) || !args.every((arg) => typeof arg === 'string')) {
    throw new Error('The command of the MCP server must be a program and a list of arguments.');
  }
  const policy = readPolicy(policyDocument);
  const defaultAgent = agentId ?? policy.agent_id;
  if (!IDENTIFIER_RE.test(defaultAgent) || !IDENTIFIER_RE.test(sessionId)) {
    throw new Error('The agent and the session must be named by 1 to 128 letters, digits, or . _ : - characters.');
  }
  if (isSecretText(defaultAgent) || isSecretText(sessionId) || defaultAgent === REDACTED_AGENT_ID) {
    throw new Error('The agent and the session identifiers cannot carry a credential or a reserved identifier.');
  }
  const root = resolveRoot(policy.workspace_root ?? cwd);
  const limits = shieldPolicy(policy, root);
  const enforcement = offlinePolicy ? 'offline_policy' : 'online';
  const api = offlinePolicy ? null : client ?? new PresencisApiClient();
  if (writePins !== null) assertWritableTarget(writePins, { exclusive: true });

  // The manifest. pins holds the digest that each tool must have, from a file or from the first complete listing. isClosed says
  // that no further tool may appear.
  const pins = toolPins === null ? new Map() : readToolPins(toolPins);
  const shapes = new Map();
  const manifest = {
    isClosed: toolPins !== null, isVerified: false, isStale: false, nextCursor: null, isLocked: false, isWritten: writePins === null,
  };

  const tape = createSessionTape({ file: tapePath, sessionId, enforcement, packageVersion: PACKAGE_VERSION, createdAt: now().toISOString() });
  let isTapeBroken = false;
  // The calls that were forwarded, for the limits on repeated and chained calls.
  const steps = [];
  // Digests of credentials confirmed by the API during this session, so they never become agent IDs or resources later.
  const exposedSecretDigests = new Set();

  let started = null;
  let stopProxy = () => {};

  function run(resolve) {
    // Its own API key is not the business of the server behind the firewall.
    const { PRESENCIS_API_KEY: _apiKey, ...childEnv } = env;
    let child;
    try {
      // A process group of its own lets the firewall end the server together with everything that the server started.
      child = spawn(command, args, {
        shell: false, stdio: ['pipe', 'pipe', 'inherit'], cwd: root, env: childEnv, detached: process.platform !== 'win32',
      });
    } catch {
      child = null;
    }

    let isStopping = false;
    let isInputClosed = false;
    let isEnding = false;
    let isFinished = false;
    let hasStarted = false;
    let hasServerFailed = false;
    let queued = 0;
    let isPaused = false;
    let queue = Promise.resolve();
    let isRecheckQueued = false;
    let listing = Promise.resolve();
    const timers = new Set();
    const clientRequests = new Map();
    const serverRequests = new Set();
    const ownRequests = new Map();
    const ownPrefix = `presencis-firewall-${randomUUID()}`;
    let ownCount = 0;
    // The resource of each write that the server has and whose outcome is not on the tape, by its action id, and the calls that wait
    // for one of them, oldest first.
    const openWrites = new Map();
    const waitingCalls = new Map();
    // The call that is being judged, and the outcomes that have to wait until its entry is on the tape.
    let openEntry = null;
    const waitingOutcomes = [];

    const outGuard = createStreamGuard(output, { onClosed: () => stop() });
    const errGuard = createStreamGuard(error);
    const say = (text) => errGuard.write(`[presencis-mcp proxy] ${text}\n`);
    const reply = (message) => {
      if (!outGuard.closed) outGuard.write(`${JSON.stringify(message)}\n`);
    };
    const later = (ms, action) => {
      const timer = setTimeout(() => {
        timers.delete(timer);
        action();
      }, ms);
      timers.add(timer);
      return timer;
    };

    // --- Process ------------------------------------------------------------------------------------------

    // Signals the server and whatever it started. False when nothing of it is left.
    const signalServer = (signal) => {
      if (!Number.isSafeInteger(child?.pid) || child.pid <= 1) return false;
      try {
        return process.kill(process.platform === 'win32' ? child.pid : -child.pid, signal);
      } catch (err) {
        return err?.code === 'EPERM';
      }
    };
    const onProcessExit = () => signalServer('SIGKILL');

    // Closing its input tells an MCP server to end. One that does not is made to. Without a grace period a server that is ending
    // already is made to end at once.
    function endServer(graceMs) {
      if (isFinished || (isEnding && graceMs > 0)) return;
      isEnding = true;
      child.stdin.end();
      later(graceMs, () => signalServer('SIGTERM'));
      later(graceMs + killGraceMs, () => signalServer('SIGKILL'));
    }

    function stop() {
      if (isStopping) return;
      isStopping = true;
      if (!hasStarted) return;
      endServer(0);
    }

    // After the client has closed its side, the answers that are still open may arrive before the server is told to end.
    function endWhenIdle() {
      if (!isInputClosed || queued > 0 || isEnding) return;
      if (clientRequests.size === 0 || outGuard.closed) endServer(exitGraceMs);
    }

    async function finish(exitCode, reason) {
      if (isFinished) return;
      isFinished = true;
      for (const timer of timers) clearTimeout(timer);
      detachInput();
      input.pause?.();
      input.unref?.();
      for (const settle of ownRequests.values()) settle(null);
      for (const { frame } of waitingCalls.values()) reply(rpcError(frame.message.id, -32603, 'The session ended before the call was forwarded.'));
      waitingCalls.clear();
      failOpenRequests([...clientRequests.keys()], 'The MCP server ended before it answered.');
      process.off('exit', onProcessExit);
      // A call that is still being judged is recorded and no longer forwarded. A session that was stopped does not wait for it long.
      await within(queue, isStopping ? 500 : 30_000);
      openEntry?.abandon();
      closeEntry();
      await Promise.all([
        outGuard.drainAndDetach(), errGuard.drainAndDetach(), ...(serverGuard === null ? [] : [serverGuard.drainAndDetach()]),
      ]);
      resolve({
        exit_code: exitCode,
        reason,
        session_id: sessionId,
        rug_pull_detected: manifest.isLocked,
        entry_count: tape.count,
        call_count: tape.callCount,
        head_entry_sha256: tape.head,
        tape_file: tape.file,
      });
    }

    // --- Traffic ------------------------------------------------------------------------------------------

    const sendToServer = (text) => serverGuard.write(`${text}\n`);

    // Messages are handled one after another in the order in which they arrive, so a call is never judged before the one ahead of it.
    function enqueue(task) {
      queued += 1;
      if (queued >= MAX_QUEUED_MESSAGES && !isPaused && !isInputClosed) {
        isPaused = true;
        input.pause?.();
      }
      queue = queue.then(task).catch(() => {}).then(() => {
        queued -= 1;
        if (isPaused && queued < MAX_QUEUED_MESSAGES / 2 && !isFinished) {
          isPaused = false;
          input.resume?.();
        }
        endWhenIdle();
      });
    }

    // A request of the firewall itself. Resolves to the answer, or to null when none came.
    function askServer(method, params) {
      ownCount += 1;
      const id = `${ownPrefix}-${ownCount}`;
      return new Promise((settle) => {
        if (isFinished || isStopping) {
          settle(null);
          return;
        }
        const finishOwn = (answer) => {
          clearTimeout(timer);
          timers.delete(timer);
          ownRequests.delete(id);
          settle(answer);
        };
        const timer = later(manifestTimeoutMs, () => finishOwn(null));
        ownRequests.set(id, finishOwn);
        sendToServer(JSON.stringify({ jsonrpc: '2.0', id, method, params }));
      });
    }

    // --- Tool manifest ------------------------------------------------------------------------------------

    // Names from the server are repeated only when they are plain.
    const shownNames = (names) => names.slice(0, 32)
      .map((name) => (/^[A-Za-z0-9._:/-]{1,128}$/u.test(name) ? name : `sha256:${sha256Hex(name).slice(0, 12)}`));

    function lockManifest(names) {
      if (!manifest.isLocked) say(`Rug pull detected: ${shownNames(names).join(', ')}. No further tool call is forwarded in this session.`);
      manifest.isLocked = true;
    }

    const rugPull = (names) => ({
      message: RUG_PULL_TEXT, data: { code: 'rug_pull_detected', rug_pull_detected: true, drifted_tools: shownNames(names) },
    });
    const malformedManifest = {
      message: 'Presencis firewall refused a malformed tool manifest', data: { code: 'manifest_malformed', rug_pull_detected: false },
    };

    // Holds one page of a tools/list answer to the pins. cursor is the one that was asked for, or null for the first page. Returns
    // null when the page may be used, and otherwise the error for whoever asked.
    function pageRefusal(result, cursor) {
      if (manifest.isLocked) return rugPull([]);
      const { tools, nextCursor = null } = isPlainObject(result) ? result : {};
      if (!isToolList(tools) || (nextCursor !== null && typeof nextCursor !== 'string') ||
          pins.size + tools.filter((tool) => !pins.has(tool.name)).length > MAX_PINNED_TOOLS) return malformedManifest;
      const fresh = [];
      const drifted = [];
      for (const tool of tools) {
        const known = pins.get(tool.name);
        const isNew = known === undefined;
        const hasChanged = !isNew && (known !== toolPin(tool) || (shapes.has(tool.name) && shapes.get(tool.name) !== toolShape(tool)));
        if (hasChanged || (isNew && manifest.isClosed && policy.strict_tools)) drifted.push(tool.name);
        else fresh.push(tool);
      }
      if (drifted.length > 0) {
        lockManifest(drifted);
        return rugPull(drifted);
      }
      for (const tool of fresh) {
        pins.set(tool.name, toolPin(tool));
        shapes.set(tool.name, toolShape(tool));
      }
      // Only pages that follow one another from the first to the last make a complete listing.
      if (cursor !== null && cursor !== manifest.nextCursor) return null;
      manifest.nextCursor = nextCursor;
      if (nextCursor !== null) return null;
      if (!manifest.isWritten) {
        try {
          writeFileAtomic(writePins, `${JSON.stringify(pinsDocument(pins), null, 2)}\n`, { exclusive: true });
          manifest.isWritten = true;
        } catch {
          return { message: 'Presencis firewall could not write the tool pins', data: { code: 'pins_not_written', rug_pull_detected: false } };
        }
      }
      manifest.isClosed = true;
      manifest.isVerified = true;
      return null;
    }

    // Lists the tools once more, from the first page to the last, and holds them to the pins. False when that was not possible.
    async function listTools() {
      manifest.isStale = false;
      let cursor = null;
      for (let page = 0; page < MAX_MANIFEST_PAGES; page += 1) {
        const answer = await askServer('tools/list', cursor === null ? {} : { cursor });
        if (!isPlainObject(answer?.result) || pageRefusal(answer.result, cursor) !== null) break;
        if ((answer.result.nextCursor ?? null) === null) return true;
        cursor = answer.result.nextCursor;
      }
      // It could not be read to its end, so it has to be read again before it is relied on.
      manifest.isStale = true;
      return false;
    }

    // Why the manifest cannot be relied on right now, or null. The server may announce a change while its tools are being listed.
    async function manifestRefusal() {
      await listing;
      for (let attempt = 0; attempt < 3; attempt += 1) {
        if (manifest.isLocked) return 'rug_pull_detected';
        if (manifest.isVerified && !manifest.isStale) return null;
        if (!(await listTools())) break;
      }
      if (manifest.isLocked) return 'rug_pull_detected';
      return manifest.isVerified && !manifest.isStale ? null : 'manifest_unavailable';
    }

    // --- Tape ---------------------------------------------------------------------------------------------

    function breakTape() {
      if (!isTapeBroken) say('The session tape cannot be written. No further tool call is forwarded.');
      isTapeBroken = true;
    }

    // The number and the link of an entry are fixed before the call is judged, and the receipt commits to them. An outcome that
    // arrives in the meantime is therefore written behind that entry.
    function recordOutcome({ actionId }, outcome) {
      if (actionId === undefined) return;
      waitingOutcomes.push({ actionId, outcome, ts: now().toISOString() });
      if (openEntry === null) settleOutcomes();
    }

    function closeEntry() {
      openEntry = null;
      settleOutcomes();
    }

    function settleOutcomes() {
      for (const waiting of waitingOutcomes.splice(0)) {
        try {
          tape.appendOutcome(waiting);
        } catch {
          // The call stays on the tape without an outcome, and is taken for one whose outcome is unknown.
          breakTape();
        }
        openWrites.delete(waiting.actionId);
      }
      advance();
    }

    // --- Writes to one resource ---------------------------------------------------------------------------

    // Whether a call has to wait: a write for each open write that it meets, and any call for the calls ahead of it in the line, so
    // that a read which was sent after a write does not overtake it.
    const isHeldUp = ({ resource, reversibility }, ahead) => ahead.some((other) => writesMeet(other.resource, resource)) ||
      (reversibility !== 'read_only' && [...openWrites.values()].some((open) => writesMeet(open, resource)));

    function nextInLine() {
      const line = [...waitingCalls.values()];
      return line.find((call, index) => !isHeldUp(call, line.slice(0, index)));
    }

    function leaveLine(call) {
      if (waitingCalls.get(call.key) !== call) return false;
      clearTimeout(call.timer);
      timers.delete(call.timer);
      return waitingCalls.delete(call.key);
    }

    // Handles the first call that nothing holds up any more. It is called whenever a write has ended or a call has left the line.
    function advance() {
      if (nextInLine() === undefined) return;
      enqueue(async () => {
        const call = nextInLine();
        if (call === undefined) return;
        leaveLine(call);
        await handleFrame(call.frame, call);
        advance();
      });
    }

    // A write that never ends does not hold up the others for ever. A call that has waited too long is denied and not forwarded. The
    // timer only wakes a call that nothing else has woken: whether its time is up is read from the clock, since the write ahead of it
    // can end after the deadline and still be handled before the timer.
    function waitInLine(frame, { resource, reversibility }) {
      const call = { key: idKey(frame.message.id), frame, resource, reversibility, deadlineMs: elapsedMs() + writeWaitMs, isExpired: false };
      call.timer = later(writeWaitMs, () => {
        call.isExpired = true;
        enqueue(async () => {
          if (!leaveLine(call)) return;
          await handleFrame(frame, call);
          advance();
        });
      });
      waitingCalls.set(call.key, call);
    }
    const hasExpired = (call) => call !== null && (call.isExpired || elapsedMs() >= call.deadlineMs);

    // The client gives up on a request. A call that still waits is dropped, and the server never hears of it. One that the server has
    // may have been carried out and does not have to be answered any more, so its outcome counts as unknown after a while.
    function cancelCall(id) {
      const waiting = waitingCalls.get(idKey(id));
      if (waiting !== undefined) {
        leaveLine(waiting);
        advance();
        return true;
      }
      const request = clientRequests.get(idKey(id));
      if (request?.actionId !== undefined && !request.isCancelled) {
        request.isCancelled = true;
        later(answerGraceMs, () => {
          if (clientRequests.get(idKey(id)) !== request) return;
          clientRequests.delete(idKey(id));
          recordOutcome(request, 'unknown');
          endWhenIdle();
        });
      }
      return false;
    }

    // --- Tool calls ---------------------------------------------------------------------------------------

    // Earlier calls that the limits on repetition and chains are about, as call_step actions, and the newest one on the same chain.
    // They are left out where the request has no room for them. The limits themselves are counted here, over the whole session.
    function priorSteps(callKey, chain, room) {
      const related = steps.filter((step) => (chain === null ? step.call === callKey : step.chain === chain));
      const chosen = related.slice(Math.max(0, related.length - room));
      const link = (index) => (chain === null || index === 0 ? {} : { depends_on: [chosen[index - 1].action_id] });
      return {
        history: chosen.map((step, index) => ({
          action_id: step.action_id, kind: 'call_step', tool: step.tool, arguments_sha256: step.arguments_sha256, ...link(index),
        })),
        link: link(chosen.length),
      };
    }

    // The verdict on a request: { verdict, reasons, secrets, payloads, response }, or { failure } when there is none to rely on.
    async function judge(request) {
      if (offlinePolicy) {
        const { verdict, reason_codes: reasons, secrets, redacted_payloads: payloads } = evaluateActions(request);
        return { verdict, reasons, secrets, reportedSecrets: secrets, payloads, response: null };
      }
      let response = null;
      try {
        response = await api.checkAgentShield(request);
      } catch {
        // Handled below like any other missing answer.
      }
      if (response?.ok !== true || response.signed !== true || !isPlainObject(response.receipt)) {
        return { failure: isPlainObject(response?.offline_verification) ? 'shield_unverified' : 'shield_unavailable' };
      }
      const { verdict, reason_codes: reasons, secrets, secrets_truncated: isCut } = response.receipt;
      return {
        verdict, reasons, secrets: isCut === false ? secrets : null,
        reportedSecrets: Array.isArray(secrets) ? secrets : [], payloads: response.redacted_payloads, response,
      };
    }

    // waited is the place in the line that the call has left, because nothing held it up any more or because its time was up, and null
    // for a call that has just arrived. A call whose time is up holds nothing: it is denied, and the next one in the line has its turn.
    async function handleToolCall(frame, waited) {
      const { message: { id, method, params }, inexact } = frame;
      const refuse = (text) => reply(rpcError(id, -32602, `Invalid params: ${text}`));
      if (!isPlainObject(params) || !isToolName(params.name) || !hasOnly(params, ['name', 'arguments', '_meta', 'task']) ||
          (params.arguments !== undefined && !isPlainObject(params.arguments)) || (params._meta !== undefined && !isPlainObject(params._meta))) {
        refuse('tools/call takes a tool name, and arguments, _meta, and task as objects.');
        return;
      }
      // The arguments are written again when they are forwarded, and the digest on the tape has to be that of what the server gets.
      if (inexact) {
        refuse('a number cannot be carried exactly. Send it as text.');
        return;
      }
      const agent = params._meta?.[AGENT_META_KEY] ?? defaultAgent;
      if (typeof agent !== 'string' || !IDENTIFIER_RE.test(agent)) {
        refuse(`_meta["${AGENT_META_KEY}"] must be 1 to 128 letters, digits, or . _ : - characters.`);
        return;
      }
      const repeats = repeatFinder(params);
      const isKnownSecret = (text) => repeats(text) || exposedSecretDigests.has(sha256Hex(text));
      if (isSecretText(agent) || isKnownSecret(agent) || agent === REDACTED_AGENT_ID) {
        refuse('the agent identifier cannot carry a credential or reserved name.');
        return;
      }

      const { name: tool } = params;
      const toolArguments = params.arguments ?? {};
      const rule = policy.tool_resources.get(tool);
      const redactedArgs = redactArguments(toolArguments, repeats);
      const { resource, reversibility, isDeclared } = resourceOf(tool, redactedArgs, rule, root, isKnownSecret);
      const resourceDemotedByKnownSecret = !isDeclared && resourceOf(tool, redactedArgs, rule, root, repeats).isDeclared;
      // Before the entry is begun, because the outcome of the earlier write has to stand ahead of it on the tape.
      const isBusy = hasExpired(waited) || isHeldUp({ resource, reversibility }, waited === null ? [...waitingCalls.values()] : []);
      if (isBusy && waited === null && waitingCalls.size < MAX_WAITING_CALLS) {
        waitInLine(frame, { resource, reversibility });
        return;
      }
      const entry = {
        kind: 'call',
        session_id: sessionId,
        seq: tape.count + 1,
        ts: now().toISOString(),
        action_id: actionIdFor(tape.callCount + 1),
        agent_id: agent,
        tool,
        arguments_sha256: sha256Hex(canonicalize(toolArguments)),
        resource,
        reversibility,
        depends_on: tape.dependenciesOn(resource),
        tool_pin_sha256: pins.get(tool) ?? null,
        enforcement,
        prev_entry_sha256: tape.head,
      };
      // False when the tape cannot take the entry. Nothing may be forwarded after that.
      const record = (decision, reasons, { response = null, forwardedSha256 = null } = {}) => {
        // An entry is written once, so it can no longer be abandoned.
        openEntry = null;
        try {
          if (isTapeBroken) return false;
          tape.appendCall({ ...entry, decision, reason_codes: reasons, forwarded_arguments_sha256: forwardedSha256, shield_response: response });
          return true;
        } catch {
          breakTape();
          return false;
        }
      };
      // Tells the client that the call was not forwarded. actionId is that of its entry, or null when the tape did not take it.
      const answerBlocked = (reasons, { decision = 'deny', response = null, actionId }) => {
        const isRugPull = reasons.includes('rug_pull_detected');
        reply(rpcError(id, FIREWALL_ERROR_CODE, isRugPull ? RUG_PULL_TEXT : 'Presencis firewall blocked this tool call', {
          code: decision === 'redact_required' ? 'firewall_redact_required' : 'firewall_denied',
          decision,
          reason_codes: actionId === null ? [...new Set([...reasons, 'tape_unavailable'])] : reasons,
          receipt_sha256: response?.receipt.receipt_sha256 ?? null,
          action_id: actionId,
          ...(isRugPull ? { rug_pull_detected: true } : {}),
        }));
      };
      let isBlocked = false;
      const block = (reasons, { decision = 'deny', response = null } = {}) => {
        // The session has ended without waiting for the verdict, and the call was blocked then.
        if (isBlocked) return;
        isBlocked = true;
        const isRecorded = record(decision, reasons, { response });
        answerBlocked(reasons, { decision, response, actionId: isRecorded ? entry.action_id : null });
      };

      openEntry = { abandon: () => block(['client_disconnected']) };
      if (isTapeBroken) return block(['tape_unavailable']);
      // 1. What this session can settle by itself, before anything is asked of the server or the API.
      const settled = [
        [manifest.isLocked, 'rug_pull_detected'],
        [policy.blocked_tools.has(tool), 'tool_blocked'],
        [policy.allowed_tools !== null && !policy.allowed_tools.has(tool), 'tool_not_allowed'],
        [isBusy, 'resource_busy'],
      ].filter(([applies]) => applies).map(([, reason]) => reason);
      if (settled.length > 0) return block(settled);

      // 2. The manifest that the client may rely on, read by the firewall if the client has not listed the tools itself.
      const unusable = await manifestRefusal();
      if (unusable !== null) return block([unusable]);
      if (!pins.has(tool) && policy.strict_tools) return block(['tool_not_in_manifest']);
      if (hasExpired(waited)) return block(['resource_busy']);
      // From here on the entry is settled, and the receipt commits to it as it stands.
      entry.tool_pin_sha256 = pins.get(tool) ?? null;

      // 3. What the call says it will do.
      const call = readToolCall(params, { root, contentArgs: rule?.contentArgs });
      const chain = isDeclared ? resource : null;
      const callKey = `${tool}\n${entry.arguments_sha256}`;
      const extracted = call.problem === null ? callActions(call, entry.action_id) : null;
      const own = extracted === null ? [] : [{ action_id: bindingActionId(entry), kind: 'payload', text: '' }, ...extracted.actions];
      const local = [
        [extracted === null || own.length + 1 > MAX_SHIELD_ACTIONS, 'arguments_not_screenable'],
        [call.escapes, 'path_escapes_workspace'],
        [steps.filter((step) => step.call === callKey).length >= policy.max_repeat_calls, 'repeat_limit_exceeded'],
        [chain !== null && steps.filter((step) => step.chain === chain).length >= policy.max_cascade_depth, 'cascade_depth_exceeded'],
      ].filter(([applies]) => applies).map(([, reason]) => reason);
      if (local.length > 0) return block(local);

      // 4. The verdict, signed by the API and verified here, or worked out here with --offline-policy.
      const { history, link } = priorSteps(callKey, chain, MAX_SHIELD_ACTIONS - own.length - 1);
      const step = { action_id: entry.action_id, kind: 'call_step', tool: toolIdentifier(tool), arguments_sha256: entry.arguments_sha256, ...link };
      const judged = await judge({ session_id: sessionId, policy: limits, proposed_actions: [...history, step, ...own] });
      if (judged.failure !== undefined) return block([judged.failure]);
      const { verdict, reasons, response } = judged;
      // Persist every API-confirmed secret digest for the rest of the session — even on truncated receipts (up to 256 reported digests)
      // and even when the active call overrode defaultAgent.
      for (const { sha256 } of judged.reportedSecrets ?? []) {
        if (typeof sha256 === 'string') exposedSecretDigests.add(sha256);
      }
      // The API may know a credential that the rules here do not. When the resource or the agent is one, by the place where it was found
      // or by its digest, the entry is written without it, and without the receipt, which commits to the entry as it was. No agent stands
      // in for it: the default name can be the same credential, and REDACTED_AGENT_ID is reserved strictly for denied entries.
      const isExposed = (text, isAtPlace) => judged.secrets === null || judged.secrets.some(({ action_id: actionId, env_name: variable, sha256 }) => {
        const place = extracted.places.get(`${actionId} ${variable ?? ''}`);
        return sha256 === sha256Hex(text) || (place?.length === 2 && isAtPlace(place));
      });
      const resourceExposed = resourceDemotedByKnownSecret ||
        (isDeclared && isExposed(resource, ([part, name]) => part === 'arguments' && name === rule.resourceArg));
      const agentExposed = isExposed(agent, ([part, name]) => part === '_meta' && name === AGENT_META_KEY);
      if (resourceExposed) {
        const unnamed = resourceOf(tool, {}, rule, root);
        Object.assign(entry, { resource: unnamed.resource, reversibility: unnamed.reversibility, depends_on: tape.dependenciesOn(unnamed.resource) });
      }
      if (agentExposed) {
        entry.agent_id = REDACTED_AGENT_ID;
        if (judged.secrets !== null) exposedSecretDigests.add(sha256Hex(agent));
      }
      if (resourceExposed || agentExposed) return block([...reasons, 'redaction_incomplete']);
      if (verdict === 'redact_required' && !policy.redact_secrets) return block(reasons, { decision: 'redact_required', response });
      if (verdict !== 'allow' && verdict !== 'redact_required') return block(reasons, { response });
      let outgoing = params;
      if (verdict === 'redact_required') {
        outgoing = judged.secrets === null ? null : redactParams(params, extracted.places, judged.secrets, judged.payloads, isKnownSecret);
        if (outgoing === null) return block([...reasons, 'redaction_incomplete'], { response });
      }
      // The server may have changed its tools while the call was being judged.
      const changed = await manifestRefusal();
      if (changed !== null) return block([...reasons, changed], { response });
      if (isStopping || isFinished || outGuard.closed) return block([...reasons, 'client_disconnected'], { response });
      if (hasExpired(waited)) return block([...reasons, 'resource_busy'], { response });

      // 5. Recorded first and forwarded second, so that no call reaches the server without an entry.
      const wasRedacted = outgoing !== params;
      const forwardedSha256 = wasRedacted ? sha256Hex(canonicalize(outgoing.arguments ?? {})) : entry.arguments_sha256;
      if (!record('allow', wasRedacted ? [SECRET_EXPOSED, REDACTED_REASON] : [], { response, forwardedSha256 })) return block(['tape_unavailable']);
      // Writing the entry takes time as well. An entry cannot be taken back, so its outcome says that the call came to nothing. It was
      // never handed over: it holds no resource, counts for no limit, and is left out of an undo plan like any call that failed.
      if (hasExpired(waited)) {
        recordOutcome({ actionId: entry.action_id }, 'rpc_error');
        return answerBlocked([...reasons, 'resource_busy'], { response, actionId: entry.action_id });
      }
      steps.push({ action_id: entry.action_id, tool: step.tool, arguments_sha256: entry.arguments_sha256, call: callKey, chain });
      clientRequests.set(idKey(id), { id, method, actionId: entry.action_id });
      if (reversibility !== 'read_only') openWrites.set(entry.action_id, resource);
      return sendToServer(JSON.stringify({ jsonrpc: '2.0', id, method, params: outgoing }));
    }

    // --- Client to server ---------------------------------------------------------------------------------

    async function handleClientRequest(frame, waited) {
      const { message, text, badId } = frame;
      if (isStopping || isFinished) return;
      const hasId = Object.hasOwn(message, 'id');
      if (hasId && (badId || !isRequestId(message.id))) {
        reply(rpcError(null, -32600, 'Invalid Request id: must be a string or exact safe integer.'));
        return;
      }
      const { id = null, method, params } = message;
      // A server that ignores letter case could read a member called Method. Nothing beyond the four members is passed on.
      if (typeof method !== 'string' || !hasOnly(message, ['jsonrpc', 'id', 'method', 'params'])) {
        if (hasId) reply(rpcError(id, -32600, 'Invalid Request'));
        return;
      }
      if (hasId && (clientRequests.has(idKey(id)) || waitingCalls.has(idKey(id)))) {
        reply(rpcError(id, -32600, 'Invalid Request id: a request with this id is still open.'));
        return;
      }
      if (method === 'tools/call') {
        // A call is a request. One without an id could be neither answered nor refused, so it goes nowhere, and not onto the tape.
        if (!hasId) {
          say('A tools/call without an id was dropped.');
          return;
        }
        try {
          await handleToolCall(frame, waited);
        } finally {
          closeEntry();
        }
        return;
      }
      if (method === 'notifications/cancelled' && !hasId && isRequestId(params?.requestId) && cancelCall(params.requestId)) return;
      if (method === 'tools/list' && hasId) {
        if (manifest.isLocked) {
          reply(rpcError(id, FIREWALL_ERROR_CODE, RUG_PULL_TEXT, { code: 'rug_pull_detected', rug_pull_detected: true }));
          return;
        }
        // A call that follows waits for this answer instead of listing the tools a second time.
        const cursor = typeof params?.cursor === 'string' ? params.cursor : null;
        let onAnswered;
        listing = new Promise((settle) => {
          onAnswered = settle;
          later(manifestTimeoutMs, settle);
        });
        clientRequests.set(idKey(id), { id, method, cursor, onAnswered });
      } else if (hasId) clientRequests.set(idKey(id), { id, method });
      sendToServer(text);
    }

    async function handleFrame(frame, waited = null) {
      const { message, badId } = frame;
      try {
        await handleClientRequest(frame, waited);
      } catch {
        // Forwarding is the last thing that is done for a message, so nothing has reached the server.
        say('A message could not be handled and was not forwarded.');
        if (!badId && isRequestId(message.id)) reply(rpcError(message.id, -32603, 'Internal error. The message was not forwarded.'));
      }
    }

    function onClientLine(line) {
      const frame = readFrame(line);
      if (frame === null) {
        reply(rpcError(null, -32700, 'Parse error'));
        return;
      }
      const { message, text, badId } = frame;
      if (text === '') return;
      if (Array.isArray(message)) {
        reply(rpcError(null, -32600, 'Invalid Request: the firewall takes one message a line and no JSON-RPC batch.'));
        return;
      }
      if (!isPlainObject(message) || message.jsonrpc !== '2.0') {
        reply(rpcError(null, -32600, 'Invalid Request'));
        return;
      }
      if (!Object.hasOwn(message, 'method')) {
        // The answer to a request of the server. It does not wait behind the queue, where a call may be waiting for the server.
        const isAnswer = Object.hasOwn(message, 'result') !== Object.hasOwn(message, 'error');
        if (!isAnswer) reply(rpcError(null, -32600, 'Invalid Request'));
        else if (!badId && hasOnly(message, ['jsonrpc', 'id', 'result', 'error']) && serverRequests.delete(idKey(message.id))) sendToServer(text);
        // An answer to nothing that the server asked is dropped.
        return;
      }
      enqueue(() => handleFrame(frame));
    }

    // --- Server to client ---------------------------------------------------------------------------------

    function answerClient(request, message, text) {
      clientRequests.delete(idKey(request.id));
      recordOutcome(request, outcomeOf(message));
      const refused = request.method === 'tools/list' && Object.hasOwn(message, 'result') ? pageRefusal(message.result, request.cursor) : null;
      request.onAnswered?.();
      if (refused === null) outGuard.write(`${text}\n`);
      else reply(rpcError(request.id, FIREWALL_ERROR_CODE, refused.message, refused.data));
    }

    // Everything that is no JSON-RPC 2.0 request or notification counts as an answer. One in the wrong form, with a method that is no
    // text or with members that do not belong there, with another version or none, or with an error whose code is no whole number, still
    // ends the request whose id it has, so that neither the client nor a write to the same resource waits for ever.
    function handleServerMessage(message, text, hasBadCode) {
      if (!isPlainObject(message)) return;
      const hasId = Object.hasOwn(message, 'id');
      if (hasId && !isRequestId(message.id)) return;
      if (isRequestFrame(message)) {
        if (hasId) {
          if (serverRequests.size >= MAX_SERVER_REQUESTS) return;
          serverRequests.add(idKey(message.id));
        }
        if (message.method === 'notifications/tools/list_changed') {
          manifest.isStale = true;
          if (!isRecheckQueued && !manifest.isLocked) {
            isRecheckQueued = true;
            enqueue(async () => {
              isRecheckQueued = false;
              await manifestRefusal();
            });
          }
        }
        outGuard.write(`${text}\n`);
        return;
      }
      if (!hasId) return;
      const key = idKey(message.id);
      const isAnswer = !hasBadCode && message.jsonrpc === '2.0' && hasOnly(message, ['jsonrpc', 'id', 'result', 'error']) &&
        Object.hasOwn(message, 'result') !== Object.hasOwn(message, 'error');
      const own = ownRequests.get(message.id);
      if (own !== undefined) own(isAnswer ? message : null);
      else if (!isAnswer) failOpenRequests([key], 'The MCP server gave a malformed answer.');
      else if (clientRequests.has(key)) answerClient(clientRequests.get(key), message, text);
      // An answer to nothing that the client asked is dropped.
    }

    // Answers for a server that gave no answer, or none that can be used. Whether a call was carried out is not known then.
    function failOpenRequests(ids, reason) {
      for (const key of ids) {
        const request = clientRequests.get(key);
        if (request === undefined) continue;
        clientRequests.delete(key);
        recordOutcome(request, 'unknown');
        request.onAnswered?.();
        reply(rpcError(request.id, -32603, reason));
      }
      endWhenIdle();
    }

    // The same for every answer in a line that is refused as a whole, whether the client or the firewall is waiting for it.
    function refuseAnswers(ids, reason) {
      for (const id of ids) ownRequests.get(id)?.(null);
      failOpenRequests(ids.map(idKey), reason);
    }

    // Why nothing of a batch is passed on, or null. Each message of a batch is written again on its own, which would round a number
    // that is not exact.
    function batchProblem({ message: messages, inexact }) {
      if (messages.length > MAX_BATCH_SIZE) return `The MCP server sent a batch of more than ${MAX_BATCH_SIZE} messages.`;
      return inexact ? 'The MCP server sent a batch with a number that cannot be carried exactly.' : null;
    }

    function onServerLine(line) {
      const frame = readFrame(line);
      if (frame === null || frame.badId) {
        refuseAnswers(claimedIds(line), 'The MCP server gave an answer that is not strict JSON.');
        return;
      }
      const { text, message, badCodes } = frame;
      if (text === '') return;
      if (Array.isArray(message)) {
        const problem = batchProblem(frame);
        // Every answer in it counts, however far behind the limit it stands.
        if (problem !== null) refuseAnswers(answeredIds(message), problem);
        else for (const [index, item] of message.entries()) handleServerMessage(item, JSON.stringify(item), badCodes.has(index));
      } else handleServerMessage(message, text, badCodes.has(null));
      endWhenIdle();
    }

    // --- Start --------------------------------------------------------------------------------------------

    let detachInput = () => {};
    let serverGuard = null;
    stopProxy = stop;
    if (child === null || child.pid === undefined) {
      child?.on('error', () => {});
      child?.stdin?.on('error', () => {});
      child?.stdout?.on('error', () => {});
      child = null;
      say('The MCP server could not be started.');
      finish(1, 'spawn_failed');
      return;
    }
    hasStarted = true;
    process.on('exit', onProcessExit);
    serverGuard = createStreamGuard(child.stdin, {
      onClosed: () => {
        // A server that stops reading can answer nothing more.
        if (!isEnding) hasServerFailed = true;
        endServer(exitGraceMs);
      },
    });
    const isClosed = new Promise((settle) => {
      child.once('close', settle);
    });
    child.on('error', () => {});
    child.once('exit', async (code, signal) => {
      const wasEnded = isEnding;
      isEnding = true;
      // The server is gone. Whatever it started and left behind goes with it.
      const deadline = Date.now() + killGraceMs;
      if (signalServer('SIGTERM')) {
        while (signalServer(0) && Date.now() < deadline) await sleep(25);
        signalServer('SIGKILL');
      }
      // Everything that it wrote is read before the session ends.
      await within(isClosed, killGraceMs);
      if (wasEnded && !hasServerFailed) await finish(0, isStopping ? 'stopped' : 'client_closed');
      else await finish(code === 0 && signal === null && !hasServerFailed ? 0 : 1, 'server_exited');
    });
    readLines(child.stdout, {
      onLine: onServerLine,
      // Which request it answered cannot be known, so none is left waiting for it.
      onOversized: () => failOpenRequests([...clientRequests.keys()], `The MCP server sent a message above ${MAX_LINE_BYTES} bytes.`),
      onEnd: () => {},
    });
    detachInput = readLines(input, {
      onLine: onClientLine,
      onOversized: () => reply(rpcError(null, -32600, `Message exceeds ${MAX_LINE_BYTES} byte limit.`)),
      onEnd: () => {
        isInputClosed = true;
        endWhenIdle();
        later(answerGraceMs, () => endServer(exitGraceMs));
      },
    });
    if (isStopping || outGuard.closed) {
      isStopping = true;
      endServer(0);
    }
  }

  return Object.freeze({
    start() {
      started ??= new Promise(run);
      return started;
    },
    stop: () => stopProxy(),
    get rugPullDetected() {
      return manifest.isLocked;
    },
    // The tape so far, as the document that verifySessionTape takes.
    tape: () => tape.document(),
  });
}

// --- Command line -------------------------------------------------------------------------------------------

export const PROXY_USAGE = 'Usage: presencis-mcp proxy [--policy <policy.json>] [--tool-pins <pins.json>] [--write-pins <pins.json>] [--tape <session.ptape.json>] [--agent-id <id>] [--offline-policy] -- <cmd> [args...]';
const VALUE_FLAGS = new Map([
  ['--policy', 'policy'], ['--tool-pins', 'toolPins'], ['--write-pins', 'writePins'], ['--tape', 'tapePath'], ['--agent-id', 'agentId'],
]);
const SIGNAL_NUMBERS = Object.freeze({ SIGINT: 2, SIGTERM: 15, SIGHUP: 1 });

// Everything before -- belongs to the firewall, and everything behind it is the command. An option is never taken for the value of
// the one before it. Unknown text gets the usage line and is never quoted back.
function readProxyArguments(argv) {
  const split = argv.indexOf('--');
  const flags = split === -1 ? argv : argv.slice(0, split);
  const [command, ...args] = split === -1 ? [] : argv.slice(split + 1);
  const options = { offlinePolicy: false };
  const isValue = (text) => text !== undefined && text !== '' && !text.startsWith('-');
  for (let index = 0; index < flags.length; index += 1) {
    const name = VALUE_FLAGS.get(flags[index]);
    if (flags[index] === '--fail-open') throw new Error('There is no --fail-open. The firewall always fails closed.');
    if (flags[index] === '--offline-policy' && !options.offlinePolicy) options.offlinePolicy = true;
    else if (name !== undefined && options[name] === undefined && isValue(flags[index + 1])) {
      index += 1;
      options[name] = flags[index];
    } else throw new Error(PROXY_USAGE);
  }
  if (command === undefined || command === '') throw new Error(PROXY_USAGE);
  return { ...options, command, args };
}

function readJsonFile(file, label) {
  try {
    const real = realpathSync(file);
    return parseJsonStrict(readContained(path.dirname(real), real, MAX_CONFIG_BYTES).toString('utf8'));
  } catch (err) {
    throw new Error(err instanceof FileRefusal ? `${label}: ${err.message}` : `${label} cannot be read as strict JSON.`);
  }
}

// Runs the proxy command until the session ends. Resolves to the exit code: 0 after a clean end, 1 when the server could not be
// started or ended with an error, 2 for a usage error, and 128 plus the number of the signal that ended it.
export async function runMcpProxy(argv, { stdin = process.stdin, stdout = process.stdout, stderr = process.stderr, client = null } = {}) {
  let firewall;
  try {
    const { policy, toolPins, tapePath, writePins, agentId, ...options } = readProxyArguments(argv);
    const sessionId = `session-${randomUUID()}`;
    firewall = createMcpFirewallProxy({
      ...options,
      policy: policy === undefined ? {} : readJsonFile(policy, 'The policy'),
      toolPins: toolPins === undefined ? null : readJsonFile(toolPins, 'The tool pins'),
      writePins: writePins ?? null,
      // An MCP client starts the same command again for each session, and a tape is never written over.
      tapePath: tapePath?.replaceAll('{session}', sessionId) ?? null,
      agentId: agentId ?? null,
      sessionId,
      client,
      input: stdin,
      output: stdout,
      error: stderr,
    });
  } catch (err) {
    const guard = createStreamGuard(stderr);
    guard.write(`Error: ${err?.message || 'The firewall could not be started.'}\n`);
    await guard.drainAndDetach();
    return 2;
  }
  let received = null;
  const handlers = Object.keys(SIGNAL_NUMBERS).map((signal) => [signal, () => {
    received ??= signal;
    firewall.stop();
  }]);
  for (const [signal, handler] of handlers) process.on(signal, handler);
  try {
    const { exit_code: exitCode } = await firewall.start();
    return received === null ? exitCode : 128 + SIGNAL_NUMBERS[received];
  } finally {
    for (const [signal, handler] of handlers) process.off(signal, handler);
  }
}
