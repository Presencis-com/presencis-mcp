// One-command repository audit: a package inventory, declared cryptography, MCP server configurations, and model file headers.
//
// Everything is extracted on this machine. A source line, a model weight, an environment value, and a credential are never sent.
// Each check sends one small document to api.presencis.dev, and its dual-signed receipt is verified offline before it counts.
// With offline: true nothing is sent at all.
//
// Whatever could not be looked at is a gap in the coverage. An audit with a gap is incomplete and fails, whatever the rest says.

import { closeSync, lstatSync, mkdirSync, readdirSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import { MAX_STANDARD_BODY_BYTES, PresencisApiClient, deriveClientView, getClientAgentOptions } from './client.mjs';
import { cryptoAssets, declaredCryptography } from './crypto-names.mjs';
import { MANIFEST_NAMES, buildDeclaredBom, parseJsonWithComments, parseToml, readManifest } from './manifests.mjs';
import { MCP_CONFIG_NAMES, REDACTED_LOCAL, declaresServers, holdsCredential, readMcpConfig, strayCredentials } from './mcp-config.mjs';
import { FileRefusal, isInside, openContained, readContained, readExactly, resolveRoot, writeFileAtomic } from './safe-files.mjs';
import { DEFAULT_AUDIT_BINARIES, MAX_SHIELD_ACTIONS, codePointLength, readPolicy, shieldPolicy } from './shield-rules.mjs';
import { PACKAGE_VERSION, canonicalize, isCount, isPlainObject, parseJsonStrict, sha256Hex } from './verifier.mjs';

export const AUDIT_SCHEMA = 'presencis-repo-audit-v1';
export const MAX_AUDIT_FILES = 2000;
export const MAX_AUDIT_DIRECTORIES = 10_000;
export const MAX_FILE_READ_BYTES = 1024 * 1024;
export const MAX_MODEL_FILES = 8;
export const DEFAULT_SHELF_LIFE_YEARS = 10;
const MAX_SHELF_LIFE_YEARS = 100;
// All text that one audit searches for algorithm names.
const MAX_SEARCHED_BYTES = 128 * 1024 * 1024;
const MAX_LISTED_PATHS = 50;

const AUDIT_BOUNDARY = 'Reads package manifests, configuration files, declared algorithm names, MCP server entries, and the headers of .safetensors files. Findings reflect declared or extracted metadata. This is not an analysis of the source code, and nothing is executed. No source line, model weight, environment value, or credential is sent. What is sent, unless the audit runs offline: package names, each with its version or with the constraint as it is written, a local path or the address of a repository included, and the relative names of the manifests that declare them, or the BOM file as it stands; relative file names beside algorithm names; the arguments of MCP servers with every secret-looking one replaced, the hosts of remote servers, and the path of the audited directory; and the names, types, shapes, and offsets of tensors. .env files are never opened.';

const SKIPPED_DIRECTORIES = new Set([
  '.git', 'node_modules', '.venv', 'venv', '__pycache__', 'dist', 'build', 'target', '.next', '.wrangler', 'vendor',
]);
const byText = (left, right) => (left < right ? -1 : left > right ? 1 : 0);
// A path as it may be printed and submitted, without characters that a terminal or a log would act on.
const printable = (text) => text.replace(/[\p{Cc}\p{Cf}\p{Surrogate}]/gu, '?');

// --- Files --------------------------------------------------------------------------------------------------

// Every regular file below root, nearest first and then by name. A symbolic link is followed only to a regular file that is itself
// inside root. A linked directory is not entered, since a directory inside root is listed at its own place anyway.
function listFiles(root, maxFiles) {
  const files = [];
  const outside = [];
  const unreadable = [];
  const seen = { directories: 0, linked_directories: 0, special: 0 };
  let truncated = false;
  const add = (relative, file, size) => {
    if (files.length >= maxFiles) truncated = true;
    else files.push({ path: relative, base: path.basename(relative), file, size });
  };
  const followLink = (relative, link) => {
    let real;
    let target;
    try {
      real = realpathSync(link);
      target = lstatSync(real);
    } catch {
      // Nobody can say what a broken link was meant to lead to.
      unreadable.push(printable(relative));
      return;
    }
    if (!isInside(root, real)) outside.push(printable(relative));
    else if (target.isDirectory()) seen.linked_directories += 1;
    else if (target.isFile() && !path.relative(root, real).split(path.sep).some((name) => SKIPPED_DIRECTORIES.has(name))) {
      add(relative, real, target.size);
    }
  };
  const open = [{ directory: root, prefix: '' }];
  for (let next = 0; next < open.length && !truncated; next += 1) {
    const { directory, prefix } = open[next];
    let names;
    try {
      // The directory was a real one when it was listed. A link that has taken its place since is not entered.
      if (realpathSync(directory) !== directory) throw new FileRefusal('outside_root', 'The directory has been replaced.');
      names = readdirSync(directory).sort(byText);
    } catch {
      unreadable.push(prefix === '' ? '.' : printable(prefix));
      continue;
    }
    seen.directories += 1;
    for (const name of names) {
      const entry = path.join(directory, name);
      const relative = `${prefix}${name}`;
      let state;
      try {
        state = lstatSync(entry);
      } catch {
        unreadable.push(printable(relative));
        continue;
      }
      if (state.isSymbolicLink()) followLink(relative, entry);
      else if (state.isFile()) add(relative, entry, state.size);
      else if (!state.isDirectory()) seen.special += 1;
      else if (!SKIPPED_DIRECTORIES.has(name)) {
        if (open.length >= MAX_AUDIT_DIRECTORIES) truncated = true;
        else open.push({ directory: entry, prefix: `${relative}/` });
      }
      if (truncated) break;
    }
  }
  return { files, outside, unreadable, seen, truncated };
}

const decodeText = (bytes, keepMark = false) => new TextDecoder('utf-8', { fatal: true, ignoreBOM: keepMark }).decode(bytes);

// --- BOM ----------------------------------------------------------------------------------------------------

const BOM_NAMES = ['ai-bom.json', 'vsbom.json', 'bom.json', 'sbom.json'];
const bomRank = (base) => {
  const exact = BOM_NAMES.indexOf(base);
  if (exact !== -1) return exact;
  return base.endsWith('.cdx.json') ? BOM_NAMES.length : base.endsWith('.spdx.json') ? BOM_NAMES.length + 1 : -1;
};
const depthOf = (file) => file.path.split('/').length;

// The format of a BOM as the API recognises it, or null. The API checks the document itself.
function bomFormat(doc) {
  if (!isPlainObject(doc) || ['bomFormat', 'spdxVersion', 'schema'].filter((name) => Object.hasOwn(doc, name)).length !== 1) return null;
  if (doc.bomFormat === 'CycloneDX' && ['1.4', '1.5', '1.6'].includes(doc.specVersion)) return `CycloneDX ${doc.specVersion}`;
  if (['SPDX-2.2', 'SPDX-2.3'].includes(doc.spdxVersion)) return doc.spdxVersion;
  return typeof doc.schema === 'string' && /^presencis-[a-z0-9-]{1,64}$/u.test(doc.schema) ? doc.schema : null;
}

function extractBom({ root, files, find }) {
  const [existing] = files.filter((file) => bomRank(file.base) !== -1)
    .sort((left, right) => depthOf(left) - depthOf(right) || bomRank(left.base) - bomRank(right.base) || byText(left.path, right.path));
  if (existing !== undefined) {
    const check = { source: 'file', file: printable(existing.path) };
    if (existing.size > MAX_FILE_READ_BYTES) return { check: { ...check, status: 'not_assessed', reason: 'bom_too_large' } };
    let text;
    let format = null;
    try {
      // The exact bytes are submitted, a byte order mark included, because the receipt commits to them.
      text = decodeText(readContained(root, existing.file, MAX_FILE_READ_BYTES), true);
      const doc = parseJsonStrict(text);
      format = bomFormat(doc);
      if (format !== null && holdsCredential(doc)) {
        find('secret_in_payload', 'critical', { file: check.file, check: 'bom' });
        return { check: { ...check, status: 'failed', reason: 'secret_in_payload', blocking: true } };
      }
    } catch {
      format = null;
    }
    return format === null
      ? { check: { ...check, status: 'failed', reason: 'invalid_bom', blocking: true } }
      : { check: { ...check, status: 'extracted', format }, request: text };
  }

  const manifests = files.filter((file) => MANIFEST_NAMES.includes(file.base));
  if (manifests.length === 0) return { check: { status: 'skipped', reason: 'no_manifests_found' } };
  const packages = [];
  const read = [];
  let subject = null;
  // What a manifest declares and the package list cannot repeat. The constraint itself is never quoted, since it may be a credential.
  const reportRefused = (file, refused) => {
    for (const reason of new Set(refused.map((entry) => entry.reason))) {
      const names = refused.filter((entry) => entry.reason === reason).map((entry) => entry.name);
      const known = names.filter((name) => name !== null).map((name) => (holdsCredential(name) ? REDACTED_LOCAL : name));
      find('unsupported_constraint', reason === 'credential_in_constraint' ? 'high' : 'medium', {
        file, reason, count: names.length, packages: known.slice(0, MAX_LISTED_PATHS),
      });
    }
  };
  for (const manifest of manifests) {
    try {
      const declared = readManifest(manifest.base, decodeText(readContained(root, manifest.file, MAX_FILE_READ_BYTES)));
      subject ??= declared.subject;
      packages.push(...declared.packages.map((entry) => ({ ...entry, manifest: printable(manifest.path) })));
      read.push(printable(manifest.path));
      reportRefused(printable(manifest.path), declared.refused);
    } catch {
      find('unreadable_manifest', 'medium', { file: printable(manifest.path) });
    }
  }
  const check = { source: 'manifests', manifests: read };
  if (read.length === 0) return { check: { ...check, status: 'not_assessed', reason: 'manifests_unreadable' } };
  const name = subject !== null && /^@?[A-Za-z0-9][A-Za-z0-9._/ -]{0,126}$/u.test(subject) ? subject : 'repository';
  const { document, omitted } = buildDeclaredBom(name, packages);
  if (omitted > 0) find('components_omitted', 'medium', { count: omitted });
  if (holdsCredential(document)) {
    find('secret_in_payload', 'critical', { check: 'bom' });
    return { check: { ...check, status: 'failed', reason: 'secret_in_payload', blocking: true }, subject: 'repository' };
  }
  const summary = { format: 'CycloneDX 1.6', component_count: document.components.length, components_omitted: omitted };
  return { check: { ...check, status: 'extracted', ...summary }, request: document, subject: name };
}

// --- Declared cryptography ----------------------------------------------------------------------------------

const CONFIGURATION_EXTENSIONS = new Set([
  '.json', '.yaml', '.yml', '.toml', '.conf', '.cfg', '.cnf', '.ini', '.properties', '.xml', '.tf', '.hcl',
]);
const CODE_EXTENSIONS = new Set([
  '.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx', '.py', '.go', '.rs', '.java', '.kt', '.scala', '.rb', '.php', '.cs',
  '.c', '.h', '.cc', '.cpp', '.hpp', '.m', '.swift', '.sh', '.bash', '.ps1', '.sql',
]);
const CONFIGURATION_NAMES = new Set(['Dockerfile', 'Containerfile', 'Caddyfile', 'sshd_config', 'ssh_config']);
// These hold the digest of every package they lock, and a BOM names the algorithms of what it lists.
const LOCK_NAMES = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'composer.lock', 'Pipfile.lock', 'pnpm-lock.yaml']);
// Where a configuration declares MCP servers, whatever its file is called.
const MCP_BLOCK_RE = /mcpServers|mcp_servers|context_servers|["']mcp["']\s*:\s*\{|^\s*\[mcp[.\]]/mu;
// Whether a configuration declares MCP servers, or null when that cannot be told. A list that is only called servers can be something
// else, so the file is parsed to find out.
function declaresMcp(text, extension) {
  if (MCP_BLOCK_RE.test(text)) return true;
  if (!['.json', '.toml'].includes(extension) || !/\bservers\b/u.test(text)) return false;
  try {
    return declaresServers(extension === '.toml' ? parseToml(text) : parseJsonWithComments(text));
  } catch {
    return null;
  }
}
const isOwnOutput = (base) => /^presencis-audit[^/]*\.json$/u.test(base) || base.endsWith('.ptape.json');

function extractCryptography({ root, files, find, systemId, shelfLifeYears }) {
  const found = [];
  const unsearched = [];
  // The environment of an MCP server can name a host or an algorithm, and none of it may be sent. The text of a configuration that
  // declares servers is therefore not searched, under any name that leads to it. The servers are read by their own check.
  const mcpFiles = new Set(files.filter((file) => MCP_CONFIG_NAMES.includes(file.base)).map((file) => file.file));
  let passedOver = 0;
  let searched = 0;
  let bytes = 0;
  for (const file of files) {
    const extension = path.extname(file.base).toLowerCase();
    const isConfiguration = CONFIGURATION_EXTENSIONS.has(extension) || CONFIGURATION_NAMES.has(file.base);
    if (!isConfiguration && !CODE_EXTENSIONS.has(extension)) continue;
    if (/^\.env|\.env$/u.test(file.base) || LOCK_NAMES.has(file.base) || bomRank(file.base) !== -1 || isOwnOutput(file.base)) continue;
    if (mcpFiles.has(file.file)) {
      passedOver += 1;
      continue;
    }
    if (file.size > MAX_FILE_READ_BYTES || bytes + file.size > MAX_SEARCHED_BYTES) {
      unsearched.push(printable(file.path));
      continue;
    }
    let text;
    try {
      text = decodeText(readContained(root, file.file, MAX_FILE_READ_BYTES));
    } catch {
      text = null;
    }
    // Text with a zero byte in it is in an encoding that is not read here, or is no text at all.
    if (text === null || text.includes('\0')) {
      unsearched.push(printable(file.path));
      continue;
    }
    const isMcp = isConfiguration && declaresMcp(text, extension);
    if (isMcp === true) {
      passedOver += 1;
      continue;
    }
    if (isMcp === null) {
      unsearched.push(printable(file.path));
      continue;
    }
    bytes += file.size;
    searched += 1;
    // A host in a package manifest is that of a repository or a registry, not of what the package talks to.
    const declared = declaredCryptography(text, isConfiguration && !MANIFEST_NAMES.includes(file.base));
    if (declared.truncated) unsearched.push(printable(file.path));
    found.push(...declared.found.map((entry) => ({ file: printable(file.path), ...entry })));
  }
  if (unsearched.length > 0) {
    find('search_incomplete', 'medium', { check: 'pqc_cbom', count: unsearched.length, files: unsearched.slice(0, MAX_LISTED_PATHS) });
  }
  const check = { files_searched: searched, bytes_searched: bytes, mcp_configs_not_searched: passedOver };
  if (found.length === 0) return { check: { ...check, status: 'skipped', reason: 'no_declared_cryptography_found' } };
  for (const { file, algorithm, line } of found.filter((entry) => entry.status === 'deprecated').slice(0, MAX_LISTED_PATHS)) {
    find('deprecated_cryptography', 'medium', { file, line, algorithm });
  }
  const { assets, omitted } = cryptoAssets(found, shelfLifeYears);
  if (omitted > 0) find('crypto_assets_omitted', 'medium', { count: omitted });
  const request = { system_id: systemId, assets };
  const summary = {
    ...check,
    asset_count: assets.length,
    assets_omitted: omitted,
    assumptions: {
      shelf_life_years: shelfLifeYears,
      note: 'How long the data must stay secret is not declared in a repository, so one figure is assumed for every asset.',
    },
  };
  if (holdsCredential(request)) {
    find('secret_in_payload', 'critical', { check: 'pqc_cbom' });
    return { check: { ...summary, status: 'failed', reason: 'secret_in_payload', blocking: true } };
  }
  return { check: { ...summary, status: 'extracted' }, request };
}

// --- MCP servers --------------------------------------------------------------------------------------------

// The configuration files of the person who runs the audit. They are opened only when that is asked for.
const USER_CONFIGS = ['.mcp.json', '.cursor/mcp.json', '.codex/config.toml'];

function userConfigs(root, homeDirectory) {
  const home = resolveRoot(homeDirectory);
  return USER_CONFIGS.flatMap((name) => {
    let file;
    try {
      file = realpathSync(path.join(home, name));
    } catch (err) {
      if (['ENOENT', 'ENOTDIR'].includes(err?.code)) return [];
      // It is there and cannot be opened, which is reported when it is read.
      file = path.join(home, name);
    }
    // A project file is audited as such already.
    return isInside(root, file) ? [] : [{ label: `~/${name}`, file, root: home }];
  });
}

const UNRECOGNIZED_TRANSPORT = 'unrecognized_mcp_server_transport';

function extractServers({ root, files, find, scanUserMcp, homeDirectory, policy }) {
  const configs = [
    ...files.filter((file) => MCP_CONFIG_NAMES.includes(file.base)).map((file) => ({ label: printable(file.path), file: file.file, root })),
    ...(scanUserMcp ? userConfigs(root, homeDirectory) : []),
  ];
  const servers = [];
  const secrets = [];
  let unreadable = 0;
  const refuse = (file, server = null) => {
    unreadable += 1;
    find('unreadable_mcp_config', 'high', { file, server }, true);
  };
  for (const config of configs) {
    let text;
    try {
      text = decodeText(readContained(config.root, config.file, MAX_FILE_READ_BYTES));
    } catch {
      refuse(config.label);
      continue;
    }
    const reported = [];
    const seenDigests = new Set();
    try {
      const doc = config.label.endsWith('.toml') ? { mcp_servers: parseToml(text).mcp_servers ?? {} } : parseJsonWithComments(text);
      const result = readMcpConfig(doc, config.label, root, seenDigests);
      servers.push(...result.servers);
      reported.push(...result.secrets);
      for (const server of result.unreadable) refuse(config.label, server);
    } catch {
      refuse(config.label);
    }
    secrets.push(...reported, ...strayCredentials(text, config.label, reported, seenDigests));
  }
  for (const secret of secrets) find('hardcoded_secret', 'critical', secret, true);
  const unresolved = servers.filter((server) => server.unresolved > 0);
  for (const { file, server } of unresolved) find('unresolved_mcp_address', 'medium', { file, server });
  // An entry with neither a command nor an address, or with a blank one, starts something that is not known here, so it was not judged.
  const unrecognized = servers.filter((server) => !server.hasTransport);
  for (const { file, server } of unrecognized) find('not_assessed', 'medium', { check: 'agent_shield', file, server, reason: UNRECOGNIZED_TRANSPORT });

  const summary = {
    config_files: configs.map((config) => config.label),
    user_configs_scanned: scanUserMcp,
    server_count: servers.length,
    secret_count: secrets.length,
  };
  // The same action declared in two places is judged once.
  const unique = new Map();
  for (const { file, server, actions } of servers) {
    for (const action of actions) {
      const key = canonicalize(action);
      if (!unique.has(key)) unique.set(key, { action, declared_by: [] });
      unique.get(key).declared_by.push({ file, server });
    }
  }
  if (unique.size === 0) {
    if (unreadable > 0) return { check: { ...summary, status: 'failed', reason: 'unreadable_mcp_config', blocking: true } };
    if (unresolved.length > 0) return { check: { ...summary, status: 'not_assessed', reason: 'unresolved_mcp_address' } };
    if (unrecognized.length > 0) return { check: { ...summary, status: 'not_assessed', reason: UNRECOGNIZED_TRANSPORT } };
    return { check: { ...summary, status: 'skipped', reason: 'no_mcp_servers_found' } };
  }
  if (unique.size > MAX_SHIELD_ACTIONS) return { check: { ...summary, status: 'failed', reason: 'too_many_actions', blocking: true } };
  const numbered = [...unique.values()].map((entry, index) => ({ ...entry, action_id: `mcp-${String(index + 1).padStart(4, '0')}` }));
  const actions = numbered.map(({ action_id, action, declared_by }) => ({ action_id, kind: action.kind, declared_by }));
  let limits;
  try {
    limits = shieldPolicy(policy, root);
  } catch {
    return { check: { ...summary, actions, status: 'not_assessed', reason: 'workspace_root_unsupported' } };
  }
  const proposed = numbered.map(({ action_id, action }) => ({ action_id, ...action }));
  const request = {
    session_id: `repo-audit-${sha256Hex(canonicalize(proposed)).slice(0, 16)}`,
    policy: limits,
    proposed_actions: proposed,
  };
  if (holdsCredential(request)) {
    find('secret_in_payload', 'critical', { check: 'agent_shield' });
    return { check: { ...summary, actions, status: 'failed', reason: 'secret_in_payload', blocking: true } };
  }
  return { check: { ...summary, actions, status: 'extracted' }, request };
}

// --- Model headers ------------------------------------------------------------------------------------------

const DTYPES = new Set([
  'BOOL', 'U8', 'I8', 'F8_E5M2', 'F8_E4M3', 'I16', 'U16', 'F16', 'BF16', 'I32', 'U32', 'F32', 'I64', 'U64', 'F64',
]);
const HEADER_LENGTH_BYTES = 8;
const MAX_TENSORS = 512;
const MAX_TENSOR_NAME_CHARS = 256;
const MAX_DIMENSIONS = 8;
const MAX_MODEL_BYTES = 1_000_000_000_000;
const METADATA_NAME = '__metadata__';
const MAX_METADATA_ENTRIES = 256;
const MAX_METADATA_TEXT_CHARS = 16_384;

const malformed = (reason) => new FileRefusal(reason, 'The model header is malformed.');

function readModelBytes(fd, offset, length) {
  try {
    return readExactly(fd, offset, length);
  } catch (err) {
    throw err instanceof FileRefusal ? err : new FileRefusal('model_read_error', 'The model file cannot be read.');
  }
}

// The metadata block is free text from whoever wrote the file, so it is neither sent nor reported. The API would refuse a header
// whose block breaks one of these rules, and never sees the block, so they are applied here.
function checkMetadata(metadata) {
  if (!isPlainObject(metadata) || !Object.values(metadata).every((text) => typeof text === 'string')) throw malformed('invalid_metadata');
  const texts = Object.values(metadata);
  if (texts.length > MAX_METADATA_ENTRIES || texts.some((text) => codePointLength(text) > MAX_METADATA_TEXT_CHARS)) throw malformed('metadata_too_large');
}

// The tensor index of an open .safetensors file. Two reads are made: the eight bytes that give the length of the header, and the
// header itself. Nothing behind the header is touched. Throws when the header is malformed. limit names a header that is well
// formed and larger than the API screens. A read that fails says nothing about the header, and is refused as model_read_error.
export function readSafetensorsHeader(fd, size) {
  if (size < HEADER_LENGTH_BYTES) throw malformed('invalid_header_length');
  const declared = readModelBytes(fd, 0, HEADER_LENGTH_BYTES).readBigUInt64LE(0);
  if (declared === 0n || declared + BigInt(HEADER_LENGTH_BYTES) > BigInt(size)) throw malformed('invalid_header_length');
  if (declared > BigInt(MAX_FILE_READ_BYTES)) return { limit: 'header_too_large' };
  const headerBytes = Number(declared);
  const bytes = readModelBytes(fd, HEADER_LENGTH_BYTES, headerBytes);
  let header;
  try {
    header = parseJsonStrict(decodeText(bytes, true), { exactIntArrays: new Set(['shape', 'data_offsets']) });
  } catch {
    throw malformed('invalid_header_json');
  }
  if (!isPlainObject(header)) throw malformed('invalid_header_json');
  if (Object.hasOwn(header, METADATA_NAME)) checkMetadata(header[METADATA_NAME]);
  const entries = Object.entries(header).filter(([name]) => name !== METADATA_NAME);
  const isTensor = (tensor) => isPlainObject(tensor) && typeof tensor.dtype === 'string' && Array.isArray(tensor.shape) && tensor.shape.every(isCount) &&
    Array.isArray(tensor.data_offsets) && tensor.data_offsets.length === 2 && tensor.data_offsets.every(isCount);
  if (!entries.every(([, tensor]) => isTensor(tensor))) throw malformed('invalid_tensor_entry');
  if (entries.length === 0) return { limit: 'no_tensors' };
  if (entries.length > MAX_TENSORS || size > MAX_MODEL_BYTES) return { limit: 'too_many_tensors_or_bytes' };
  if (entries.some(([name, tensor]) => name === '' || [...name].length > MAX_TENSOR_NAME_CHARS || /[\u0000-\u001f\u007f]/u.test(name) ||
      tensor.shape.length > MAX_DIMENSIONS || !DTYPES.has(tensor.dtype))) return { limit: 'unsupported_tensor_entry' };
  const payloadBytes = size - HEADER_LENGTH_BYTES - headerBytes;
  return {
    limit: null,
    headerBytes,
    outOfBounds: entries.filter(([, { data_offsets: [start, end] }]) => start > end || end > payloadBytes).length,
    tensors: Object.fromEntries(entries.map(([name, { dtype, shape, data_offsets }]) => [name, { dtype, shape, data_offsets }])),
  };
}

// Why a model file could not be read at all, or null when it was read and what stands in it is wrong.
const unreadableReason = (err) => (!(err instanceof FileRefusal) ? 'unreadable_file'
  : ['outside_root', 'file_truncated', 'model_read_error'].includes(err.code) ? err.code : null);

function extractModels({ root, files, unreadable, find }) {
  const isModel = (name) => name.toLowerCase().endsWith('.safetensors');
  const models = files.filter((file) => isModel(file.base));
  // A model that cannot be read blocks, like a malformed one, and is a gap in the coverage as well.
  const fail = (file, reason) => {
    find('not_assessed', 'high', { check: 'model_admission', file, reason });
    return { file, status: 'failed', reason, blocking: true };
  };
  // These could not even be examined when the directory was listed. The name of a directory ends in a slash.
  const lost = unreadable.filter(isModel);
  if (models.length + lost.length === 0) return { check: { status: 'skipped', reason: 'no_model_files_found' }, requests: [] };
  const omitted = Math.max(0, models.length - MAX_MODEL_FILES);
  if (omitted > 0) find('model_files_omitted', 'medium', { count: omitted });
  const requests = [];
  const artifacts = models.slice(0, MAX_MODEL_FILES).map((model, index) => {
    const file = printable(model.path);
    try {
      const { fd, size } = openContained(root, model.file);
      let header;
      try {
        header = readSafetensorsHeader(fd, size);
      } finally {
        closeSync(fd);
      }
      if (header.limit !== null) return { file, status: 'not_assessed', reason: header.limit };
      if (header.outOfBounds > 0) find('tensor_offset_out_of_bounds', 'high', { file, count: header.outOfBounds }, true);
      const slug = model.base.replace(/[^A-Za-z0-9._-]+/gu, '_').slice(0, 100);
      const request = {
        artifact_id: `model-${slug}-${sha256Hex(model.path).slice(0, 8)}`,
        format: 'safetensors',
        declared_file_bytes: size,
        header_bytes: header.headerBytes,
        safetensors_header: header.tensors,
      };
      const artifact = { file, tensor_count: Object.keys(header.tensors).length, header_bytes: header.headerBytes, declared_file_bytes: size };
      // The names are the only free text in it. A tensor called cls_token is no credential, so none of them says anything of its value.
      if (holdsCredential([request.artifact_id, ...Object.keys(header.tensors)])) {
        find('secret_in_payload', 'critical', { file, check: 'model_admission' });
        return { ...artifact, status: 'failed', reason: 'secret_in_payload', blocking: true };
      }
      requests.push({ index, request });
      return { ...artifact, status: 'extracted' };
    } catch (err) {
      const reason = unreadableReason(err);
      return reason === null ? { file, status: 'failed', reason: err.code, blocking: true } : fail(file, reason);
    }
  });
  artifacts.push(...lost.map((file) => fail(file, 'unreadable_file')));
  return { check: { artifacts, files_omitted: omitted, ...summarizeArtifacts(artifacts) }, requests };
}

// The state of several artifacts as one: the worst of them.
function summarizeArtifacts(artifacts) {
  const status = ['failed', 'not_assessed', 'extracted', 'verified'].find((state) => artifacts.some((artifact) => artifact.status === state));
  return { status, ...(artifacts.some((artifact) => artifact.blocking) ? { blocking: true } : {}) };
}

// --- The audit ----------------------------------------------------------------------------------------------

function wholeNumber(value, least, most, name) {
  if (!Number.isSafeInteger(value) || value < least || value > most) throw new Error(`${name} must be a whole number from ${least} to ${most}.`);
  return value;
}

// Everything that can be learned without the network: { root, inventory, checks, requests, local_findings }. requests holds the
// documents that runRepoAudit submits. It is synchronous and reads nothing outside rootDir unless scanUserMcp is true.
export function extractRepoAudit(rootDir, {
  maxFiles = MAX_AUDIT_FILES, scanUserMcp = false, homeDirectory = homedir(), policy = {}, shelfLifeYears = DEFAULT_SHELF_LIFE_YEARS,
} = {}) {
  wholeNumber(maxFiles, 1, MAX_AUDIT_FILES, 'max-files');
  wholeNumber(shelfLifeYears, 0, MAX_SHELF_LIFE_YEARS, 'shelf-life-years');
  const limits = readPolicy(policy, { binaries: DEFAULT_AUDIT_BINARIES });
  const root = resolveRoot(rootDir);
  const { files, outside, unreadable, seen, truncated } = listFiles(root, maxFiles);
  const findings = [];
  const find = (code, severity, detail = {}, blocking = severity === 'critical') => findings.push({ code, severity, blocking, ...detail });
  const inventory = {
    files_seen: files.length,
    file_limit_reached: truncated,
    symlinks_outside_root: outside.length,
    ...seen,
    unreadable: unreadable.length,
    unreadable_paths: unreadable.slice(0, MAX_LISTED_PATHS),
  };
  if (seen.directories === 0) {
    // The directory itself could not be listed, so nothing is known about what is in it.
    find('unreadable_root', 'critical');
    const check = () => ({ status: 'not_assessed', reason: 'unreadable_root' });
    return {
      root,
      inventory,
      checks: { bom: check(), pqc_cbom: check(), agent_shield: check(), model_admission: check() },
      requests: { bom: null, pqc_cbom: null, agent_shield: null, model_admission: [] },
      local_findings: findings,
    };
  }
  if (unreadable.length > 0) find('unreadable_entries', 'medium', { count: unreadable.length, files: inventory.unreadable_paths });
  if (truncated) find('file_limit_reached', 'medium', { limit: maxFiles });
  for (const file of outside.slice(0, MAX_LISTED_PATHS)) find('symlink_outside_root', 'low', { file });

  const context = { root, files, unreadable, find };
  const bom = extractBom(context);
  const systemId = (bom.subject ?? 'repository').replace(/^@/u, '').replace(/[^A-Za-z0-9._:-]+/gu, '.').slice(0, 128);
  const pqc = extractCryptography({ ...context, systemId, shelfLifeYears });
  const shield = extractServers({ ...context, scanUserMcp, homeDirectory, policy: limits });
  const models = extractModels(context);
  return {
    root,
    inventory,
    checks: { bom: bom.check, pqc_cbom: pqc.check, agent_shield: shield.check, model_admission: models.check },
    requests: { bom: bom.request ?? null, pqc_cbom: pqc.request ?? null, agent_shield: shield.request ?? null, model_admission: models.requests },
    local_findings: findings,
  };
}

// The API adds this to the receipt of every package inventory, whatever is in it. It says what the review covers and reports nothing
// about the document. Only this exact text is set apart, so a new wording counts as a warning until it is known here.
export const INVENTORY_NOTICE = 'Inventory-only review. CRA B1–B4 checks identify document gaps. Legal conformity and runtime behaviour require separate review.';
export const EXPIRED_WARNING = 'The declaration has expired.';

// A BOM receipt has no verdict of its own. A document that is not valid gets no receipt at all. A package inventory gets a list of
// findings. Any other declaration has been held to its schema and gets an empty list, and what is wrong with it, an expiry
// included, stands in warnings only. So an empty list says nothing by itself, and a warning is never passed over.
export function assessBom({ warnings, findings }, isInventory) {
  if (!Array.isArray(warnings) || !warnings.every((text) => typeof text === 'string') ||
      !Array.isArray(findings) || isInventory !== (findings.length > 0)) {
    return { verdict: 'unrecognized_receipt' };
  }
  const notices = warnings.filter((text) => isInventory && text === INVENTORY_NOTICE);
  const open = warnings.filter((text) => !notices.includes(text));
  const verdict = () => {
    if (open.includes(EXPIRED_WARNING)) return 'expired';
    if (open.length > 0) return 'needs_attention';
    if (!isInventory) return 'declaration_accepted';
    return findings.every((entry) => entry?.state === 'present') ? 'complete' : 'gaps_found';
  };
  return { verdict: verdict(), warnings: open, notices };
}
const signedVerdict = ({ verdict }) => ({ verdict });
// The verdicts of a check that end the audit with exit code 1.
const BLOCKING_VERDICTS = new Set(['expired', 'unrecognized_receipt', 'critical_action_required', 'deny', 'redact_required', 'reject']);
const CLEAR_VERDICTS = new Set(['complete', 'declaration_accepted', 'pqc_ready', 'allow', 'admit']);

// The local findings that say that something was not looked at.
const GAP_CODES = new Set([
  'unreadable_root', 'unreadable_entries', 'file_limit_reached', 'unreadable_manifest', 'components_omitted', 'search_incomplete',
  'crypto_assets_omitted', 'unreadable_mcp_config', 'unresolved_mcp_address', 'model_files_omitted', 'unsupported_constraint', 'not_assessed',
]);

// Everything that was not assessed: a part of the directory, or a check or one of its files. A check that was submitted and came
// back without an acceptable receipt was not assessed either, and it blocks as well.
function coverageGaps(checks, findings) {
  const parts = Object.entries(checks).flatMap(([check, { artifacts, ...whole }]) => (artifacts ?? [whole]).map((part) => ({ check, part })));
  return [
    ...findings.filter(({ code }) => GAP_CODES.has(code)).map(({ severity: _severity, blocking: _blocking, ...gap }) => gap),
    ...parts.filter(({ part }) => part.status === 'not_assessed' || (part.status === 'failed' && part.response !== undefined))
      .map(({ check, part }) => ({ code: 'not_assessed', check, ...(part.file === undefined ? {} : { file: part.file }), reason: part.reason })),
  ];
}

function overallVerdict(offline, isComplete, checks, findings) {
  const parts = Object.values(checks).flatMap((check) => [check, ...(check.artifacts ?? [])]);
  if (parts.some((part) => part.blocking) || findings.some((finding) => finding.blocking)) return 'blocked';
  if (!isComplete) return 'incomplete';
  if (findings.some((finding) => finding.severity !== 'low')) return 'action_required';
  if (offline) return 'local_only';
  // The summary of several model files has a status and no verdict of its own.
  const isClear = parts.every(({ status, verdict }) => status === 'skipped' ||
    (status === 'verified' && (verdict === undefined || CLEAR_VERDICTS.has(verdict))));
  return isClear ? 'ready' : 'action_required';
}

// Runs the audit. ok is false when something blocks: a credential in an MCP configuration, a file that cannot be judged, a
// receipt that does not verify, an expired declaration, or another blocking verdict. It is false as well when anything was not
// assessed. The bundle holds every response as the API gave it, so each receipt can be checked again with verify-receipt.
export async function runRepoAudit(rootDir, { offline = false, client = null, ci = false, ...options } = {}) {
  const { requests, checks, inventory, local_findings: findings } = extractRepoAudit(rootDir, options);
  const transport = { requests: 0, responses: 0 };
  const observer = {
    onRequest() {
      transport.requests += 1;
    },
    onResponse() {
      transport.responses += 1;
    },
  };
  let api = null;
  if (!offline) {
    const auditClient = client ?? new PresencisApiClient();
    api = getClientAgentOptions(auditClient) !== undefined
      ? deriveClientView(auditClient, { observer })
      : auditClient.observedBy(observer);
  }
  const submit = async (check, method, payload, shown, assess) => {
    const text = typeof payload === 'string' ? payload : canonicalize(payload);
    const prepared = { ...check, ...(shown === null ? { request_sha256: sha256Hex(text) } : { request: shown }) };
    if (Buffer.byteLength(text, 'utf8') > MAX_STANDARD_BODY_BYTES) return { ...prepared, status: 'not_assessed', reason: 'request_too_large' };
    if (offline) return prepared;
    let response;
    try {
      response = await api[method](payload);
    } catch (err) {
      response = { ok: false, code: 'request_failed', error: err?.message || 'The request could not be made.' };
    }
    if (response?.ok !== true || !isPlainObject(response.receipt)) {
      return { ...prepared, status: 'failed', reason: response?.code ?? 'api_refused', blocking: true, response };
    }
    const assessed = assess(response.receipt);
    return {
      ...prepared,
      status: 'verified',
      ...assessed,
      ...(BLOCKING_VERDICTS.has(assessed.verdict) ? { blocking: true } : {}),
      receipt_sha256: response.receipt.receipt_sha256,
      response,
    };
  };

  if (requests.bom !== null) {
    // A BOM file is named and not repeated. One that was put together here is shown in full, since it exists nowhere else.
    const isInventory = /^(?:CycloneDX |SPDX-)/u.test(checks.bom.format);
    checks.bom = await submit(checks.bom, 'verifyBom', requests.bom, typeof requests.bom === 'string' ? null : requests.bom,
      (receipt) => assessBom(receipt, isInventory));
  }
  if (requests.pqc_cbom !== null) checks.pqc_cbom = await submit(checks.pqc_cbom, 'auditPqcCbom', requests.pqc_cbom, requests.pqc_cbom, signedVerdict);
  if (requests.agent_shield !== null) {
    checks.agent_shield = await submit(checks.agent_shield, 'checkAgentShield', requests.agent_shield, requests.agent_shield, signedVerdict);
  }
  for (const { index, request } of requests.model_admission) {
    const { artifacts } = checks.model_admission;
    artifacts[index] = await submit(artifacts[index], 'screenModelAdmission', request, request, signedVerdict);
    Object.assign(checks.model_admission, summarizeArtifacts(artifacts));
  }

  const gaps = coverageGaps(checks, findings);
  const verdict = overallVerdict(offline, gaps.length === 0, checks, findings);
  return {
    ok: verdict !== 'blocked' && verdict !== 'incomplete',
    schema: AUDIT_SCHEMA,
    package_version: PACKAGE_VERSION,
    mode: offline ? 'offline' : 'online',
    // True as soon as one request was handed to the transport. One that was never answered may have left the machine all the same.
    network_egress: transport.requests > 0,
    api_calls_attempted: transport.requests,
    api_responses_received: transport.responses,
    verdict,
    complete: gaps.length === 0,
    coverage_gaps: gaps,
    inventory,
    checks,
    local_findings: findings,
    ...(ci ? { ci_workflow: buildCiWorkflow(checks.bom) } : {}),
    honesty_boundary: AUDIT_BOUNDARY,
  };
}

// --- Continuous integration ---------------------------------------------------------------------------------

export const CI_WORKFLOW_PATH = '.github/workflows/presencis-verify.yml';

// A GitHub Actions workflow that repeats the audit offline and checks the BOM with the public Action.
export function buildCiWorkflow(bomCheck) {
  // A path goes into the workflow only when it has no character that YAML or an expression would act on.
  const tracked = bomCheck?.source === 'file' && /^[A-Za-z0-9._/-]+$/u.test(bomCheck.file) ? bomCheck.file : null;
  const isDeclared = bomCheck?.source === 'manifests' && isPlainObject(bomCheck.request);
  const bomPath = tracked ?? (isDeclared ? 'presencis-declared.cdx.json' : 'ai-bom.json');
  return `${[
    `# Written by @presencis/mcp ${PACKAGE_VERSION}. It needs no API key and sends nothing to api.presencis.dev.`,
    '# Pin each action to a commit that you have reviewed before you rely on this workflow.',
    ...(tracked === null && !isDeclared ? ['# Add ai-bom.json to the repository, or change the path below, before you enable it.'] : []),
    'name: presencis-verify',
    'on:',
    '  push:',
    '  pull_request:',
    'permissions:',
    '  contents: read',
    'jobs:',
    '  verify:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - uses: actions/setup-node@v4',
    '        with:',
    '          node-version: 22',
    '      - name: Audit repository metadata offline',
    `        run: npx -y @presencis/mcp@${PACKAGE_VERSION} audit . --offline --format text --out presencis-audit.json`,
    ...(isDeclared ? [
      '      - name: Take the declared package list from the audit',
      `        run: jq -e '.checks.bom.request' presencis-audit.json > ${bomPath}`,
    ] : []),
    '      - name: Check the BOM offline',
    '        uses: Presencis-com/verify-action@v1',
    '        with:',
    '          mode: bom',
    `          path: ${bomPath}`,
  ].join('\n')}\n`;
}

// Refuses, before any work is done, to write a workflow through a link or over a file that is already there.
export function assertCiTarget(root, { force = false } = {}) {
  let place = root;
  for (const name of CI_WORKFLOW_PATH.split('/')) {
    place = path.join(place, name);
    let state;
    try {
      state = lstatSync(place);
    } catch (err) {
      if (err?.code === 'ENOENT') return;
      throw new FileRefusal('invalid_output', `${CI_WORKFLOW_PATH} cannot be examined.`);
    }
    const isLast = name.endsWith('.yml');
    if (isLast ? !state.isFile() : !state.isDirectory()) {
      throw new FileRefusal('invalid_output', `${CI_WORKFLOW_PATH} leads through a symbolic link or something that is not a plain file, so it is not written.`);
    }
    if (isLast && !force) throw new FileRefusal('output_exists', `${CI_WORKFLOW_PATH} already exists. Pass --force to replace it.`);
  }
}

export function writeCiWorkflow(rootDir, text, { force = false } = {}) {
  const root = resolveRoot(rootDir);
  let directory = root;
  for (const name of CI_WORKFLOW_PATH.split('/').slice(0, -1)) {
    directory = path.join(directory, name);
    try {
      mkdirSync(directory);
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err;
    }
  }
  // After the directories exist, so a link among them is refused here as well.
  assertCiTarget(root, { force });
  return writeFileAtomic(path.join(root, CI_WORKFLOW_PATH), text, { exclusive: !force, mode: 0o644 });
}

// --- Text report --------------------------------------------------------------------------------------------

const CHECK_TITLES = Object.freeze({
  bom: 'Packages (BOM)', pqc_cbom: 'Cryptography (CBOM)', agent_shield: 'MCP servers', model_admission: 'Model headers',
});
const VERDICT_TEXT = Object.freeze({
  ready: 'READY',
  action_required: 'ACTION REQUIRED',
  incomplete: 'INCOMPLETE COVERAGE (NOT ALL ITEMS ASSESSED)',
  blocked: 'BLOCKED',
  local_only: 'LOCAL CHECKS PASSED (nothing was signed)',
});

function reportLine(title, part) {
  const state = part.status === 'verified' ? `${part.verdict} (receipt verified offline)`
    : part.reason === undefined ? part.status : `${part.status}: ${part.reason}`;
  return `  ${part.blocking ? 'x' : part.status === 'skipped' ? '-' : '*'} ${title.padEnd(20)} ${state}`;
}

const shownDetail = (detail) => Object.entries(detail).filter(([, value]) => value !== null).map(([name, value]) => `${name}=${value}`).join(' ');

export function formatAuditText(bundle) {
  const lines = [
    `Presencis repository audit — ${VERDICT_TEXT[bundle.verdict]}`,
    `  mode: ${bundle.mode}, files seen: ${bundle.inventory.files_seen}, unreadable: ${bundle.inventory.unreadable}`,
    `  coverage: ${bundle.complete ? 'complete' : 'INCOMPLETE. What is listed under "Not assessed" was not checked, and is no pass'}`,
    `  API calls attempted: ${bundle.api_calls_attempted}, responses received: ${bundle.api_responses_received}`,
    '',
    'Checks',
  ];
  const receipts = [];
  for (const [name, check] of Object.entries(bundle.checks)) {
    const parts = check.artifacts === undefined ? [[CHECK_TITLES[name], check]]
      : check.artifacts.map((artifact) => [`Model ${artifact.file}`, artifact]);
    for (const [title, part] of parts) {
      lines.push(reportLine(title, part), ...(part.warnings ?? []).map((warning) => `      warning: ${warning}`));
      if (part.receipt_sha256 !== undefined) receipts.push(`  ${part.receipt_sha256}  ${title}`);
    }
  }
  if (!bundle.complete) {
    lines.push('', `Not assessed (${bundle.coverage_gaps.length})`);
    for (const { code, ...detail } of bundle.coverage_gaps) lines.push(`  x ${code} ${shownDetail(detail)}`.trimEnd());
  }
  lines.push('', `Local findings (${bundle.local_findings.length})`);
  for (const { code, severity, blocking, ...detail } of bundle.local_findings) {
    lines.push(`  ${blocking ? 'x' : '*'} [${severity}] ${code} ${shownDetail(detail)}`.trimEnd());
  }
  if (receipts.length > 0) lines.push('', 'Receipts (SHA-256, Ed25519 + ML-DSA-65 verified offline)', ...receipts);
  if (bundle.ci_workflow !== undefined) lines.push('', `Workflow for ${CI_WORKFLOW_PATH}`, '', bundle.ci_workflow.trimEnd());
  lines.push('', bundle.honesty_boundary);
  // Names from the repository were cleaned when they were read. This holds for whatever the API answered as well.
  return `${lines.join('\n').split('\n').map(printable).join('\n')}\n`;
}
