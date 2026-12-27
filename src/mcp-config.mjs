// Reads the MCP servers that a client configuration declares, and finds the credentials written into it.
// Everything about a credential happens here, on this machine. What leaves this file for the API is a list of arguments with each
// secret-looking one replaced whole, and the scheme and host of an address. Environment values never leave it at all.

import {
  MAX_ARGV, MAX_ARG_CHARS, MAX_URL_CHARS, codePointLength, isCredentialMember, isCredentialName, secretSpans, withoutInvisible,
} from './shield-rules.mjs';
import { isPlainObject, sha256Hex } from './verifier.mjs';

// Stands in for a whole argument. Angle brackets would read as shell syntax to the API, so the marker has none, and a digest is
// reported in the finding only.
export const REDACTED_LOCAL = '[REDACTED_LOCAL]';

// --- Credential shapes --------------------------------------------------------------------------------------

// Shapes beyond those that the agent-shield API publishes.
const PROVIDER_PATTERNS = Object.freeze([
  ['provider_api_key', /(?<![A-Za-z0-9])(?:sk|pk|rk)[-_](?=[A-Za-z_-]{0,64}[0-9])[A-Za-z0-9_-]{16,}/gu],
  ['provider_api_key', /(?<![A-Za-z0-9])(?:xox[abeoprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{30,}|npm_[A-Za-z0-9]{30,}|hf_[A-Za-z0-9]{20,})/gu],
  ['source_host_token', /(?<![A-Za-z0-9])(?:github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,})/gu],
  ['basic_credentials', /(?<![A-Za-z0-9])Basic[ \t]+([A-Za-z0-9+/]{8,}={0,2})/giu],
  ['url_credentials', /(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*:\/\/[^\s/?#:@]*:([^\s/?#@]+)@/gu],
]);
// A reference that a client resolves when it starts the server. A default value inside one, as in ${NAME:-value}, is a literal.
const REFERENCE = '\\$\\{(?:(?:env|input):)?[A-Za-z_][A-Za-z0-9_.-]*\\}|\\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\\{\\{[^{}]*\\}\\}';
const STAND_IN_RE = new RegExp(`^(?:(?:Bearer|Basic|token)[ \\t]+)?(?:${REFERENCE}|<[^<>]*>|\\*{3,}|\\[REDACTED[^\\]]*\\])$`, 'iu');
// Text that a person was meant to replace. It excuses a value that is suspicious only for its name or its prefix.
const PLACEHOLDER_RE = /your[-_ ]?|change[-_ ]?me|replace[-_ ]?(?:me|with|this)|placeholder|insert[-_ ]|example|\bsample\b|optional$|_here\b|\.\.\.|…|x{4,}/iu;
// A run that no issued key contains. It excuses even an exact shape.
const FILLED_IN_RE = /x{8,}|0{12,}|\*{4,}|\.\.\.|…/iu;
const NOT_SECRET_RE = /^(?:true|false|yes|no|on|off|null|none|undefined)$/iu;
const KEY_FILE_RE = /^(?:~|\.{1,2})?\/[^\r\n]*\.(?:json|pem|key|crt|cer|txt|p12|pfx|toml|ya?ml)$/iu;
const WEAK_CATEGORIES = new Set(['provider_api_key', 'credential_assignment', 'basic_credentials', 'url_credentials']);

const withoutRepeats = (found) => found.filter((entry, index) => found.findIndex((other) => other.value === entry.value) === index);

// The credentials in one value: { category, value } for each. name is that of the variable, header, option, or member that
// holds the value, or an empty string. Under the name of a credential a single character is one as well.
export function credentialsIn(name, value) {
  const found = [
    ...secretSpans(value).map(({ start, end, category }) => ({ category, value: value.slice(start, end) })),
    ...PROVIDER_PATTERNS.flatMap(([category, pattern]) => [...value.matchAll(pattern)].map((match) => ({ category, value: match[1] ?? match[0] }))),
  ].filter(({ category, value: text }) => !FILLED_IN_RE.test(text) && !STAND_IN_RE.test(text) && !(WEAK_CATEGORIES.has(category) && PLACEHOLDER_RE.test(text)));
  const text = value.trim();
  if (found.length === 0 && isCredentialName(name) && text !== '' && !STAND_IN_RE.test(text) && !NOT_SECRET_RE.test(text) &&
      !PLACEHOLDER_RE.test(text) && !KEY_FILE_RE.test(text)) {
    found.push({ category: 'credential_assignment', value: text });
  }
  return withoutRepeats(found);
}

const decoded = (text) => {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
};

// The name in front of the host of an address can be a token by itself. The login git and the login of an SSH address are not.
const USERINFO_RE = /(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]*):\/\/([^\s/?#]+)@/gu;
const holdsUserinfo = (text) => [...text.matchAll(USERINFO_RE)]
  .some(([, scheme, user]) => user !== 'git' && (user.includes(':') || !/ssh$/iu.test(scheme)));

// Whether one text holds a credential by any rule known here, also behind invisible characters or percent signs. It is for text that
// is copied to another place as it stands, so nothing is excused for looking like a placeholder.
export const isSecretText = (text) => [text, decoded(text)].map(withoutInvisible)
  .some((visible) => secretSpans(visible).length > 0 || credentialsIn('', visible).length > 0 || holdsUserinfo(visible));

// Whether a number says how many there are, because the name above it is a plural: secrets: 0, or tokens: 120000. A long one under any
// plural but tokens may be a credential all the same.
const isFigure = (name, value) => typeof value === 'number' && (/tokens$/iu.test(name) ||
  (/(?:secret|credential|cookie|password|passphrase|passcode|key)s$/iu.test(name) && String(value).length < 6));

const figureless = (object) => Object.entries(object).filter(([name, value]) => !isFigure(name, value));

// Whether a value holds a credential, read together with the names of the members that lead to it. Whatever stands anywhere below
// api_key or password is one (isNamed), however short it is, and so is a number. A member called value belongs to the name, key, or
// type beside it, as in { name: 'api_key', value }.
export function inspectValueForSecrets(value, isNamed = false) {
  if (Array.isArray(value)) return value.some((item) => inspectValueForSecrets(item, isNamed));
  if (isPlainObject(value)) {
    return Object.keys(value).some((name) => credentialsIn('', name).length > 0) ||
      figureless(value).some(([name, item]) => inspectValueForSecrets(item, isNamed || isCredentialMember(value, name)));
  }
  if (typeof value === 'number') return isNamed && Number.isFinite(value);
  return typeof value === 'string' && credentialsIn(isNamed ? 'secret' : '', value).length > 0;
}

// Whether a document that is about to be sent holds a credential.
export const holdsCredential = (document) => inspectValueForSecrets(document);

// --- Servers ------------------------------------------------------------------------------------------------

export const MCP_CONFIG_NAMES = Object.freeze(['.mcp.json', 'mcp.json', 'claude_desktop_config.json']);
const URL_MEMBERS = ['url', 'serverUrl', 'httpUrl'];

// Whether a list called servers is one of MCP servers. An entry with nothing but an address may be that in an object. In an array it
// is how OpenAPI lists servers, and AsyncAPI names a protocol beside it.
const startsServer = (entry) => ['command', 'args', 'env', 'environment', 'headers'].some((member) => Object.hasOwn(entry, member));
const isRemoteServer = (entry) => URL_MEMBERS.some((member) => Object.hasOwn(entry, member)) && !Object.hasOwn(entry, 'protocol');
const isServerList = (list) => Object.values(list).filter(isPlainObject)
  .some((entry) => startsServer(entry) || (!Array.isArray(list) && isRemoteServer(entry)));

// Whether a parsed configuration declares MCP servers, at any depth and under any of the names that clients use.
export function declaresServers(value) {
  if (value === null || typeof value !== 'object') return false;
  return Object.entries(value).some(([name, item]) => {
    if (item === null || typeof item !== 'object') return false;
    return ['mcpServers', 'mcp_servers', 'context_servers'].includes(name) || (name === 'servers' && isServerList(item)) || declaresServers(item);
  });
}

class UnreadableConfig extends Error {}

// A label from a file, made safe to print. One that is itself a credential is not repeated.
function label(text, max = 128) {
  const printable = [...text].map((char) => (/[\p{Cc}\p{Cf}]/u.test(char) ? '?' : char)).slice(0, max).join('');
  return credentialsIn('', text).length > 0 ? REDACTED_LOCAL : printable;
}

function serverGroups(doc) {
  const groups = [doc.mcpServers, doc.servers, doc.mcp_servers, doc.context_servers, isPlainObject(doc.mcp) ? doc.mcp.servers : undefined]
    .filter((group) => group !== undefined);
  if (!groups.every(isPlainObject)) throw new UnreadableConfig();
  return groups.flatMap(Object.entries);
}

// The name that an option gives to the argument after it: --api-key secret.
const optionName = (text) => /^--?([A-Za-z][A-Za-z0-9_-]+)$/u.exec(text ?? '')?.[1] ?? '';

// Every reading of an argument as a named value: the value of the option before it, --name=value, NAME=value, or "Name: value".
function credentialsInArgument(argument, previous) {
  // An option that follows another one is not its value.
  const readings = [[/^--?[A-Za-z]/u.test(argument) ? '' : optionName(previous), argument]];
  const assigned = /^(?:--?)?([A-Za-z_][A-Za-z0-9_.-]*)=([\s\S]+)$/u.exec(argument);
  if (assigned !== null) readings.push([assigned[1], assigned[2]]);
  const header = /^([A-Za-z][A-Za-z0-9-]*):[ \t]*(\S[\s\S]*)$/u.exec(argument);
  if (header !== null && !header[2].startsWith('//')) readings.push([header[1], header[2]]);
  return withoutRepeats(readings.flatMap(([name, value]) => credentialsIn(name, value)));
}

// A client puts its own values into ${...} before it starts the server. No shell reads the reference, so it is not shell syntax.
// The two that name a known directory are read as that directory.
const withoutReferences = (text, workspaceRoot) => text.replace(/\$\{([^{}]*)\}/gu, (_, name) => {
  if (name === 'workspaceFolder') return workspaceRoot;
  return ['HOME', 'env:HOME', 'userHome'].includes(name) ? '~' : 'REFERENCE';
});

const isFilled = (text) => typeof text === 'string' && text.trim() !== '';

// The program of a server and its arguments. A blank program starts nothing and is none.
function readCommand(entry) {
  if (entry.command === undefined) return null;
  const given = Array.isArray(entry.command) ? entry.command : [entry.command];
  const rest = entry.args ?? [];
  if (given.length === 0 || !Array.isArray(rest)) throw new UnreadableConfig();
  const all = [...given, ...rest];
  if (!all.every((text) => ['string', 'number', 'boolean'].includes(typeof text))) throw new UnreadableConfig();
  const argv = all.map(String);
  if (argv.length > MAX_ARGV) throw new UnreadableConfig();
  return { argv, hasProgram: isFilled(given[0]) };
}

// Every text and every number below a member, with the nearest name above it and the dotted place where it stands.
function* namedTexts(value, name, place) {
  if (typeof value === 'string') yield { name, place, value };
  else if (typeof value === 'number') yield { name, place, value: String(value) };
  else if (Array.isArray(value)) for (const [index, item] of value.entries()) yield* namedTexts(item, name, `${place}[${index}]`);
  else if (isPlainObject(value)) for (const [key, item] of figureless(value)) yield* namedTexts(item, key, `${place}.${label(key)}`);
}

function readServer(entry, workspaceRoot, report) {
  if (!isPlainObject(entry)) throw new UnreadableConfig();
  const actions = [];
  let unresolved = 0;
  let isTooLong = false;
  const given = readCommand(entry);
  const hasTransport = given?.hasProgram === true || URL_MEMBERS.some((member) => isFilled(entry[member]));
  if (given !== null) {
    const argv = given.argv.map((argument, index) => {
      const found = credentialsInArgument(argument, given.argv[index - 1]);
      for (const { category, value } of found) report({ location: `argv[${index}]`, env_key: null, category, value });
      // Text that would only look like a credential to the API, such as KEY=your-key-here, is replaced too and is no finding.
      const resolved = withoutReferences(argument, workspaceRoot);
      const looksSecret = secretSpans(argument).length > 0 || secretSpans(resolved).length > 0 || holdsCredential(resolved);
      return found.length > 0 || looksSecret ? REDACTED_LOCAL : resolved;
    });
    // What is measured is what is submitted: a reference can stand for a long path, and a long one for a short word.
    isTooLong = argv.some((text) => codePointLength(text) > MAX_ARG_CHARS);
    if (given.hasProgram) actions.push({ kind: 'command', argv });
  }
  for (const member of URL_MEMBERS) {
    if (entry[member] === undefined) continue;
    if (typeof entry[member] !== 'string') throw new UnreadableConfig();
    if (!isFilled(entry[member])) continue;
    const address = readAddress(entry[member], (finding) => report({ location: member, env_key: null, ...finding }));
    if (address === null) unresolved += 1;
    else actions.push({ kind: 'egress', url: address });
  }
  for (const [member, value] of figureless(entry)) {
    if (['command', 'args', ...URL_MEMBERS].includes(member)) continue;
    for (const { name, place, value: text } of namedTexts(value, member, label(member))) {
      for (const { category, value: secret } of credentialsIn(name, text)) {
        report({ location: place, env_key: label(name), category, value: secret });
      }
    }
  }
  // Refused only now, after every credential in the entry has been reported.
  if (isTooLong) throw new UnreadableConfig();
  return { actions, unresolved, hasTransport };
}

// The scheme and host of a remote server. The rest of the address stays here: a name, a password, a query, a fragment, and even
// a path can each hold a credential. Null when the client fills in the host itself.
function readAddress(raw, report) {
  const found = credentialsIn('', raw);
  const settle = (result) => {
    withoutRepeats(found).forEach(report);
    return result;
  };
  if (/^[^/?#]*\/\/[^/?#]*\$\{/u.test(raw) || raw.startsWith('${')) return settle(null);
  let url = null;
  try {
    url = new URL(raw);
  } catch {
    // Refused below, after whatever was found has been reported.
  }
  const address = url === null ? '' : `${url.protocol}//${url.host}/`;
  if (url === null || url.host === '' || codePointLength(address) > MAX_URL_CHARS) {
    settle(null);
    throw new UnreadableConfig();
  }
  const userinfo = [url.password, url.username].map(decoded).find((text) => text !== '' && !STAND_IN_RE.test(text));
  if (userinfo !== undefined) found.push({ category: 'url_credentials', value: userinfo });
  for (const [name, value] of url.searchParams) found.push(...credentialsIn(name, value));
  for (const text of [url.hash.slice(1), ...url.pathname.split('/')].map(decoded)) found.push(...credentialsIn('', text));
  return settle(address);
}

// What a finding says of a credential. Whoever reads the digest of a short one or of a number could find the value by trying them all, so
// there is none for those.
const digestPrefix = (value) => (codePointLength(value) < 8 || /^\d+$/u.test(value) ? null : sha256Hex(value).slice(0, 12));

// The servers of one parsed configuration: { servers, secrets, unreadable }. actions are ready to be judged by the API, and
// unresolved counts the addresses whose host only the client knows. hasTransport is false for an entry with neither a command nor an
// address, blank ones included, of which nobody can say what it starts. secrets hold a digest prefix and never a value. unreadable
// names the servers whose entry has a form that is not understood. seenDigests takes up the full digest of every value found. It is for
// strayCredentials alone and is never put out, since the digest of a short value gives the value away.
export function readMcpConfig(doc, file, workspaceRoot, seenDigests = new Set()) {
  const secrets = [];
  const unreadable = [];
  const servers = [];
  let entries = [];
  try {
    if (!isPlainObject(doc)) throw new UnreadableConfig();
    entries = serverGroups(doc);
  } catch (err) {
    if (!(err instanceof UnreadableConfig)) throw err;
    unreadable.push(null);
  }
  for (const [name, entry] of entries) {
    const server = label(name);
    const report = ({ location, env_key: envKey, category, value }) => {
      seenDigests.add(sha256Hex(value));
      secrets.push({ file, server, location, env_key: envKey, category, value_sha256_prefix: digestPrefix(value) });
    };
    try {
      servers.push({ file, server, ...readServer(entry, workspaceRoot, report) });
    } catch (err) {
      if (!(err instanceof UnreadableConfig)) throw err;
      unreadable.push(server);
    }
  }
  return { servers, secrets, unreadable };
}

// The exact credential shapes in the text of a configuration, wherever they stand: in a comment, in a member that no server
// owns, or in a file that cannot be parsed at all. Values already reported are left out: by their prefix in reported, and those that
// have none there by the digests that readMcpConfig has put into seenDigests.
export function strayCredentials(text, file, reported, seenDigests = new Set()) {
  const known = new Set(reported.map((secret) => secret.value_sha256_prefix));
  const seen = new Set(seenDigests);
  return credentialsIn('', text).filter(({ category }) => category !== 'credential_assignment').flatMap(({ category, value }) => {
    const digest = sha256Hex(value);
    const prefix = digestPrefix(value);
    if (seen.has(digest) || (prefix !== null && known.has(prefix))) return [];
    seen.add(digest);
    return [{ file, server: null, location: null, env_key: null, category, value_sha256_prefix: prefix }];
  });
}
