// The published agent-shield rules, evaluated on this machine without a network call, and the policy document they read.
// The firewall uses them with --offline-policy, and the audit uses the credential shapes to keep secrets on this machine.
// The tests hold evaluateActions to the answers of the API itself, reason by reason.

import { isPlainObject, sha256Hex } from './verifier.mjs';

export const MAX_SHIELD_ACTIONS = 64;
export const MAX_ALLOWLIST_ENTRIES = 64;
export const MAX_ARGV = 64;
export const MAX_ARG_CHARS = 4_096;
export const MAX_URL_CHARS = 2_048;
export const MAX_PAYLOAD_CHARS = 65_536;
export const MAX_ENV_ENTRIES = 64;
export const MAX_ENV_VALUE_CHARS = 4_096;
const MAX_BINARY_CHARS = 256;
const MAX_ROOT_CHARS = 512;
const MAX_EGRESS_HOST_CHARS = 253;

export const IDENTIFIER_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const BINARY_RE = /^\/?[A-Za-z0-9_+.-]+(?:\/[A-Za-z0-9_+.-]+)*$/u;
const WORKSPACE_ROOT_RE = /^(?:\/(?!\.{1,2}(?:\/|$))[^/\\\u0000-\u001f\u007f]+)+$/u;
const EGRESS_HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/u;

// read_only is a rule of the firewall alone. Such a call changes nothing, so it is never submitted as something to undo.
export const REVERSIBILITIES = Object.freeze(['read_only', 'reversible', 'compensatable', 'irreversible']);
export const SHIELD_DENY_REASONS = Object.freeze([
  'binary_not_allowed', 'shell_wrapper', 'inline_interpreter_code', 'launcher_indirection', 'shell_metacharacter',
  'path_escapes_workspace', 'privilege_escalation', 'malformed_url', 'insecure_scheme', 'unsupported_scheme',
  'credentials_in_url', 'private_or_metadata_address', 'host_not_allowed', 'repeat_limit_exceeded', 'dependency_cycle',
  'depends_on_cycle', 'cascade_depth_exceeded',
]);
export const SECRET_EXPOSED = 'secret_exposed';
const SHIELD_REASONS = Object.freeze([...SHIELD_DENY_REASONS, SECRET_EXPOSED]);

// Every limit above counts Unicode code points, as the API does. The length of a JavaScript string counts two for a character
// outside the basic plane.
export const codePointLength = (text) => text.length - (text.match(/[\ud800-\udbff][\udc00-\udfff]/g)?.length ?? 0);

// --- Policy -------------------------------------------------------------------------------------------------

export const DEFAULT_FIREWALL_BINARIES = Object.freeze(['git', 'npm', 'node']);
export const DEFAULT_AUDIT_BINARIES = Object.freeze(['node', 'npx', 'python3', 'uvx', 'docker']);

// Tool names that a JSON object cannot safely be keyed by. The strict parser refuses them as members too.
const UNSAFE_NAMES = new Set(['__proto__', 'constructor', 'prototype']);
export const isToolName = (value) => typeof value === 'string' && value !== '' && codePointLength(value) <= 128 &&
  !/[\u0000-\u001f\u007f]/u.test(value) && !UNSAFE_NAMES.has(value);

function policyRefusal(member, rule) {
  // Fixed text: the member is named, and its value is never quoted back.
  return new Error(`Policy member ${member} must be ${rule}.`);
}

function listMember(value, member, fallback, isEntry, rule, max = MAX_ALLOWLIST_ENTRIES) {
  if (value === undefined) return [...fallback];
  if (!Array.isArray(value) || value.length > max || !value.every(isEntry) || new Set(value).size !== value.length) {
    throw policyRefusal(member, `a list of at most ${max} different entries, each ${rule}`);
  }
  return [...value];
}

function flagMember(value, member, fallback) {
  if (value === undefined) return fallback;
  if (typeof value !== 'boolean') throw policyRefusal(member, 'a boolean');
  return value;
}

function countMember(value, member, fallback) {
  if (value === undefined) return fallback;
  if (!Number.isSafeInteger(value) || value < 1 || value > MAX_SHIELD_ACTIONS) {
    throw policyRefusal(member, `a whole number from 1 to ${MAX_SHIELD_ACTIONS}`);
  }
  return value;
}

function toolResources(value) {
  if (value === undefined) return new Map();
  if (!isPlainObject(value)) throw policyRefusal('tool_resources', 'an object keyed by tool name');
  return new Map(Object.entries(value).map(([tool, rule]) => {
    const known = isPlainObject(rule) &&
      Object.keys(rule).every((name) => ['resource_arg', 'reversibility', 'content_args'].includes(name));
    const { resource_arg: resourceArg = null, reversibility = 'irreversible', content_args: contentArgs = [] } = known ? rule : {};
    const isArgument = (name) => typeof name === 'string' && name.length > 0;
    if (!known || !isToolName(tool) || (resourceArg !== null && !isArgument(resourceArg)) ||
        !REVERSIBILITIES.includes(reversibility) || !Array.isArray(contentArgs) || !contentArgs.every(isArgument)) {
      throw policyRefusal(
        'tool_resources',
        `an object of { resource_arg, reversibility (${REVERSIBILITIES.join(', ')}), content_args } rules keyed by tool name`,
      );
    }
    return [tool, Object.freeze({ resourceArg, reversibility, contentArgs: new Set(contentArgs) })];
  }));
}

const POLICY_MEMBERS = [
  'agent_id', 'workspace_root', 'allowed_tools', 'blocked_tools', 'allowed_binaries', 'allowed_egress_hosts', 'allow_insecure_http',
  'max_repeat_calls', 'max_cascade_depth', 'redact_secrets', 'strict_tools', 'tool_resources',
];

// Reads a policy document. Every member has a safe default, and one that is not known is refused, because a misspelt rule that
// is ignored would be a rule that is not enforced.
export function readPolicy(document = {}, { binaries = DEFAULT_FIREWALL_BINARIES } = {}) {
  if (!isPlainObject(document)) throw new Error('The policy must be a JSON object.');
  if (Object.keys(document).some((name) => !POLICY_MEMBERS.includes(name))) {
    throw new Error(`The policy has a member that is not known. Accepted: ${POLICY_MEMBERS.join(', ')}.`);
  }
  const agentId = document.agent_id ?? 'default-agent';
  if (typeof agentId !== 'string' || !IDENTIFIER_RE.test(agentId)) {
    throw policyRefusal('agent_id', '1 to 128 letters, digits, or . _ : - characters, beginning with a letter or digit');
  }
  if (document.workspace_root !== undefined && typeof document.workspace_root !== 'string') {
    throw policyRefusal('workspace_root', 'the path of a directory');
  }
  const tools = (value, member) => listMember(value, member, [], isToolName, 'the name of a tool', 1024);
  return Object.freeze({
    agent_id: agentId,
    workspace_root: document.workspace_root ?? null,
    allowed_tools: (document.allowed_tools ?? null) === null ? null : new Set(tools(document.allowed_tools, 'allowed_tools')),
    blocked_tools: new Set(tools(document.blocked_tools, 'blocked_tools')),
    allowed_binaries: listMember(document.allowed_binaries, 'allowed_binaries', binaries,
      (entry) => typeof entry === 'string' && codePointLength(entry) <= MAX_BINARY_CHARS && BINARY_RE.test(entry), 'the name or the path of a program'),
    allowed_egress_hosts: listMember(document.allowed_egress_hosts, 'allowed_egress_hosts', [],
      (entry) => typeof entry === 'string' && codePointLength(entry) <= MAX_EGRESS_HOST_CHARS && EGRESS_HOST_RE.test(entry),
      'a host name in lower case without a port'),
    allow_insecure_http: flagMember(document.allow_insecure_http, 'allow_insecure_http', false),
    max_repeat_calls: countMember(document.max_repeat_calls, 'max_repeat_calls', 5),
    max_cascade_depth: countMember(document.max_cascade_depth, 'max_cascade_depth', 16),
    redact_secrets: flagMember(document.redact_secrets, 'redact_secrets', false),
    strict_tools: flagMember(document.strict_tools, 'strict_tools', true),
    tool_resources: toolResources(document.tool_resources),
  });
}

// The part of a policy that the agent-shield API takes, for a canonical workspace root.
export function shieldPolicy(policy, workspaceRoot) {
  if (codePointLength(workspaceRoot) > MAX_ROOT_CHARS || !WORKSPACE_ROOT_RE.test(workspaceRoot)) {
    throw new Error('The workspace root must be an absolute POSIX path below the file system root, of at most 512 characters.');
  }
  return {
    allowed_binaries: [...policy.allowed_binaries],
    workspace_root: workspaceRoot,
    allowed_egress_hosts: [...policy.allowed_egress_hosts],
    max_repeat_calls: policy.max_repeat_calls,
    max_cascade_depth: policy.max_cascade_depth,
    ...(policy.allow_insecure_http ? { allow_insecure_http: true } : {}),
  };
}

// --- Commands -----------------------------------------------------------------------------------------------

const POSIX_SHELLS = new Set(['sh', 'bash', 'dash', 'zsh', 'ksh', 'ash', 'fish', 'csh', 'tcsh']);
const SCRIPT_HOSTS = new Set(['powershell', 'pwsh']);
// Programs whose only purpose is to start another one.
const LAUNCHERS = new Set([
  'env', 'nice', 'nohup', 'timeout', 'xargs', 'setsid', 'stdbuf', 'time', 'command', 'exec', 'eval', 'watch', 'flock',
  'unshare', 'nsenter', 'chroot', 'parallel', 'script', 'strace', 'busybox', 'ssh',
]);
// These do other work as well, and can start a program too.
const STARTERS = new Set([...LAUNCHERS, 'find', 'docker', 'podman', 'kubectl']);
const PRIVILEGED = new Set(['sudo', 'su', 'doas', 'pkexec', 'runuser', 'setcap', 'setpriv']);
// The option that makes each interpreter run code given on the command line.
const INLINE_CODE = new Map([
  ['python', /^-[A-Za-z]*c/u], ['perl', /^-[A-Za-z]*[eE]/u], ['ruby', /^-[A-Za-z]*e/u], ['php', /^-r/u], ['lua', /^-e/u],
  ['node', /^(?:-[ep]|--eval|--print)/u], ['bun', /^(?:-[ep]|--eval|--print)/u], ['deno', /^eval$/u],
]);
const METACHARACTER_RE = /[;|<>`\r\n\u0000]|&&|\$[({]/u;
const FIND_EXEC_RE = /^-(?:exec|execdir|ok|okdir)$/u;

// The bare name of a program: no directory, no .exe and no version, in lower case.
function programName(text) {
  const name = text.split(/[\\/]/u).at(-1).toLowerCase().replace(/\.exe$/u, '');
  return /^(?:python|perl|ruby|php|lua|node)[0-9.]+$/u.test(name) ? name.replace(/[0-9.]+$/u, '') : name;
}

const isScriptFlag = (text) => {
  const flag = /^[-/]([a-z]+)$/iu.exec(text)?.[1].toLowerCase();
  return flag !== undefined && (flag === 'ec' || 'encodedcommand'.startsWith(flag) || 'command'.startsWith(flag));
};

function runsShellText(name, rest) {
  if (POSIX_SHELLS.has(name)) return rest.some((text) => /^-[A-Za-z]*c[A-Za-z]*$/u.test(text));
  if (name === 'cmd') return rest.some((text) => /^\/[ck]/iu.test(text));
  return SCRIPT_HOSTS.has(name) && rest.some(isScriptFlag);
}

const setsPrivilegeBit = (mode) => /^0?[2-7][0-7]{3}$/u.test(mode) ||
  mode.split(',').some((part) => /^[ugoa]*[+=][rwxXt]*s/u.test(part));

// Every reading of an argument that could name a path: the value of an option, one item of a list, one side of a colon, a short
// option with its value attached, or a file behind an @ or a file: address. Any other address names no file here.
export function pathsIn(text) {
  const decoded = text.replace(/%(2e|2f|5c)/giu, (_, code) => String.fromCharCode(Number.parseInt(code, 16)))
    .replace(/(?<![A-Za-z0-9+.-])(?!file:)[A-Za-z][A-Za-z0-9+.-]*:\/\/\S*/giu, ' ');
  return decoded.split(/[=,]/u).flatMap((piece) => {
    const value = piece.replace(/^@/u, '').replace(/^-[A-Za-z](?=[./\\~])/u, '');
    if (/^file:/iu.test(value)) return [value.replace(/^file:(?:\/\/[^/]*)?/iu, '')];
    return /^[A-Za-z]:[\\/]/u.test(value) ? [value] : value.split(':');
  });
}

// Whether a path, read from the workspace root, ends up anywhere but inside it. Another drive, a network share and a home
// directory always do. root is the list of segments of the workspace root.
export function leavesRoot(text, root) {
  if (/^(?:[A-Za-z]:[\\/]|\\\\|~)/u.test(text)) return true;
  const absolute = /^[\\/]/u.test(text);
  if (!absolute && !text.includes('..')) return false;
  const reached = absolute ? [] : [...root];
  for (const segment of text.split(/[\\/]+/u)) {
    if (segment === '..') reached.pop();
    else if (segment !== '' && segment !== '.') reached.push(segment);
  }
  return root.some((segment, index) => reached[index] !== segment);
}

function commandReasons(argv, policy) {
  const [program, ...rest] = argv;
  const name = programName(program);
  const reasons = new Set();
  if (!policy.binaries.has(program)) reasons.add('binary_not_allowed');
  if (LAUNCHERS.has(name) || (name === 'find' && rest.some((text) => FIND_EXEC_RE.test(text)))) reasons.add('launcher_indirection');
  // A program that starts another can hide a shell or a change of user anywhere among its arguments.
  argv.forEach((text, index) => {
    if (index > 0 && !STARTERS.has(name)) return;
    const started = programName(text);
    const after = argv.slice(index + 1);
    if (runsShellText(started, after)) reasons.add('shell_wrapper');
    if (after.some((option) => INLINE_CODE.get(started)?.test(option))) reasons.add('inline_interpreter_code');
    if (PRIVILEGED.has(started) || (started === 'chmod' && after.some(setsPrivilegeBit))) reasons.add('privilege_escalation');
  });
  if (argv.some((text) => METACHARACTER_RE.test(text))) reasons.add('shell_metacharacter');
  if (rest.some((text) => pathsIn(text).some((part) => leavesRoot(part, policy.root)))) reasons.add('path_escapes_workspace');
  return reasons;
}

// --- Outgoing requests --------------------------------------------------------------------------------------

const isPrivateIpv4 = ([a, b, c]) => a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) ||
  (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 192 && b === 0 && c === 0) ||
  (a === 198 && (b === 18 || b === 19));

// The eight groups of an address as the URL parser writes it: hexadecimal, with one run of zeros left out at most.
function ipv6Groups(text) {
  const [head, tail] = text.split('::');
  const groups = (part) => (part === undefined || part === '' ? [] : part.split(':'));
  const left = groups(head);
  const right = groups(tail);
  const zeros = tail === undefined ? 0 : 8 - left.length - right.length;
  return [...left, ...new Array(zeros).fill('0'), ...right].map((group) => Number.parseInt(group, 16));
}

function isPrivateIpv6(groups) {
  const embedded = (at) => [groups[at] >> 8, groups[at] & 255, groups[at + 1] >> 8, groups[at + 1] & 255];
  // Unspecified, loopback, and an IPv4 address written as an IPv6 one, plainly or mapped.
  if (groups.slice(0, 5).every((group) => group === 0) && [0, 0xffff].includes(groups[5])) return isPrivateIpv4(embedded(6));
  // The two published ranges that carry an IPv4 address to a translator.
  if (groups[0] === 0x64 && groups[1] === 0xff9b) return groups[2] !== 0 || isPrivateIpv4(embedded(6));
  if (groups[0] === 0x2002) return isPrivateIpv4(embedded(1));
  return (groups[0] & 0xfe00) === 0xfc00 || [0xfe80, 0xfec0].includes(groups[0] & 0xffc0) || (groups[0] & 0xff00) === 0xff00;
}

export function isPrivateHost(hostname) {
  const host = hostname.replace(/\.$/u, '');
  if (host.startsWith('[')) return isPrivateIpv6(ipv6Groups(host.slice(1, -1)));
  if (/^[0-9]{1,3}(?:\.[0-9]{1,3}){3}$/u.test(host)) return isPrivateIpv4(host.split('.').map(Number));
  return host === 'localhost' || /\.(?:localhost|local|internal|intranet|lan|home\.arpa)$/u.test(host);
}

function egressReasons(raw, policy) {
  // Checked as written first, because a URL parser quietly repairs what is wrong with an address.
  if (/[\s\\\u0000-\u001f\u007f]/u.test(raw) || !/^[a-z][a-z0-9+.-]*:\/\/[^/?#]/iu.test(raw)) return new Set(['malformed_url']);
  let url;
  try {
    url = new URL(raw);
  } catch {
    return new Set(['malformed_url']);
  }
  const reasons = new Set();
  if (/^[^:]+:\/\/[^/?#]*@/u.test(raw)) reasons.add('credentials_in_url');
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return reasons.add('unsupported_scheme');
  if (url.protocol === 'http:' && !policy.insecureHttp) reasons.add('insecure_scheme');
  if (isPrivateHost(url.hostname)) reasons.add('private_or_metadata_address');
  if (!policy.hosts.has(url.hostname)) reasons.add('host_not_allowed');
  return reasons;
}

// --- Credentials --------------------------------------------------------------------------------------------

const TELLING_NAME = '(?:SECRET|PASSWORD|PASSWD|PASSPHRASE|TOKEN|API_?KEY|ACCESS_KEY|SECRET_KEY|PRIVATE_KEY|CREDENTIALS?)';
const TELLING_NAME_RE = new RegExp(`${TELLING_NAME}$`, 'iu');

// The rule for a name that says that its value is a credential: of an argument, a member, a variable, a header, or an option. The
// firewall and the audit both go by it, and nothing else decides on a name. It is wider than TELLING_NAME, which belongs to the API:
// one of these words counts wherever it stands, whatever separates its parts.
const CREDENTIAL_WORD_RE = /secret(?!ar(?:y|ies|ia))|token|passw(?:or)?d|passphrase|passcode|pwd|apikey|accesskey|privatekey|credential|cookie|bearer|auth(?!or(?!i[sz]))/u;
// These two are a part of many other words, so they count only as a word of their own at the end.
const SHORT_CREDENTIAL_WORD_RE = /(?:^|[_ ])(?:pin|pass)(?:_?(?:code|number|value))?_?\d*_?$/u;
// Parts of a name that are no credential: the marker of a page, a figure or a special token of a model, a tokenizer, a switch for
// authentication, and an author.
const HARMLESS_PART_RE = /(?<![a-z0-9])(?:(?:(?:page|cursor|next|continuation|sync|progress|per|max|min|bos|eos|pad|unk|sep|cls|mask)_?){1,4}tokens?|(?:max|min|num|total)_[a-z]{1,16}_tokens|(?:num|total|input|output|prompt|completion|thinking|reasoning|context|cached)_tokens|tokeni[sz][a-z]*|(?:no|disable|enable|require|skip|use)_auth|author(?:s|ed|ity|ities|ship)?)(?![a-z0-9])/gu;
// The last word of a name that describes a credential and does not hold one, as in token_type and secret_name.
const DESCRIBING_WORD_RE = /_(?:type|method|scheme|mode|name|ur[il]|endpoint|domain|host|port|path|file|dir|sock|user|username|client_id|count|limit|budget|usage|used|length|size|ttl|timeout|expiry|expiration|expires(?:_at|_in)?|scopes?|provider|policy|enabled|required)$/u;

// A name in lower case with one _ between its words: X-API-Key, apiKey, and APIKey all have api_key in them.
const nameWords = (name) => withoutInvisible(name.normalize('NFKC')).replace(/([a-z0-9])([A-Z])/gu, '$1_$2').replace(/([A-Z])([A-Z][a-z])/gu, '$1_$2')
  .toLowerCase().replace(/[^a-z0-9]+/gu, '_');
export function isCredentialName(name) {
  const words = nameWords(name);
  if (DESCRIBING_WORD_RE.test(words)) return false;
  const rest = words.replace(HARMLESS_PART_RE, ' ');
  return CREDENTIAL_WORD_RE.test(rest.replaceAll('_', '')) || SHORT_CREDENTIAL_WORD_RE.test(rest);
}
// Whether a member of an object holds a credential by its name. One called value goes by what stands beside it as well, as in
// { name: 'Authorization', value }.
export const isCredentialMember = (object, member) => isCredentialName(member) || (/^values?$/iu.test(member) &&
  Object.entries(object).some(([name, text]) => /^(?:name|key|type|header)$/iu.test(name) && typeof text === 'string' && isCredentialName(text)));

// Each pattern begins where a run of its own characters begins, so no text makes it start over at every character.
const SECRET_PATTERNS = Object.freeze([
  ['private_key', /-----BEGIN (?:[A-Z0-9]+ ){0,4}PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END (?:[A-Z0-9]+ ){0,4}PRIVATE KEY(?: BLOCK)?-----|$)/gu],
  ['json_web_token', /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}/gu],
  ['cloud_access_key', /(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])/gu],
  ['live_api_key', /(?<![A-Za-z0-9])(?:pk|sk|rk)_live_[A-Za-z0-9]{16,}/gu],
  ['source_host_token', /(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{20,}/gu],
  ['bearer_token', /(?<![A-Za-z0-9])Bearer[ \t]+([A-Za-z0-9._~+/-]{16,}={0,2})/giu],
  ['credential_assignment', new RegExp(
    `(?<![A-Za-z0-9_])[A-Za-z0-9_]{0,128}${TELLING_NAME}[ \\t]*=[ \\t]*(?:"([^"\\r\\n]+)"|'([^'\\r\\n]+)'|([^\\s"'#;]+))`, 'giu')],
]);
// A reference to a variable, a placeholder and an earlier replacement stand for a secret without being one. Each has to be the
// whole value, so that nothing is let through for beginning like one.
const STAND_IN_RE = /^(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Z_][A-Z0-9_]*|<[^<>]*>|\*{3,}|\[REDACTED:[a-z_]+:[a-f0-9]{12}\])$/u;

// Code points a reader cannot see but a program still reads.
const INVISIBLE_RE = /[\p{Default_Ignorable_Code_Point}\p{Cf}\u0000-\u0008\u000e-\u001f\u007f-\u0084\u0086-\u009f]/gu;
function stripInvisible(text) {
  let removed = 0;
  const cleaned = text.replace(INVISIBLE_RE, () => {
    removed += 1;
    return '';
  });
  return { cleaned, removed };
}
export const withoutInvisible = (text) => stripInvisible(text).cleaned;

// Where each credential stands in a text, first to last. Finds that overlap become one, under the more specific kind.
export function secretSpans(text) {
  const found = SECRET_PATTERNS.flatMap(([category, pattern], rank) => [...text.matchAll(pattern)].flatMap((match) => {
    const value = match.slice(1).find((group) => group !== undefined) ?? match[0];
    if (STAND_IN_RE.test(value)) return [];
    const start = match.index + match[0].lastIndexOf(value);
    return [{ start, end: start + value.length, category, rank }];
  })).sort((a, b) => a.start - b.start || a.rank - b.rank);
  const merged = [];
  for (const span of found) {
    const last = merged.at(-1);
    if (last === undefined || span.start >= last.end) merged.push({ ...span });
    else {
      last.end = Math.max(last.end, span.end);
      if (span.rank < last.rank) Object.assign(last, { category: span.category, rank: span.rank });
    }
  }
  return merged.map(({ start, end, category }) => ({ start, end, category, sha256: sha256Hex(text.slice(start, end)) }));
}

function redacted(text, spans) {
  let at = 0;
  let result = '';
  for (const { start, end, category, sha256 } of spans) {
    result += `${text.slice(at, start)}[REDACTED:${category}:${sha256.slice(0, 12)}]`;
    at = end;
  }
  return result + text.slice(at);
}

// A value assigned to a telling name is a credential whatever it looks like.
export function namedSecretSpans(name, value) {
  if (!TELLING_NAME_RE.test(name) || value.trim() === '' || STAND_IN_RE.test(value)) return secretSpans(value);
  return [{ start: 0, end: value.length, category: 'credential_assignment', sha256: sha256Hex(value) }];
}

// A text with each credential in it replaced as the API replaces it, or the same text when it holds none.
export function redactText(name, value) {
  const { cleaned } = stripInvisible(value);
  const spans = namedSecretSpans(name, cleaned);
  return spans.length === 0 ? value : redacted(cleaned, spans);
}
export const holdsRedaction = (text) => text.includes('[REDACTED:');

// --- Evaluation ---------------------------------------------------------------------------------------------

// What an action would carry out of the workspace, piece by piece, with the credentials found in each. A payload is read without
// its invisible characters, so that none of them can split a credential in two.
function searched(action) {
  if (action.kind === 'command') return action.argv.map((text) => ({ field: 'argv', env_name: null, spans: secretSpans(text) }));
  if (action.kind === 'egress') return [{ field: 'url', env_name: null, spans: secretSpans(action.url) }];
  if (action.kind !== 'payload') return [];
  const piece = (field, envName, value) => {
    const { cleaned, removed } = stripInvisible(value);
    return { field, env_name: envName, text: cleaned, removed, spans: envName === null ? secretSpans(cleaned) : namedSecretSpans(envName, cleaned) };
  };
  return [
    ...(action.text === undefined ? [] : [piece('text', null, action.text)]),
    ...Object.entries(action.env ?? {}).map(([name, value]) => piece('env', name, value)),
  ];
}

function redactedPayload(actionId, action, pieces) {
  const text = pieces.find((piece) => piece.field === 'text');
  return {
    action_id: actionId,
    redacted_text: text === undefined ? null : redacted(text.text, text.spans),
    redacted_env: action.env === undefined ? null : Object.fromEntries(pieces.filter((piece) => piece.field === 'env')
      .map((piece) => [piece.env_name, redacted(piece.text, piece.spans)])),
    covert_characters_removed: pieces.reduce((total, piece) => total + piece.removed, 0),
  };
}

// The decision on every action of a request in the shape that the API takes. Nothing is signed. A call_step is counted by the
// firewall over the whole session, so it objects to nothing here.
export function evaluateActions({ policy, proposed_actions: actions }) {
  const rules = {
    binaries: new Set(policy.allowed_binaries),
    hosts: new Set(policy.allowed_egress_hosts),
    root: policy.workspace_root.split('/').slice(1),
    insecureHttp: policy.allow_insecure_http === true,
  };
  const secrets = [];
  const redactedPayloads = [];
  const decided = actions.map((action) => {
    const { action_id: actionId, kind } = action;
    const pieces = searched(action);
    for (const { field, env_name: envName, spans } of pieces) {
      for (const { category, sha256 } of spans) secrets.push({ action_id: actionId, field, env_name: envName, category, sha256 });
    }
    if (kind === 'payload') redactedPayloads.push(redactedPayload(actionId, action, pieces));
    let found = new Set();
    if (kind === 'command') found = commandReasons(action.argv, rules);
    else if (kind === 'egress') found = egressReasons(action.url, rules);
    const exposed = pieces.some((piece) => piece.spans.length > 0);
    return {
      action_id: actionId,
      kind,
      decision: found.size > 0 ? 'deny' : exposed ? 'redact_required' : 'allow',
      reasons: SHIELD_REASONS.filter((reason) => found.has(reason) || (exposed && reason === SECRET_EXPOSED)),
    };
  });
  return {
    verdict: ['deny', 'redact_required', 'allow'].find((decision) => decided.some((action) => action.decision === decision)) ?? 'allow',
    actions: decided,
    reason_codes: SHIELD_REASONS.filter((reason) => decided.some((action) => action.reasons.includes(reason))),
    secrets,
    redacted_payloads: redactedPayloads,
  };
}
