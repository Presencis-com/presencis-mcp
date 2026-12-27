// Reads what one tools/call is about to do from its arguments: the commands it names, the addresses, the paths, and every text in
// which a credential could stand. The MCP firewall decides on the result.
//
// The reading errs towards finding something. An argument that only looks like a command or an address is judged as one, and a
// policy can name the arguments of a tool that hold content and nothing else.

import { lstatSync } from 'node:fs';
import path from 'node:path';
import { isSecretText } from './mcp-config.mjs';
import { resolveInside } from './safe-files.mjs';
import { isResource } from './session-tape.mjs';
import {
  MAX_ARGV,
  MAX_ARG_CHARS,
  MAX_ENV_ENTRIES,
  MAX_ENV_VALUE_CHARS,
  MAX_PAYLOAD_CHARS,
  MAX_URL_CHARS,
  codePointLength,
  holdsRedaction,
  isCredentialMember,
  isCredentialName,
  leavesRoot,
  namedSecretSpans,
  pathsIn,
  redactText,
  secretSpans,
  withoutInvisible,
} from './shield-rules.mjs';
import { isPlainObject, sha256Hex } from './verifier.mjs';

const MAX_TEXTS = 2_048;
const foldName = (name) => name.replace(/[-_ ]/gu, '').toLowerCase();

// --- Commands -----------------------------------------------------------------------------------------------

const COMMAND_NAMES = new Set(['command', 'cmd', 'commandline', 'shellcommand', 'argv', 'exec', 'executable', 'shell', 'script', 'bash']);
// These name a program only when a list of arguments stands beside them.
const PROGRAM_NAMES = new Set(['program', 'binary']);
const ARGUMENT_NAMES = new Set(['args', 'arguments', 'argv', 'parameters']);

// The words of a command line that holds nothing a shell would act on, or null. No attempt is made to read shell syntax.
function plainWords(line) {
  const words = [];
  let word = null;
  let at = 0;
  while (at < line.length) {
    const char = line[at];
    if (char === ' ' || char === '\t') {
      if (word !== null) words.push(word);
      word = null;
      at += 1;
    } else if (char === '"' || char === "'") {
      const close = line.indexOf(char, at + 1);
      const quoted = close === -1 ? null : line.slice(at + 1, close);
      if (quoted === null || (char === '"' && /[$`\\!]/u.test(quoted))) return null;
      word = (word ?? '') + quoted;
      at = close + 1;
    } else if (/[A-Za-z0-9_@%+=:,./~^-]/u.test(char)) {
      word = (word ?? '') + char;
      at += 1;
    } else return null;
  }
  if (word !== null) words.push(word);
  return words.length > 0 ? words : null;
}

// A line with shell syntax is what a shell would be given to run, so it is judged as exactly that.
const commandLine = (line) => plainWords(line) ?? ['sh', '-c', line];

const asWord = (item) => (typeof item === 'string' ? item : JSON.stringify(item) ?? '');
const isList = (value) => Array.isArray(value) && value.some((item) => typeof item === 'string');
const isLine = (value) => typeof value === 'string' && value.trim() !== '';

// The commands that the members of one object name, each as a list of arguments. A list without any text in it is looked into like
// any other member, so that { exec: [{ command }] } is found where the command stands.
function commandsIn(node, isContent) {
  // A list of arguments belongs to the program beside it, wherever the two stand in the object.
  const isArgumentName = (name) => ARGUMENT_NAMES.has(foldName(name));
  const names = Object.keys(node).filter((name) => !isContent(name) &&
    (isLine(node[name]) || isList(node[name]) || (isArgumentName(name) && Array.isArray(node[name]) && node[name].length > 0)));
  const commands = [];
  const used = new Set();
  for (const name of [...names.filter((other) => !isArgumentName(other)), ...names.filter(isArgumentName)]) {
    const folded = foldName(name);
    const value = node[name];
    if (used.has(name)) continue;
    if (folded === 'commands') {
      for (const line of Array.isArray(value) ? value.filter(isLine) : [value]) commands.push(commandLine(line));
      if (Array.isArray(value)) commands.push(...value.filter(isList).map((argv) => argv.map(asWord)));
      continue;
    }
    const beside = names.find((other) => other !== name && isArgumentName(other) && !used.has(other));
    if (!COMMAND_NAMES.has(folded) && !(PROGRAM_NAMES.has(folded) && beside !== undefined)) continue;
    const rest = beside === undefined ? [] : node[beside];
    if (beside !== undefined) used.add(beside);
    if (Array.isArray(value) || (Array.isArray(rest) && rest.length > 0)) commands.push([value, rest].flat().map(asWord));
    else commands.push(commandLine(rest.length > 0 ? `${value} ${rest}` : value));
  }
  return commands;
}

// --- Addresses ----------------------------------------------------------------------------------------------

const ADDRESS_RE = /(?<![a-z0-9+.-])[a-z][a-z0-9+.-]*:\/\/[^\s"'<>`\\]+/giu;
// The spellings that a lenient parser accepts without two slashes, such as http:169.254.169.254, count as well.
const WEB_SCHEME_RE = /^(?:https?|wss?|ftp):/iu;
const ADDRESS_NAME_RE = /(?:url|uri|urls|uris|endpoint|webhook|href)$/u;
const HOST_NAMES = new Set(['host', 'hostname']);

function addressesIn(name, value) {
  const found = [...value.matchAll(ADDRESS_RE)].map(([address]) => address.replace(/[),.;:!?\]}]+$/u, ''));
  const whole = value.trim();
  const folded = foldName(name ?? '');
  if (whole !== '') {
    const isNamed = ADDRESS_NAME_RE.test(folded);
    const hasScheme = WEB_SCHEME_RE.test(whole) || (isNamed && whole.includes('://'));
    // The whole text is judged as written, beside what was found in it, because a parser may read more or less of it than ADDRESS_RE.
    if (hasScheme && (isNamed || !whole.includes(' '))) found.push(whole);
    else if (isNamed) found.push(`https://${whole.replace(/^\/+/u, '')}`);
    else if (HOST_NAMES.has(folded) && found.length === 0) found.push(`https://${whole}/`);
  }
  // A file: address names a path, and is judged as one.
  return found.filter((address) => !/^file:/iu.test(address));
}

// --- Paths --------------------------------------------------------------------------------------------------

const PATH_NAME_RE = /(?:path|paths|file|files|filename|dir|directory|folder|cwd|workdir|root|source|destination|target)$/u;

// A text as the path that it names, which a file: address gives with a scheme in front and percent signs in it.
function pathOf(text) {
  const whole = text.trim();
  const bare = whole.replace(/^file:\/\/(?=\/)/iu, '');
  if (bare === whole) return whole;
  try {
    return decodeURIComponent(bare);
  } catch {
    return bare;
  }
}
// A path without the field that can stand behind a # in its last part, as in price.json#discount.
function withoutField(text) {
  const at = text.indexOf('#', text.lastIndexOf('/') + 1);
  return at === -1 ? text : text.slice(0, at);
}

function escapesRoot(name, value, root, segments) {
  // A path with a zero byte in it is read up to that byte by some programs and refused by others.
  if (value.includes('\0')) return true;
  if (/[\r\n]/u.test(value) && !PATH_NAME_RE.test(foldName(name ?? ''))) return false;
  const isAddress = /^[a-z][a-z0-9+.-]*:\/\//iu.test(value) && !/^file:/iu.test(value);
  const wholes = [value, pathOf(value)];
  const parts = new Set(isAddress ? [] : [...wholes, ...pathsIn(value)]);
  // Nothing on a disk has a path as long as a text above the limit for one argument.
  const canExist = codePointLength(value) <= MAX_ARG_CHARS;
  // A # can stand in the name of a file or in front of a field in it, so a path is read both ways.
  return [...parts].some((part) => [part, withoutField(part)].some((text) => text !== '' && (leavesRoot(text, segments) ||
    (canExist && (wholes.includes(part) || /[\\/]/u.test(part)) && resolveInside(root, text) === null))));
}

// --- Names of credentials -----------------------------------------------------------------------------------

// Whether a member is judged as a credential whatever its value looks like: by its own name, or because it stands somewhere below such
// a name. Only the kind and the name of the credential are let off there, as in auth: { type: 'none' }.
const isNamedMember = (object, member, isNamed) => isCredentialMember(object, member) ||
  (isNamed && !/^(?:type|kind|method|scheme|mode|name|namespace)$/iu.test(member));
// The name under which a text is held to the rules of the API. The API goes by the ending of a variable, and has fewer names on its
// list than isCredentialName.
const ruleName = (isNamed) => (isNamed ? 'TOKEN' : '');

// --- Repeated credentials -----------------------------------------------------------------------------------

const SCHEME_RE = /^(?:Bearer|Basic|Token)[ \t]+/iu;
const MARKER_RE = /\[REDACTED:[a-z_]+:[a-f0-9]{12}\]/gu;
// A shorter credential is looked for as a whole text only, since it stands in too many others by chance.
const MIN_CONTAINED_CHARS = 4;

// A string or a number as text, and null for anything else. A PIN is often sent as a number.
const textOf = (value) => (typeof value === 'number' && Number.isFinite(value) ? String(value) : typeof value === 'string' ? value : null);

function* textsIn(value, isNamed = false) {
  const text = textOf(value);
  if (text !== null) yield { value: text, isNamed };
  else if (Array.isArray(value)) for (const item of value) yield* textsIn(item, isNamed);
  else if (isPlainObject(value)) for (const [member, item] of Object.entries(value)) yield* textsIn(item, isNamedMember(value, member, isNamed));
}

// Tells whether a text repeats a credential that stands under a telling name anywhere in the params of the same call, as a text or as a
// number. Nothing about an opaque Authorization gives it away under another name, so only the comparison can find it there. A reference
// such as ${TOKEN} is no credential, and what stands inside a marker is not a repetition.
export function repeatFinder(params) {
  const named = new Set();
  for (const { value, isNamed } of textsIn(params)) {
    if (!isNamed) continue;
    const whole = withoutInvisible(value).trim();
    // The scheme in front is no part of the credential, which can be repeated without it.
    for (const secret of [whole, whole.replace(SCHEME_RE, '')]) if (namedSecretSpans(ruleName(true), secret).length > 0) named.add(secret);
  }
  return (text) => {
    if (named.size === 0) return false;
    // A call with this many texts is refused, so nothing of it is taken over.
    if (named.size > MAX_TEXTS) return true;
    const visible = withoutInvisible(text).replace(MARKER_RE, '\n').trim();
    for (const secret of named) {
      if (visible === secret || (codePointLength(secret) >= MIN_CONTAINED_CHARS && visible.includes(secret))) return true;
    }
    return false;
  };
}

// --- Reading ------------------------------------------------------------------------------------------------

// Everything that the params of a tools/call hold, or problem when they cannot be judged. contentArgs are the arguments that a
// policy declares to be content: they are searched for credentials, and a command or an address in one is only text.
export function readToolCall(params, { root, contentArgs = new Set() }) {
  const segments = root.split('/').slice(1);
  const call = { commands: [], addresses: new Set(), texts: [], escapes: false, problem: null };
  const repeats = repeatFinder(params);
  const visit = (value, place, name, isNamed, isContent) => {
    if (call.problem !== null) return;
    if (typeof value === 'number') {
      // A number is a figure like any other unless it is a credential by its name or repeats one.
      const text = textOf(value);
      if (text !== null && (isNamed || repeats(text))) call.texts.push({ place, isNamed, value: text });
      if (call.texts.length > MAX_TEXTS) call.problem = 'too_large';
    } else if (typeof value === 'string') {
      if (value === '') return;
      call.texts.push({ place, isNamed, value });
      if (call.texts.length > MAX_TEXTS || codePointLength(value) > MAX_PAYLOAD_CHARS) call.problem = 'too_large';
      if (isContent) return;
      for (const address of addressesIn(name, value)) call.addresses.add(address);
      call.escapes ||= escapesRoot(name, value, root, segments);
    } else if (Array.isArray(value)) value.forEach((item, index) => visit(item, [...place, index], name, isNamed, isContent));
    else if (isPlainObject(value)) {
      // Only the arguments themselves are named by a policy, not what stands deeper inside one.
      const holdsContent = (member) => isContent || (place.length === 1 && contentArgs.has(member));
      if (!isContent) call.commands.push(...commandsIn(value, holdsContent));
      for (const [member, item] of Object.entries(value)) {
        if (secretSpans(member).length > 0) call.problem = 'credential_in_name';
        visit(item, [...place, member], member, isNamedMember(value, member, isNamed), holdsContent(member));
      }
    }
  };
  visit(params.arguments ?? {}, ['arguments'], null, false, false);
  // What a client says about the call does nothing by itself, but it reaches the server like the arguments do.
  for (const member of ['_meta', 'task']) if (params[member] !== undefined) visit(params[member], [member], null, false, true);
  // A credential that is repeated under an ordinary name is submitted as one there too, and so replaced in both places.
  for (const text of call.texts) {
    if (!repeats(text.value)) continue;
    text.isNamed = true;
    // The rules let a text such as <value> stand as a reference, with the credential in it.
    if (repeats(redactText(ruleName(true), text.value))) call.problem ??= 'credential_not_replaceable';
  }
  if (call.commands.some((argv) => argv.length > MAX_ARGV || argv.some((text) => codePointLength(text) > MAX_ARG_CHARS)) ||
      [...call.addresses].some((address) => codePointLength(address) > MAX_URL_CHARS)) call.problem ??= 'too_large';
  return { ...call, addresses: [...call.addresses] };
}

// The texts of a call as payload actions, and where each one came from. An argument is submitted under a neutral name, so that
// neither its own name nor anything in it is repeated on a receipt. The name keeps whether the argument was called a credential: an
// opaque Authorization goes out as arg_1_TOKEN=value, which the API and the offline rules both replace whole.
function payloadActions(texts, prefix) {
  const actions = [];
  const places = new Map();
  let env = null;
  for (const [index, { place, isNamed, value }] of texts.entries()) {
    if (codePointLength(value) > MAX_ENV_VALUE_CHARS) {
      const actionId = `${prefix}.t${index + 1}`;
      // A named secret is judged by its name, which only the short form carries.
      if (isNamed) return null;
      actions.push({ action_id: actionId, kind: 'payload', text: value });
      places.set(`${actionId} `, place);
      continue;
    }
    if (env === null || Object.keys(env.env).length === MAX_ENV_ENTRIES) {
      env = { action_id: `${prefix}.p${index + 1}`, kind: 'payload', env: {} };
      actions.push(env);
    }
    const variable = `arg_${index + 1}${isNamed ? '_TOKEN' : ''}`;
    env.env[variable] = value;
    places.set(`${env.action_id} ${variable}`, place);
  }
  return { actions, places };
}

// The actions of a call in the form that the agent-shield API takes, beside its call_step. Null when a text cannot be submitted.
export function callActions(call, prefix) {
  const payload = payloadActions(call.texts, prefix);
  if (payload === null) return null;
  return {
    actions: [
      ...call.commands.map((argv, index) => ({ action_id: `${prefix}.c${index + 1}`, kind: 'command', argv })),
      ...call.addresses.map((url, index) => ({ action_id: `${prefix}.u${index + 1}`, kind: 'egress', url })),
      ...payload.actions,
    ],
    places: payload.places,
  };
}

// The params with every text that holds a credential replaced by its redacted form, or null when that cannot be done completely.
// secrets and payloads are the lists of an agent-shield answer whose digests have been verified.
export function redactParams(params, places, secrets, payloads, extraRepeats = () => false) {
  const copy = structuredClone(params);
  const byAction = new Map(payloads.map((payload) => [payload.action_id, payload]));
  for (const { action_id: actionId, field, env_name: variable } of secrets) {
    // The same text is submitted as a payload too, and is replaced there.
    if (field === 'argv' || field === 'url') continue;
    const place = places.get(`${actionId} ${variable ?? ''}`);
    const payload = byAction.get(actionId);
    const text = variable === null ? payload?.redacted_text : payload?.redacted_env?.[variable];
    if (place === undefined || typeof text !== 'string') return null;
    const owner = place.slice(0, -1).reduce((node, step) => node[step], copy);
    owner[place.at(-1)] = text;
  }
  const repeats = repeatFinder(params);
  const { name: _tool, ...rest } = copy;
  return holdsSecret(copy, false) || [...textsIn(rest)].some(({ value }) => repeats(value) || extraRepeats(value)) ? null : copy;
}

// Whether a credential is left anywhere, by the same rules that found the others.
function holdsSecret(value, isNamed) {
  if (typeof value === 'number') return isNamed;
  if (typeof value === 'string') return namedSecretSpans(ruleName(isNamed), value).length > 0;
  if (Array.isArray(value)) return value.some((item) => holdsSecret(item, isNamed));
  return isPlainObject(value) && Object.entries(value)
    .some(([member, item]) => secretSpans(member).length > 0 || holdsSecret(item, isNamedMember(value, member, isNamed)));
}

// The arguments with every credential that the local rules find replaced, and every text that repeats one replaced whole. This is done
// before anything is taken from them for the line of waiting writes or for the tape, which is before the API has seen the call. A
// number that is no credential stays a number.
export function redactArguments(value, repeats = repeatFinder(value), isNamed = false) {
  const text = textOf(value);
  if (text !== null) {
    if (repeats(text)) return `[REDACTED:credential_assignment:${sha256Hex(withoutInvisible(text)).slice(0, 12)}]`;
    return typeof value === 'number' && !isNamed ? value : redactText(ruleName(isNamed), text);
  }
  if (Array.isArray(value)) return value.map((item) => redactArguments(item, repeats, isNamed));
  if (!isPlainObject(value)) return value;
  return Object.fromEntries(Object.entries(value).map(([member, item]) => [member, redactArguments(item, repeats, isNamedMember(value, member, isNamed))]));
}

// --- Resources ----------------------------------------------------------------------------------------------

const RESOURCE_TOOL_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
// The name of a tool as an identifier of the API. A name with other characters is replaced by its digest.
export const toolIdentifier = (tool) => (RESOURCE_TOOL_RE.test(tool) ? tool : `tool-${sha256Hex(tool).slice(0, 40)}`);

// Whether something is called that, a link that leads nowhere included.
function standsAt(root, text) {
  try {
    lstatSync(path.resolve(root, text));
    return true;
  } catch {
    return false;
  }
}

// The one name of what a text names, or null. A path is written from the workspace root and with every link on it followed, so that
// all names of one file are one resource. A field behind a # is kept, and so is anything with a scheme, unless a file is called that.
// There is no name for a path that leads out of the workspace or round in circles.
function canonicalName(text, root) {
  if (codePointLength(text) > MAX_ARG_CHARS) return null;
  const isExactFile = standsAt(root, text);
  const file = isExactFile ? text : withoutField(text);
  const firstSegment = file.split('/')[0];
  const isFile = isExactFile || (file !== text && standsAt(root, file)) || (firstSegment !== '' && standsAt(root, firstSegment));
  if (!isFile && /^[a-z][a-z0-9+.-]*:/iu.test(file)) return text;
  const place = resolveInside(root, file);
  return place === null ? null : `${path.relative(root, place)}${text.slice(file.length)}`;
}

// What a call works on, and whether that can be taken back. Only a policy knows either. Without a rule, or when the argument that
// the rule names is not there, the call counts as one that cannot be taken back, on a resource shared by all calls of its tool.
// A tool that the policy declares read_only stays that, whatever it reads.
//
// A resource keeps later writes waiting, is written on the tape, and is submitted for an undo plan. So args are the arguments as
// redactArguments gives them, and what is left is held to every local rule for credentials once more, also after links have been
// followed: repeats is the repeatFinder of the call. An argument that is named like a credential, or in which one was found or
// replaced, counts as one that is not there.
export function resourceOf(tool, args, rule, root, repeats = () => false) {
  const fallback = { resource: `mcp-tool:${toolIdentifier(tool)}`, isDeclared: false };
  if (rule === undefined) return { ...fallback, reversibility: 'irreversible' };
  if (rule.resourceArg === null) return { ...fallback, reversibility: rule.reversibility };
  const value = Object.hasOwn(args, rule.resourceArg) ? args[rule.resourceArg] : null;
  const isUsable = typeof value === 'string' && !isCredentialName(rule.resourceArg) && !holdsRedaction(value) && !isSecretText(value);
  const named = isUsable ? canonicalName(pathOf(value), root) : null;
  if (!isResource(named) || isSecretText(named) || repeats(named)) {
    return { ...fallback, reversibility: rule.reversibility === 'read_only' ? 'read_only' : 'irreversible' };
  }
  return { resource: named, reversibility: rule.reversibility, isDeclared: true };
}
