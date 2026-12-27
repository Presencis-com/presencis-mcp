// Readers for the package manifests and configuration files that the repository audit looks at.
// Only package names, ecosystems, and what stands for a version are taken from a manifest. A file that cannot be read completely is
// refused by name and never read in part, and a declaration that is not understood is reported beside the others.

import { isSecretText } from './mcp-config.mjs';
import { codePointLength } from './shield-rules.mjs';
import { isPlainObject, parseJsonStrict } from './verifier.mjs';

export const MAX_BOM_COMPONENTS = 1000;

// --- Configuration formats ----------------------------------------------------------------------------------

// JSON, or JSON with comments and trailing commas, which editors allow in their own configuration files.
export function parseJsonWithComments(text) {
  try {
    return parseJsonStrict(text);
  } catch {
    const bare = text.replace(/"(?:[^"\\]|\\.)*"|\/\/[^\n]*|\/\*[\s\S]*?\*\//gu, (match) => (match.startsWith('"') ? match : ' '));
    return parseJsonStrict(bare.replace(/"(?:[^"\\]|\\.)*"|,(?=\s*[}\]])/gu, (match) => (match === ',' ? '' : match)));
  }
}

const TOML_ESCAPES = new Map([['b', '\b'], ['t', '\t'], ['n', '\n'], ['f', '\f'], ['r', '\r'], ['"', '"'], ['\\', '\\']]);
const MAX_TOML_DEPTH = 32;

// TOML 1.0 tables, keys, strings, arrays, and inline tables. Numbers, booleans, and dates are read as one word each. Anything else
// throws, so a caller never sees half a file.
export function parseToml(source) {
  const text = source.replace(/^\ufeff/u, '');
  const root = Object.create(null);
  let pos = 0;
  let table = root;

  const fail = () => {
    throw new SyntaxError('invalid_toml');
  };
  const blanks = () => {
    while (text[pos] === ' ' || text[pos] === '\t') pos += 1;
  };
  const comment = () => {
    if (text[pos] !== '#') return;
    while (pos < text.length && text[pos] !== '\n') pos += 1;
  };
  // Blank space, comments, and line ends, wherever a value may continue on another line.
  const gap = () => {
    for (;;) {
      blanks();
      comment();
      if (text[pos] !== '\n' && text[pos] !== '\r') return;
      pos += 1;
    }
  };
  const endOfLine = () => {
    blanks();
    comment();
    if (text[pos] === '\r') pos += 1;
    if (pos < text.length && text[pos] !== '\n') fail();
    pos += 1;
  };
  const expect = (mark) => {
    if (!text.startsWith(mark, pos)) fail();
    pos += mark.length;
  };

  const unescape = (raw) => raw.replace(/\\(?:u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})|([\s\S])|$)/gu, (_, four, eight, plain) => {
    const digits = four ?? eight;
    if (digits === undefined) return TOML_ESCAPES.get(plain) ?? fail();
    const point = Number.parseInt(digits, 16);
    if (point > 0x10ffff || (point >= 0xd800 && point <= 0xdfff)) fail();
    return String.fromCodePoint(point);
  });
  const longString = (mark, escapes) => {
    pos += 3;
    if (text[pos] === '\r') pos += 1;
    if (text[pos] === '\n') pos += 1;
    const start = pos;
    while (!text.startsWith(mark, pos)) {
      if (pos >= text.length) fail();
      pos += escapes && text[pos] === '\\' ? 2 : 1;
    }
    // One or two quotation marks may stand directly before the closing three.
    let end = pos;
    while (end - pos < 2 && text[end + 3] === mark[0]) end += 1;
    const raw = text.slice(start, end);
    pos = end + 3;
    // A backslash at the end of a line joins it to the next one.
    return escapes ? unescape(raw.replace(/\\\\|\\[ \t]*\r?\n\s*/gu, (match) => (match === '\\\\' ? match : ''))) : raw;
  };
  const string = () => {
    const mark = text[pos];
    const escapes = mark === '"';
    if (text.startsWith(mark.repeat(3), pos)) return longString(mark.repeat(3), escapes);
    pos += 1;
    const start = pos;
    while (text[pos] !== mark) {
      if (pos >= text.length || text[pos] === '\n') fail();
      pos += escapes && text[pos] === '\\' ? 2 : 1;
    }
    const raw = text.slice(start, pos);
    pos += 1;
    return escapes ? unescape(raw) : raw;
  };

  const keyPath = () => {
    const parts = [];
    for (;;) {
      blanks();
      if (text[pos] === '"' || text[pos] === "'") parts.push(string());
      else {
        const bare = /[A-Za-z0-9_-]+/uy;
        bare.lastIndex = pos;
        parts.push(bare.exec(text)?.[0] ?? fail());
        pos = bare.lastIndex;
      }
      if (['__proto__', 'constructor', 'prototype'].includes(parts.at(-1))) fail();
      blanks();
      if (text[pos] !== '.') return parts;
      pos += 1;
    }
  };
  // The table under a name, or the newest one where the name holds an array of tables.
  const child = (node, name) => {
    if (!Object.hasOwn(node, name)) node[name] = Object.create(null);
    const held = Array.isArray(node[name]) ? node[name].at(-1) : node[name];
    return isPlainObject(held) ? held : fail();
  };
  const assign = (node, parts, value) => {
    const owner = parts.slice(0, -1).reduce(child, node);
    if (Object.hasOwn(owner, parts.at(-1))) fail();
    owner[parts.at(-1)] = value;
  };
  const member = (node, depth) => {
    const parts = keyPath();
    expect('=');
    blanks();
    assign(node, parts, value(depth));
  };

  function value(depth) {
    if (depth > MAX_TOML_DEPTH) fail();
    if (text[pos] === '"' || text[pos] === "'") return string();
    if (text[pos] === '[') {
      pos += 1;
      const list = [];
      for (;;) {
        gap();
        if (text[pos] === ']') break;
        list.push(value(depth + 1));
        gap();
        if (text[pos] === ',') pos += 1;
        else if (text[pos] !== ']') fail();
      }
      pos += 1;
      return list;
    }
    if (text[pos] === '{') {
      pos += 1;
      const inline = Object.create(null);
      blanks();
      while (text[pos] !== '}') {
        member(inline, depth + 1);
        blanks();
        if (text[pos] === '}') break;
        expect(',');
        blanks();
        if (text[pos] === '}') fail();
      }
      pos += 1;
      return inline;
    }
    const word = /(?:true|false|[+-]?(?:inf|nan)|[+-]?\d[0-9A-Za-z_.:+-]*(?: \d\d:\d\d[0-9.:Z+-]*)?)(?![0-9A-Za-z_])/uy;
    word.lastIndex = pos;
    const found = word.exec(text)?.[0] ?? fail();
    pos = word.lastIndex;
    if (found === 'true' || found === 'false') return found === 'true';
    const number = Number(found.replaceAll('_', ''));
    return Number.isFinite(number) ? number : found;
  }

  for (;;) {
    gap();
    if (pos >= text.length) return root;
    if (text[pos] !== '[') {
      member(table, 0);
    } else {
      const many = text.startsWith('[[', pos);
      pos += many ? 2 : 1;
      const parts = keyPath();
      expect(many ? ']]' : ']');
      const owner = parts.slice(0, -1).reduce(child, root);
      const name = parts.at(-1);
      if (many) {
        if (!Object.hasOwn(owner, name)) owner[name] = [];
        if (!Array.isArray(owner[name])) fail();
        table = Object.create(null);
        owner[name].push(table);
      } else table = child(owner, name);
    }
    endOfLine();
  }
}

// --- Package manifests --------------------------------------------------------------------------------------

export const MANIFEST_NAMES = Object.freeze([
  'package.json', 'package-lock.json', 'requirements.txt', 'pyproject.toml', 'Cargo.toml', 'go.mod',
]);

const NAME_RULES = Object.freeze({
  npm: /^(?:@[A-Za-z0-9~._-]{1,100}\/)?[A-Za-z0-9~._-]{1,214}$/u,
  pypi: /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$/u,
  cargo: /^[A-Za-z0-9_-]{1,64}$/u,
  golang: /^[A-Za-z0-9][A-Za-z0-9._~/-]{0,254}$/u,
});
const EXACT_VERSION_RE = /^v?\d[0-9A-Za-z.+_-]{0,63}$/u;
const MAX_CONSTRAINT_CHARS = 256;
// What may stand in place of one version. It is kept as it was written, so that two different constraints stay two. An address with a
// query is in none of these forms, because a query often carries a signature or a key.
const CONSTRAINT_FORMS = Object.freeze([
  /^[\^~<>=!|*]{0,3} ?v?\d[0-9A-Za-z.+_*, <>=!|^~-]*$/u,
  /^[*xX]$/u,
  // The name of a release channel, such as latest.
  /^[A-Za-z][A-Za-z0-9._-]{0,63}$/u,
  /^(?:workspace|catalog|npm|jsr|file|link|portal|patch|path|git|github|gitlab|bitbucket|gist):(?!\/\/)[^\\"`?\p{C}]*$/u,
  /^(?:git\+)?(?:https?|ssh|git|file):\/\/[^\\"`?\s\p{C}]+$/u,
  // A path, a repository as owner/name, and one as git@host:owner/name.
  /^(?:~|\.{1,2})?\/[^\\"`?\p{C}]*$/u,
  /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:#[^\\"`?\s\p{C}]+)?$/u,
  /^[A-Za-z0-9_.-]+@[A-Za-z0-9.-]+:[^\\"`?\s\p{C}]+$/u,
]);
const UNSUPPORTED = 'unsupported_constraint_format';

// Why a constraint cannot be repeated, or null.
function constraintRefusal(text) {
  if (typeof text !== 'string') return UNSUPPORTED;
  if (isSecretText(text)) return 'credential_in_constraint';
  return codePointLength(text) <= MAX_CONSTRAINT_CHARS && CONSTRAINT_FORMS.some((form) => form.test(text)) ? null : UNSUPPORTED;
}

function packageUrl(ecosystem, name, version) {
  const normalized = ecosystem === 'pypi' ? name.toLowerCase().replace(/[-_.]+/gu, '-') : name;
  const encoded = normalized.split('/').map(encodeURIComponent).join('/');
  return `pkg:${ecosystem}/${encoded}${version === null ? '' : `@${encodeURIComponent(version)}`}`;
}

// A declaration of which not even the name of the package can be told.
const unnamed = (refused) => ({ name: null, refused });

// One declared package. source is where it comes from when that is not a registry. Nothing stands for the version when none is
// given. refused says why what is given could not be taken over, and is null otherwise.
function declared(ecosystem, name, version = null, source = null) {
  if (typeof name !== 'string' || !NAME_RULES[ecosystem].test(name)) return unnamed('unsupported_package_name');
  const parts = [version, source].map((part) => (typeof part === 'string' ? part.trim() : part)).filter((part) => (part ?? '') !== '');
  const refused = parts.map(constraintRefusal).find((reason) => reason !== null) ?? null;
  const text = refused === null ? parts.join(' ') : '';
  // In npm, 1 and 1.x are ranges. Only all three numbers name one release.
  const exact = EXACT_VERSION_RE.test(text) && (ecosystem !== 'npm' || /^v?\d+\.\d+\.\d+/u.test(text)) ? text : null;
  return {
    ecosystem, name, exact: exact !== null, version: text === '' ? 'unspecified' : text, purl: packageUrl(ecosystem, name, exact), refused,
  };
}

// The source that a TOML table gives for a package, as one text: path:../lib, or git+https://example.com/lib.git#tag=v1.
function sourceOf(table) {
  if (table.workspace === true) return 'workspace:true';
  if (table.git !== undefined) {
    if (typeof table.git !== 'string') return table.git;
    const ref = ['branch', 'tag', 'rev'].filter((name) => table[name] !== undefined).map((name) => `${name}=${table[name]}`).join('&');
    return `${/^(?:https?|ssh|file):/u.test(table.git) ? 'git+' : ''}${table.git}${ref === '' ? '' : `#${ref}`}`;
  }
  const local = table.path ?? table.file;
  return typeof local === 'string' ? `path:${local}` : local ?? table.url ?? null;
}

const members = (value) => (isPlainObject(value) ? Object.entries(value) : []);

function readPackageJson(text) {
  const doc = parseJsonStrict(text);
  if (!isPlainObject(doc)) throw new SyntaxError('invalid_manifest');
  const packages = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']
    .flatMap((group) => members(doc[group]).map(([name, version]) => declared('npm', name, version)));
  return { subject: typeof doc.name === 'string' ? doc.name : null, packages };
}

function readPackageLock(text) {
  const doc = parseJsonStrict(text);
  if (!isPlainObject(doc)) throw new SyntaxError('invalid_manifest');
  if (isPlainObject(doc.packages)) {
    const packages = members(doc.packages).filter(([place, entry]) => place.includes('node_modules/') && isPlainObject(entry) && entry.link !== true)
      .map(([place, entry]) => declared('npm', typeof entry.name === 'string' ? entry.name : place.slice(place.lastIndexOf('node_modules/') + 13), entry.version));
    return { subject: null, packages };
  }
  const packages = [];
  const open = [doc.dependencies];
  while (open.length > 0) {
    for (const [name, entry] of members(open.pop())) {
      if (!isPlainObject(entry)) continue;
      packages.push(declared('npm', name, entry.version));
      open.push(entry.dependencies);
    }
  }
  return { subject: null, packages };
}

// name[extra]==1.2.3 ; marker
const PYTHON_REQUIREMENT_RE = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:\(?\s*((?:[~=!<>]=?=?\s*[0-9A-Za-z.*+_-]+\s*,?\s*)+)\)?)?\s*(?:;.*)?$/u;
// name[extra] @ address ; marker
const PYTHON_ADDRESS_RE = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*@\s*(\S+)\s*(?:;.*)?$/u;
function pythonRequirement(line) {
  if (line.length > 512) return unnamed(UNSUPPORTED);
  const match = PYTHON_REQUIREMENT_RE.exec(line);
  if (match !== null) {
    const constraint = (match[2] ?? '').replace(/\s+/gu, '');
    return declared('pypi', match[1], /^==[^*,]+$/u.test(constraint) ? constraint.slice(2) : constraint);
  }
  const [, name, address] = PYTHON_ADDRESS_RE.exec(line) ?? [];
  if (name !== undefined) return declared('pypi', name, address);
  // An address by itself names its package in the fragment, if it does so at all.
  const [bare] = line.split(/\s/u);
  const egg = /#(?:[^#]*&)?egg=([A-Za-z0-9][A-Za-z0-9._-]*)/u.exec(bare)?.[1];
  return egg === undefined ? unnamed(constraintRefusal(bare) ?? UNSUPPORTED) : declared('pypi', egg, bare);
}

// Most options say where to look for a package. These bring in packages or versions of their own. Neither kind of file is followed from
// here, so each is a gap, whatever its name is and whether or not it is there.
function requirementLine(line) {
  const [, option, rest] = /^(-e|--editable|-r|--requirement|-c|--constraint)(?:\s+|=)?(.*)$/u.exec(line) ?? [];
  if (option === undefined) return line.startsWith('-') ? [] : [pythonRequirement(line)];
  if (option === '-r' || option === '--requirement') return [unnamed('unfollowed_requirements_include')];
  if (option === '-c' || option === '--constraint') return [unnamed('unsupported_constraint_file')];
  // A dot is the project beside the file, which has a manifest of its own.
  return /^\.(?:\[[^\]]*\])?$/u.test(rest) ? [] : [pythonRequirement(rest)];
}

function readRequirements(text) {
  const packages = text.split(/\r?\n/u)
    .map((line) => line.replace(/(?:^|\s)#.*$/u, '').replace(/\s--hash=.*$/u, '').replace(/\\$/u, '').trim())
    .filter((line) => line !== '').flatMap(requirementLine);
  return { subject: null, packages };
}

function readPyproject(text) {
  const doc = parseToml(text);
  const listed = [doc.project?.dependencies, ...members(doc.project?.['optional-dependencies']).map(([, list]) => list),
    ...members(doc['dependency-groups']).map(([, list]) => list)];
  const poetry = doc.tool?.poetry;
  const tables = [poetry?.dependencies, poetry?.['dev-dependencies'], ...members(poetry?.group).map(([, group]) => group?.dependencies)];
  // One package can have a list of constraints, each for another version of Python.
  const poetryPackages = ([name, value]) => (Array.isArray(value) ? value : [value])
    .map((one) => (isPlainObject(one) ? declared('pypi', name, one.version, sourceOf(one)) : declared('pypi', name, one)));
  // A group that takes in another one names no package itself, and the other one is read as well.
  const isInclude = (entry) => isPlainObject(entry) && typeof entry['include-group'] === 'string';
  const subject = doc.project?.name ?? poetry?.name;
  return {
    subject: typeof subject === 'string' ? subject : null,
    packages: [
      ...listed.filter(Array.isArray).flat().filter((entry) => !isInclude(entry))
        .map((entry) => (typeof entry === 'string' ? pythonRequirement(entry.trim()) : unnamed(UNSUPPORTED))),
      ...tables.flatMap(members).filter(([name]) => name !== 'python').flatMap(poetryPackages),
    ],
  };
}

// A bare version is a caret range here, and only = names one release.
const cargoVersion = (text) => (/^=\s*\d/u.test(text) ? text.slice(1) : /^\d/u.test(text) ? `^${text}` : text);

function readCargo(text) {
  const doc = parseToml(text);
  const groups = (owner) => ['dependencies', 'dev-dependencies', 'build-dependencies'].map((group) => owner?.[group]);
  const tables = [...groups(doc), doc.workspace?.dependencies, ...members(doc.target).flatMap(([, target]) => groups(target))];
  const packages = tables.flatMap(members).map(([name, value]) => {
    const table = isPlainObject(value) ? value : { version: value };
    const version = typeof table.version === 'string' ? cargoVersion(table.version.trim()) : table.version;
    return declared('cargo', typeof table.package === 'string' ? table.package : name, version, sourceOf(table));
  });
  return { subject: typeof doc.package?.name === 'string' ? doc.package.name : null, packages };
}

function readGoMod(text) {
  const packages = [];
  let subject = null;
  let block = null;
  for (const raw of text.split(/\r?\n/u)) {
    const line = raw.replace(/\/\/.*$/u, '').trim();
    const opened = /^(\w+)\s*\($/u.exec(line);
    if (opened !== null) block = opened[1];
    else if (line === ')') block = null;
    else {
      const [verb, ...rest] = block === null ? line.split(/\s+/u) : [block, ...line.split(/\s+/u)];
      if (verb === 'module' && rest.length === 1) subject = rest[0].replaceAll('"', '');
      if (verb === 'require' && line !== '') {
        packages.push(rest.length === 2 ? declared('golang', rest[0].replaceAll('"', ''), rest[1]) : unnamed(UNSUPPORTED));
      }
    }
  }
  return { subject, packages };
}

const MANIFEST_READERS = new Map([
  ['package.json', readPackageJson], ['package-lock.json', readPackageLock], ['requirements.txt', readRequirements],
  ['pyproject.toml', readPyproject], ['Cargo.toml', readCargo], ['go.mod', readGoMod],
]);

// The name that a manifest gives its project, the packages it declares, and what could not be taken over: { name, reason } for each
// such declaration, with null for a name that is not known. A package whose constraint is refused is among the packages all the same.
// Throws when the file is not a valid one.
export function readManifest(name, text) {
  const { subject, packages } = MANIFEST_READERS.get(name)(text);
  return {
    subject,
    packages: packages.filter((entry) => entry.name !== null).map(({ refused: _refused, ...entry }) => entry),
    refused: packages.filter((entry) => entry.refused !== null).map((entry) => ({ name: entry.name, reason: entry.refused })),
  };
}

const byText = (left, right) => (left < right ? -1 : left > right ? 1 : 0);

// The property of a component that names a manifest which declares it. A component has one for each such manifest.
export const DECLARED_IN = 'presencis:declared_in';

// A CycloneDX 1.6 document of what the manifests declare. It holds names, versions, package URLs, and the manifest behind each one,
// and nothing else: no digest, no supplier, and no timestamp, so the same manifests always give the same document. packages is a
// list of what readManifest gives, each entry with the path of its manifest.
//
// Every version and every constraint is a component of its own: workspace:^ and workspace:* are two. A range is kept beside a release
// that a lock file names, because the two may come from projects that have nothing to do with each other. A package URL has no place
// for a constraint, so the reference of the component carries it.
export function buildDeclaredBom(subject, packages) {
  const unique = new Map();
  for (const { name, version, exact, purl, manifest } of packages) {
    const ref = exact ? purl : `${purl}#${encodeURIComponent(version)}`;
    const known = unique.get(ref) ?? { ref, name, version, purl, manifests: new Set() };
    known.manifests.add(manifest);
    unique.set(ref, known);
  }
  const sorted = [...unique.values()].sort((left, right) => byText(left.ref, right.ref));
  const components = sorted.slice(0, MAX_BOM_COMPONENTS).map(({ ref, name, version, purl, manifests }) => ({
    type: 'library', 'bom-ref': ref, name, version, purl, properties: [...manifests].map((value) => ({ name: DECLARED_IN, value })),
  }));
  return {
    omitted: sorted.length - components.length,
    document: {
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      version: 1,
      metadata: { component: { type: 'application', 'bom-ref': 'audited-repository', name: subject } },
      components,
    },
  };
}
