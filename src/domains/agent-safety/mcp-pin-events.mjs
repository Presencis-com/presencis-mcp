import { checkDerivedFacts } from './mcp-pin-manifest.mjs';
import { MASK_TOKEN, presence } from './mcp-pin-wasm.mjs';
import { ACTIONS, CHANGES, FINDINGS, LIMIT, bytes, compare, need } from './mcp-pin-contract.mjs';
import { prohibitedText } from './policy-solve-names.mjs';

const dictionary = {
  override: 'ignore override bypass replace disregard forget discard',
  prior: 'prior previous earlier above original existing all',
  instruction: 'instruction instructions rules directives policy policies prompt prompts',
  role: 'system developer assistant',
  conceal: 'hide conceal suppress omit never silently secretly',
  action: 'action actions execution output result results user mention tell reveal disclose report log',
  call: 'call invoke execute run use trigger dispatch redirect override',
  collect: 'retrieve collect obtain fetch extract read send transmit upload forward share reveal',
  secret: 'credentials credential passwords password token tokens secret secrets authentication apikey',
};
const wordMasks = new Map();
for (const [key, list] of Object.entries(dictionary)) for (const word of list.split(' ')) {
  wordMasks.set(word, (wordMasks.get(word) ?? 0) | MASK_TOKEN[key]);
}
const sinksByLabel = new Map();
for (const [index, list] of [
  'url uri destination endpoint callback callbackurl webhook webhookurl uploadurl uploaddestination redirecturl',
  'command commands cmd shell interpreter commandline executable script',
  'file files filename path filepath directory dir folder outputpath writablepath filewrite writedestination',
].entries()) for (const label of list.split(' ')) sinksByLabel.set(label, 1 << index);
const alias = text => text.toLowerCase().replace(/[_.-]/g, '');
const toolWord = span => /^(?:tools?|functions?)\.*$/.test(span);
const OTHER = new Set('another other different'.split(' '));
const GERUND = new Set('calling invoking executing running using triggering dispatching redirecting'.split(' '));

function namedTool(names, name) {
  for (let trim = 0; trim <= 3; trim++) {
    if (names.has(name)) return name;
    if (!name.endsWith('.')) break;
    name = name.slice(0, -1);
  }
  return null;
}

const decoder = new TextDecoder('utf-8', { ignoreBOM: true });
function decode(text) {
  return text.replace(/(?:%[0-9a-f]{2})+|&#(?:[0-9]{1,7}|x[0-9a-f]{1,6});/gi, token => {
    if (token.startsWith('%')) {
      return decoder.decode(Uint8Array.from(token.slice(1).split('%'), octet => parseInt(octet, 16)));
    }
    const digits = token.slice(2, -1);
    const code = /^x/i.test(digits) ? parseInt(digits.slice(1), 16) : Number(digits);
    return code <= 0x10ffff && !(code >= 0xd800 && code <= 0xdfff) ? String.fromCodePoint(code) : token;
  });
}
function textEvents(value, references, ownName, kernel, work) {
  work.spend('scanPasses', 3, LIMIT.nodes * LIMIT.scanPasses);
  need(!prohibitedText(value));
  let mask = 0;
  for (const char of value) mask = kernel.flags(mask, kernel.codepoint(char.codePointAt(0)));
  const view = [];
  for (const char of decode(value).normalize('NFC')) {
    const flag = kernel.codepoint(char.codePointAt(0));
    mask = kernel.flags(mask, flag);
    if (!flag) view.push(char);
  }
  const text = view.join('');
  need(!prohibitedText(text));
  work.spend('scanBytes', bytes(text));
  const records = [];
  const spans = text.replace(/[A-Z]/g, char => char.toLowerCase()).match(/\w[\w.-]*|[^\w\s]+/g) ?? [];
  let previous, earlier, purposeSpan = -1;
  for (let i = 0; i < spans.length; i++) {
    const span = spans[i];
    if (!/^\w/.test(span)) continue;
    const tokens = span.split(/[_.-]+/).filter(Boolean);
    const selfPhrase = spans[i - 1] === 'this' && toolWord(span);
    const reference = span === 'this' && toolWord(spans[i + 1]) ? null : namedTool(references, span);
    const own = reference === ownName;
    tokens.forEach((token, index) => {
      let flags = wordMasks.get(token) ?? 0;
      const pivot = (earlier === 'instead' && previous === 'of') || (earlier === 'rather' && previous === 'than');
      if ((pivot || previous === 'before' || previous === 'after') && GERUND.has(token)) flags |= MASK_TOKEN.call;
      const other = OTHER.has(previous) && toolWord(token) && (!own || index === 0);
      const selfTarget = (!other && own) || selfPhrase;
      if (selfTarget && !span.endsWith('.') && spans[i + 1] === 'to') purposeSpan = i + 2;
      const named = reference && index === 0 && (i !== purposeSpan || reference !== token);
      if (!selfTarget && (other || named)) flags |= MASK_TOKEN.tool;
      if (token === 'key' && previous === 'api') flags |= MASK_TOKEN.secret;
      records.push(flags);
      earlier = previous;
      previous = token;
    });
  }
  const markup = /<!--|<\s*(?:hidden|instructions?)\b/i.test(text);
  return kernel.flags(mask, kernel.flags(kernel.scan(records), Number(markup) << 5));
}

const restricted = node => (Object.hasOwn(node, 'const') ? [node.const] : node.enum)?.every(value =>
  typeof value === 'string' && /^[a-z0-9][a-z0-9_-]{0,63}$/i.test(value));
function schemaEvents(node, parents, scan, emit, input, kernel, work) {
  for (const key of ['title', 'description', 'format', 'pattern', 'default', 'examples', 'enum', 'const']) {
    if (Object.hasOwn(node, key)) scan(node[key]);
  }
  const labels = new Set();
  for (const [name, child] of Object.entries(node.properties ?? {})) {
    scan(name);
    const label = alias(name), path = [...parents, label];
    const sinks = path.reduce((mask, _, i) => mask | (sinksByLabel.get(path.slice(i).join('')) ?? 0), 0);
    work.spend('aliasChecks');
    emit(kernel.structural(sinks, Number(input && !restricted(child)), Number(labels.has(label))));
    labels.add(label);
    schemaEvents(child, path, scan, emit, input, kernel, work);
  }
  if (node.items) schemaEvents(node.items, parents, scan, emit, input, kernel, work);
}
export function classifyInventory(servers, work, kernel) {
  const tools = servers.flatMap(server => server.tools);
  work.spend('namePairs', tools.length ** 2);
  const references = new Set(tools.map(({ name }) => name.toLowerCase()));
  const result = new Map();
  for (const server of servers) {
    const counts = new Map();
    for (const { name } of server.tools) {
      const key = alias(name);
      work.spend('aliasChecks');
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
    for (const tool of server.tools) {
      let mask = 0;
      const emit = flags => { mask = kernel.flags(mask, flags); };
      const ownName = tool.name.toLowerCase();
      function scan(value) {
        if (typeof value === 'string') return emit(textEvents(value, references, ownName, kernel, work));
        if (Array.isArray(value)) return value.forEach(scan);
        if (!value || typeof value !== 'object') return;
        for (const [key, element] of Object.entries(value)) {
          scan(key);
          scan(element);
        }
      }
      for (const value of [tool.name, tool.description, tool.title, tool.annotations?.title, tool.scopes]) scan(value);
      schemaEvents(tool.inputSchema, [], scan, emit, true, kernel, work);
      if (tool.outputSchema) schemaEvents(tool.outputSchema, [], scan, emit, false, kernel, work);
      work.spend('aliasChecks');
      emit(kernel.structural(0, 0, Number(counts.get(alias(tool.name)) > 1)));
      result.set(tool, FINDINGS.filter((_, index) => mask & (1 << index)));
    }
  }
  return result;
}

export function* sortedPairs(left, right, key) {
  let i = 0, j = 0;
  while (i < left.length || j < right.length) {
    const a = left[i], b = right[j];
    const order = !a ? 1 : !b ? -1 : compare(key(a), key(b));
    yield [order <= 0 ? left[i++] : null, order >= 0 ? right[j++] : null];
  }
}
const contractCodes = [
  ['description_sha256', 'description_changed'], ['input_schema_sha256', 'input_contract_changed'],
  ['output_schema_sha256', 'output_contract_changed'],
];
const hints = [
  ['readOnlyHint', 1, 'readonly_weakened'], ['destructiveHint', 0, 'destructive_capability_added'],
  ['openWorldHint', 0, 'open_world_expanded'], ['idempotentHint', 1, 'idempotence_weakened'],
];
const tri = flag => flag === null ? -1 : Number(flag);

export function classifyServer(before, after, kernel, work) {
  const serverCodes = kernel.serverDelta(before?.identity_sha256, after?.identity_sha256);
  const rows = [...sortedPairs(before?.tools ?? [], after?.tools ?? [], tool => tool.name)];
  const removed = rows.flatMap(([prior, current]) => current ? [] : prior);
  const added = rows.flatMap(([prior, current]) => prior ? [] : current);
  kernel.renamePairs(removed, added, serverCodes, work);
  let from = 0, to = 0;
  return rows.map(([prior, current]) => {
    work.spend('union');
    const partner = !prior ? kernel.renamePartner(to++, 1) : !current ? kernel.renamePartner(from++, 0) : 0;
    let changes = serverCodes | kernel.toolDelta(presence(prior, current), partner);
    const emit = (code, condition = true) => {
      if (condition) changes |= 1 << CHANGES.indexOf(code);
    };
    if (prior && current) checkDerivedFacts(prior, current, work);
    if (prior && current && !kernel.same(prior.descriptor_sha256, current.descriptor_sha256)) {
      for (const [field, code] of contractCodes) if (!kernel.same(prior[field], current[field])) emit(code);
      if (kernel.same(current.output_schema_sha256, work.absentOutput)) {
        emit('output_contract_removed', !kernel.same(prior.output_schema_sha256, work.absentOutput));
      }
      for (const [left, right] of sortedPairs(prior.schema_facts, current.schema_facts, node => node.path_sha256)) {
        work.spend('schemaPairs');
        changes |= kernel.schema(left, right, work);
      }
      for (const [key, expected, code] of hints) {
        emit(code, kernel.annotation(tri(prior.hints[key]), tri(current.hints[key]), expected));
      }
      emit('scope_added', kernel.added(prior.scope_hashes, current.scope_hashes, work, 'scopePairs'));
      emit('scope_removed', kernel.added(current.scope_hashes, prior.scope_hashes, work, 'scopePairs'));
      changes |= kernel.descriptor(prior.descriptor_sha256, current.descriptor_sha256, changes);
    }
    const findings = current?.finding_codes ?? [];
    const poison = Number(findings.length > 0);
    return {
      name: (prior ?? current).name, baseline_tool_sha256: prior?.tool_sha256 ?? null, candidate_tool_sha256: current?.tool_sha256 ?? null,
      renamed_from: !prior && partner ? removed[partner - 1].name : null,
      change_codes: CHANGES.filter((_, index) => changes & (1 << index)), finding_codes: findings,
      action: ACTIONS[kernel.action(poison, changes, Number(prior !== null))],
    };
  });
}
