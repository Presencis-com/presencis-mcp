import { CLOUD, KUBE, already, patched, blocked, HONESTY, bytes, codes, compare, has, limits, matches,
  patchBundleSchema, requireIam } from './iam-least-privilege-schema.mjs';
import { included, keepsWork, minimumRepair, permissions, readModel, verifyCertificate } from './iam-least-privilege-replay.mjs';

const format = 'presencis-iam-patch-v1';
const declarations = { cloud_api_mutated: false, credentials_accessed: false };
const check = valid => requireIam(valid, codes.inconsistent);
export const digestOf = (value, helpers) => helpers.sha256Hex(helpers.canonicalize(value));

function diffText(file, from, to, canonicalize) {
  const pretty = doc => JSON.stringify(JSON.parse(canonicalize(doc)), null, 2).split('\n');
  const oldLines = pretty(from), newLines = pretty(to);
  const shared = Math.min(oldLines.length, newLines.length);
  let first = 0, matched = 0;
  for (; first < shared && oldLines[first] === newLines[first]; first++) {}
  if (first === oldLines.length && first === newLines.length) return '';
  for (; matched < shared - first && oldLines.at(-matched - 1) === newLines.at(-matched - 1); matched++) {}
  const oldEnd = oldLines.length - matched, newEnd = newLines.length - matched;
  const contextStart = Math.max(0, first - 3), contextEnd = Math.min(3, matched);
  function offset(end) {
    const size = end + contextEnd - contextStart;
    const start = size ? contextStart + 1 : contextStart;
    return size === 1 ? String(start) : start + ',' + size;
  }
  const lines = [
    '--- a/' + file, '+++ b/' + file, '@@ -' + offset(oldEnd) + ' +' + offset(newEnd) + ' @@',
  ];
  function emit(prefix, sequence, start, end) {
    for (let i = start; i < end; i++) lines.push(prefix + sequence[i]);
  }
  emit(' ', oldLines, contextStart, first);
  emit('-', oldLines, first, oldEnd);
  emit('+', newLines, first, newEnd);
  emit(' ', oldLines, oldEnd, oldEnd + contextEnd);
  return lines.join('\n') + '\n';
}

function withFiles(model, changed) {
  const { policy } = model.document;
  const docs = Array.from(model.files, ([name, original]) => changed.get(name) ?? original);
  switch (model.dialect) {
    case CLOUD: return { ...policy, documents: policy.documents.map(({ subject }, index) => ({ subject, document: docs[index] })) };
    case KUBE: return { ...policy, roles: docs.slice(0, policy.roles.length), role_bindings: docs.slice(policy.roles.length) };
    default: return docs[0];
  }
}

function instructionsFor(original, edits, boundaries) {
  const patch = [{ op: 'test', path: '', value: original }];
  const existing = [...edits].sort((a, b) => compare(a.collection, b.collection) || b.index - a.index);
  for (const { collection, index, rules } of existing) {
    const path = '/' + collection + '/' + index;
    patch.push(rules.length ? { op: 'replace', path, value: rules[0] } : { op: 'remove', path });
  }
  for (const { collection, rules } of edits) for (const value of rules.slice(1)) {
    patch.push({ op: 'add', path: '/' + collection + '/-', value });
  }
  for (const { collection, rules } of boundaries) for (const value of rules) {
    patch.push({ op: 'add', path: '/' + collection + '/-', value });
  }
  return patch;
}

export function reconstruct(model, repair, helpers) {
  const nativeByName = new Map(), files = [];
  const touched = new Set([...repair.changes, ...repair.insertions].map(edit => edit.file));
  requireIam(touched.size <= limits.files && repair.count <= limits.edits, codes.output);
  let size = 0;
  for (const name of [...touched].sort(compare)) {
    const original = model.files.get(name);
    const edits = repair.changes.filter(edit => edit.file === name);
    const boundaries = repair.insertions.filter(entry => entry.file === name);
    const to = { ...original };
    const instructions = instructionsFor(original, edits, boundaries);
    const collections = new Set([...edits, ...boundaries].map(edit => edit.collection));
    for (const collection of [...collections].sort(compare)) {
      const positions = new Map(edits.filter(edit => edit.collection === collection).map(edit => [edit.index, edit.rules]));
      to[collection] = original[collection].flatMap((value, index) => positions.has(index) ? positions.get(index).slice(0, 1) : [value]);
    }
    for (const { collection, rules } of edits) to[collection].push(...rules.slice(1));
    for (const { collection, rules } of boundaries) to[collection].push(...rules);
    requireIam(instructions.length <= limits.instructions, codes.output);
    const entry = {
      file: name, before_sha256: digestOf(original, helpers), after_sha256: digestOf(to, helpers),
      json_patch: instructions, unified_diff: diffText(name, original, to, helpers.canonicalize),
    };
    size += bytes(helpers.canonicalize(entry));
    requireIam(size <= limits.bundle, codes.output);
    files.push(entry);
    nativeByName.set(name, to);
  }
  const policy = withFiles(model, nativeByName);
  return {
    format, dialect: model.dialect, doc_sha256: digestOf(model.document, helpers),
    patched_policy_sha256: digestOf(policy, helpers), files, ...declarations,
  };
}

function applyInstructions(original, patch, canonicalize) {
  const [first, ...rest] = patch;
  check(first.op === 'test' && first.path === '' && canonicalize(original) === canonicalize(first.value));
  const result = structuredClone(original);
  const bounds = new Map(Object.keys(original).filter(name =>
    ['Statement', 'rules', 'subjects', 'bindings'].includes(name)).map(name => [name, original[name].length]));
  let adding = false;
  for (const instruction of rest) {
    const match = /^\/(Statement|rules|subjects|bindings)\/(0|[1-9][0-9]{0,2}|-)(?![\s\S])/u.exec(instruction.path);
    check(match && bounds.has(match[1]));
    const [, field, token] = match, array = result[field];
    const ruleField = field === 'rules' || field === 'Statement';
    if (instruction.op === 'add') {
      check(ruleField && token === '-');
      adding = true;
      array.push(instruction.value);
    } else {
      const index = Number(token);
      check(!adding && index < bounds.get(field));
      bounds.set(field, index);
      if (instruction.op === 'remove') array.splice(index, 1);
      else {
        check(instruction.op === 'replace' && ruleField);
        array[index] = instruction.value;
      }
    }
  }
  return result;
}

// The edit list supplies each appended fragment's original source coordinate.
function checkProvenance(model, repair) {
  for (const { file, collection, index, rules } of repair.changes) {
    const source = model.sources.find(entry => entry.file === file && entry.collection === collection && entry.index === index);
    check(source && !source.deny && !source.denial);
    if (!rules.length) continue;
    check(source.cells);
    const original = new Set(source.cells.map(cell => cell.join('\0')));
    const retained = new Set();
    for (const [fragment, rule] of rules.entries()) {
      const { Action, Resource, Effect, Sid, verbs, resources, actions, type, subject, effect } = rule;
      check(model.dialect === CLOUD ? Effect === 'Allow' && Sid === (fragment ? undefined : source.original.Sid)
        : model.dialect === KUBE ? model.files.get(file).kind === 'Role' && rule.apiGroups?.length === 1 && rule.apiGroups[0] === ''
          : type === 'access' && subject === source.subject && effect === 'allow');
      const aa = Action ?? verbs ?? actions, rr = Resource ?? resources;
      check(aa && rr && aa.length * rr.length < original.size);
      for (const action of aa) for (const resource of rr) {
        const cell = action + '\0' + resource;
        check(original.has(cell) && !retained.has(cell));
        retained.add(cell);
      }
    }
    check(retained.size < original.size);
  }
  for (const { subject, file, collection, action, resource, rules } of repair.insertions) {
    const fact = ['access', subject, action, resource].join('\0');
    check(model.dialect === CLOUD && model.identityFiles.get(subject) === file && collection === 'Statement' &&
      model.protectedPairs.has(action + '\0' + resource) && repair.before.has(fact) &&
      rules.length === 1 && rules[0].Effect === 'Deny' && !has(rules[0], 'Sid') &&
      rules[0].Action.length === 1 && rules[0].Action[0] === action &&
      rules[0].Resource.length === 1 && rules[0].Resource[0] === resource);
  }
}

export function inspectBundle(model, bundle, helpers, repair) {
  const { canonicalize } = helpers;
  check(matches(bundle, patchBundleSchema, canonicalize) && bytes(canonicalize(bundle)) <= limits.bundle &&
    bundle.dialect === model.dialect && bundle.doc_sha256 === digestOf(model.document, helpers));
  checkProvenance(model, repair);
  const changed = new Map();
  check(bundle.files.length === new Set([...repair.changes, ...repair.insertions].map(edit => edit.file)).size);
  let last = '';
  for (const file of bundle.files) {
    const original = model.files.get(file.file);
    check(file.file > last && original && file.before_sha256 === digestOf(original, helpers));
    last = file.file;
    const edits = repair.changes.filter(edit => edit.file === file.file);
    const boundaries = repair.insertions.filter(edit => edit.file === file.file);
    check((edits.length || boundaries.length) &&
      canonicalize(file.json_patch) === canonicalize(instructionsFor(original, edits, boundaries)));
    const result = applyInstructions(original, file.json_patch, canonicalize);
    check(file.after_sha256 === digestOf(result, helpers) && file.unified_diff === diffText(file.file, original, result, canonicalize));
    changed.set(file.file, result);
  }
  const policy = withFiles(model, changed);
  check(bundle.patched_policy_sha256 === digestOf(policy, helpers));
  return readModel({ ...model.document, policy }, canonicalize, true);
}

export function replaysPatch(model, repair, bundle, certificate, helpers) {
  const result = inspectBundle(model, bundle, helpers, repair);
  const after = permissions(result);
  return after.size === repair.after.size && included(after, repair.after) &&
    included(after, repair.before) && keepsWork(result, after) && verifyCertificate(result, after, certificate);
}

export function replay(document, helpers) {
  const { canonicalize } = helpers;
  const model = readModel(document, canonicalize);
  const repair = minimumRepair(model, canonicalize);
  const { conflict = null, certificate = null, count = 0 } = repair;
  const bundle = count ? reconstruct(model, repair, helpers) : null;
  if (bundle) check(replaysPatch(model, repair, bundle, certificate, helpers));
  else if (!conflict) check(verifyCertificate(model, repair.before, certificate));
  const doc_sha256 = digestOf(document, helpers);
  const body = {
    request_id: document.request_id, dialect: model.dialect, replay_input: document,
    identity_count: model.identities.size, action_count: model.actions.size, resource_count: model.resources.size,
    source_count: model.sources.length, target_count: document.crown_jewels.length, workload_count: model.workloads.length,
    expanded_permission_count: model.contributions.length, isolated_before: !bundle && !conflict,
    isolated_after: conflict ? null : true, all_workloads_preserved: conflict ? null : true,
    preserved_workload_count: conflict ? null : model.workloads.length, edit_count: count,
    lost_permission_count: conflict ? null : repair.lost ?? 0, isolation_certificate: certificate,
    conflict, patched_policy_sha256: conflict ? null : bundle?.patched_policy_sha256 ?? digestOf(document.policy, helpers),
    patch_bundle_sha256: bundle ? digestOf(bundle, helpers) : null, verdict: bundle ? patched : conflict ? blocked : already,
    ...declarations, honesty_boundary: HONESTY,
  };
  requireIam(bytes(canonicalize({ receipt: body, ...(bundle && { patch_bundle: bundle }) })) <= limits.response, codes.output);
  return { doc_sha256, body, bundle, model, repair };
}
