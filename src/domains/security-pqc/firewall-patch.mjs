import { FORMAT, bytes, codes, ensure, limits, patchBundleSchema, shape, statements } from './firewall-schema.mjs';
import { interpret } from './firewall-interpret.mjs';
import { verifyRelation } from './firewall-equivalence.mjs';

export const digestOf = (value, { canonicalize, sha256Hex }) => sha256Hex(canonicalize(value));

function collectionOf(original, path) {
  let node = original;
  for (const key of path) node = node[key];
  return node;
}

export function reconstructPatch(model, document, requestDigest, helpers) {
  const { canonicalize } = helpers;
  const before = model.nativeRules;
  const after = collectionOf(document, model.path);
  const shared = Math.min(before.length, after.length);
  const same = (left, right) => canonicalize(left) === canonicalize(right);
  let front = 0, tail = 0;
  while (front < shared && same(before[front], after[front])) front++;
  while (tail < shared - front && same(before.at(-1 - tail), after.at(-1 - tail))) tail++;

  const pathFor = index => [''].concat(model.path, index).join('/');
  const json_patch = [{ op: 'test', path: '', value: model.document }];
  const commonEnd = shared - tail;
  for (let i = front; i < commonEnd; i++) {
    if (!same(before[i], after[i])) json_patch.push({ op: 'replace', path: pathFor(i), value: after[i] });
  }
  if (before.length > after.length) {
    for (let i = before.length - tail - 1; i >= commonEnd; i--) json_patch.push({ op: 'remove', path: pathFor(i) });
  } else {
    for (let i = commonEnd; i < after.length - tail; i++) json_patch.push({ op: 'add', path: pathFor(i), value: after[i] });
  }
  ensure(json_patch.length <= limits.instructions, codes.output);
  const patch = {
    format: FORMAT, dialect: model.dialect, doc_sha256: requestDigest, before_sha256: digestOf(model.document, helpers),
    after_sha256: digestOf(document, helpers), optimized_document: document, json_patch, ...statements,
  };
  ensure(bytes(canonicalize(patch)) <= limits.artifact, codes.output);
  return patch;
}

export function checkPatch(model, patch, helpers) {
  const { canonicalize } = helpers;
  ensure(shape(patch, patchBundleSchema) === 0, codes.inconsistent);
  const [precondition, ...changes] = patch.json_patch;
  const result = structuredClone(model.document);
  ensure(precondition.op === 'test' && precondition.path === '' && canonicalize(precondition.value) === canonicalize(result), codes.inconsistent);
  const collection = collectionOf(result, model.path);
  const prefix = '/' + model.path.join('/') + '/';
  for (const change of changes) {
    const indexText = change.path.slice(prefix.length);
    ensure(change.path.startsWith(prefix) && /^(?:0|[1-9][0-9]?)(?![\s\S])/u.test(indexText), codes.inconsistent);
    const index = Number(indexText);
    const inserting = change.op === 'add';
    ensure(index < collection.length || (inserting && index === collection.length), codes.inconsistent);
    if (inserting) collection.splice(index, 0, structuredClone(change.value));
    else if (change.op === 'replace') collection.splice(index, 1, structuredClone(change.value));
    else if (change.op === 'remove') collection.splice(index, 1);
    else ensure(false, codes.inconsistent);
  }
  ensure(canonicalize(result) === canonicalize(patch.optimized_document), codes.inconsistent);
  ensure(patch.before_sha256 === digestOf(model.document, helpers) && patch.after_sha256 === digestOf(result, helpers), codes.inconsistent);
  const modelAfter = interpret({ ...model.request, policy: { ...model.request.policy, document: result } }, canonicalize, true);
  verifyRelation(model, modelAfter);
}
