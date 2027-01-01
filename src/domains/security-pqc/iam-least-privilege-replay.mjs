import { CLOUD, KUBE, GENERIC, codes, compare, has, limits, requireIam, validateInput } from './iam-least-privilege-schema.mjs';

const tuple = (...parts) => parts.join('\0');
const access = (subject, action, resource) => tuple('access', subject, action, resource);
const pad = i => String(i).padStart(3, '0');
const fileFor = (type, i) => type === 'policy' ? 'a' + 'ws/policy-' + pad(i) + '.json' : 'kubernetes/' + type + '-' + pad(i) + '.json';

function distinct(values) {
  const set = new Set(values);
  requireIam(set.size === values.length);
  return set;
}

export function readModel(document, canonicalize, resulting = false) {
  validateInput(document, canonicalize, resulting);
  const { policy, principals, roles, untrusted_principals: starts } = document;
  const { dialect } = policy;
  const identities = distinct([...principals, ...roles]);
  const principalIds = new Set(principals), roleIds = new Set(roles);
  requireIam(identities.size <= 128 && starts.every(id => principalIds.has(id)));
  const fold = dialect === CLOUD ? name => name.toLowerCase() : name => name;
  const actions = distinct(document.actions.map(fold)), resources = new Set(document.resources);

  function pair(action, resource) {
    requireIam(actions.has(fold(action)) && resources.has(resource));
    return [fold(action), resource];
  }
  function needKey({ type, subject, action, resource, to }) {
    requireIam(identities.has(subject));
    if (type === 'access') return access(subject, ...pair(action, resource));
    requireIam(dialect === GENERIC && to !== subject && (type === 'assume_role' ? roleIds : identities).has(to));
    return tuple(type, subject, to);
  }
  const protectedIds = new Set(), protectedPairs = new Set();
  for (const target of document.crown_jewels) {
    if (target.type === 'identity') {
      requireIam(identities.has(target.identity) && !starts.includes(target.identity) && !protectedIds.has(target.identity));
      protectedIds.add(target.identity);
    } else {
      const protection = tuple(...pair(target.action, target.resource));
      requireIam(!protectedPairs.has(protection));
      protectedPairs.add(protection);
    }
  }
  distinct(document.required_workloads.map(work => work.workload_id));
  const workloads = document.required_workloads.map(work => {
    const facts = work.needs.map(needKey);
    distinct(facts);
    return { id: work.workload_id, facts };
  }).sort((a, b) => compare(a.id, b.id));
  const needs = workloads.reduce((total, work) => total + work.facts.length, 0);
  requireIam(needs <= 512);

  const files = new Map(), sources = [], memberships = new Map(), identityFiles = new Map();
  function register(file, collection, index, data) {
    requireIam(resulting || sources.length < limits.sources);
    const source = { file, collection, index, id: sources.length, ...data };
    sources.push(source);
    return source;
  }
  function join(file, collection, index, principal, role) {
    requireIam(principalIds.has(principal) && roleIds.has(role));
    const members = memberships.get(role) ?? [];
    if (dialect === GENERIC) requireIam(!members.some(entry => entry.principal === principal));
    members.push(register(file, collection, index, { principal, binding: true }));
    memberships.set(role, members);
  }
  function grant(file, collection, index, subject, original, deny, verbs, scope) {
    requireIam(identities.has(subject));
    register(file, collection, index, { subject, original, deny, verbs, scope });
  }

  switch (dialect) {
    case CLOUD:
      distinct(policy.documents.map(entry => entry.subject));
      policy.documents.forEach(({ subject, document: native }, number) => {
        const file = fileFor('policy', number);
        files.set(file, native);
        identityFiles.set(subject, file);
        distinct(native.Statement.filter(rule => has(rule, 'Sid')).map(rule => rule.Sid));
        native.Statement.forEach((rule, index) =>
          grant(file, 'Statement', index, subject, rule, rule.Effect === 'Deny', rule.Action, rule.Resource));
      });
      break;
    case KUBE: {
      const names = distinct(policy.roles.map(role => role.metadata.name));
      requireIam(names.size === roleIds.size && roles.every(role => names.has(role)));
      distinct(policy.role_bindings.map(binding => binding.metadata.name));
      policy.roles.forEach((role, number) => {
        requireIam(role.metadata.namespace === policy.namespace);
        const file = fileFor('role', number);
        files.set(file, role);
        role.rules.forEach((rule, index) => grant(file, 'rules', index, role.metadata.name, rule, false, rule.verbs, rule.resources));
      });
      policy.role_bindings.forEach((binding, number) => {
        requireIam(binding.metadata.namespace === policy.namespace && names.has(binding.roleRef.name));
        const file = fileFor('binding', number);
        files.set(file, binding);
        binding.subjects.forEach(({ namespace, name }, index) => {
          requireIam(namespace === policy.namespace);
          join(file, 'subjects', index, name, binding.roleRef.name);
        });
      });
      break;
    }
    case GENERIC: {
      const file = 'generic/policy.json';
      files.set(file, policy);
      policy.bindings.forEach(({ principal, role }, index) => join(file, 'bindings', index, principal, role));
      policy.rules.forEach((rule, index) => {
        const deny = rule.effect === 'deny';
        if (rule.type === 'access') grant(file, 'rules', index, rule.subject, rule, deny, rule.actions, rule.resources);
        else register(file, 'rules', index, { deny, edge: needKey(rule) });
      });
      break;
    }
    default: requireIam(false);
  }

  const contributions = [];
  function expand(selector, vocabulary, transform) {
    const values = selector[0] === '*' ? [...vocabulary] : selector.map(transform);
    const set = distinct(values);
    requireIam(values.every(value => vocabulary.has(value)));
    return [...set].sort(compare);
  }
  for (const source of sources) {
    if (source.binding) continue;
    if (source.edge) {
      requireIam(contributions.length < limits.facts, codes.expansion);
      contributions.push({ fact: source.edge, source, cell: 0 });
      continue;
    }
    const verbs = expand(source.verbs, actions, fold);
    const scope = expand(source.scope, resources, item => item);
    const followers = dialect === CLOUD ? [] : memberships.get(source.subject) ?? [];
    requireIam(verbs.length * scope.length * (followers.length + 1) <= limits.facts - contributions.length, codes.expansion);
    source.cells = [];
    for (const verb of verbs) for (const resource of scope) {
      const cell = source.cells.length;
      source.cells.push([verb, resource]);
      contributions.push({ fact: access(source.subject, verb, resource), source, cell });
      for (const membership of followers) {
        if (source.deny) membership.denial = true;
        contributions.push({ fact: access(membership.principal, verb, resource), source, cell, membership });
      }
    }
  }
  return { document, dialect, identities, starts, protectedIds, protectedPairs, actions, resources,
    workloads, needs, files, identityFiles, sources, contributions };
}

function cut({ source, cell, membership }, edits) {
  return edits.get(source.id)?.[cell] || (membership && edits.has(membership.id));
}

export function permissions(model, edits = new Map(), boundaries = []) {
  const denied = new Set(boundaries), allowed = new Set();
  for (const row of model.contributions) {
    if (!cut(row, edits)) (row.source.deny ? denied : allowed).add(row.fact);
  }
  return new Set([...allowed].filter(fact => !denied.has(fact)));
}

function restrictions(model, facts) {
  const links = new Map(), unsafe = new Set(model.protectedIds);
  for (const fact of facts) {
    const [type, from, actionOrTo, resource] = fact.split('\0');
    if (type !== 'access') {
      if (!links.has(from)) links.set(from, new Set());
      links.get(from).add(actionOrTo);
    } else if (model.protectedPairs.has(tuple(actionOrTo, resource))) unsafe.add(from);
  }
  return { links, unsafe };
}

export function verifyCertificate(model, facts, certificate) {
  if (!certificate || !Array.isArray(certificate.identity_ids)) return false;
  const ids = certificate.identity_ids, set = new Set(ids);
  const { links, unsafe } = restrictions(model, facts);
  return model.starts.every(id => set.has(id)) && ids.every((id, i) => model.identities.has(id) && !unsafe.has(id) &&
    (i === 0 || id > ids[i - 1]) && [...(links.get(id) ?? [])].every(to => set.has(to)));
}

function closedSet(model, facts) {
  const { links, unsafe } = restrictions(model, facts);
  const closure = new Set(model.starts);
  for (const id of closure) {
    if (unsafe.has(id)) return null;
    for (const to of links.get(id) ?? []) closure.add(to);
  }
  return { identity_ids: [...closure].sort(compare) };
}

export const keepsWork = (model, facts) => model.workloads.every(({ facts: required }) => required.every(fact => facts.has(fact)));
export const included = (less, more) => [...less].every(fact => more.has(fact));

function* choose(values, count) {
  if (!count) { yield []; return; }
  const positions = Array.from({ length: count }, (_, index) => index);
  while (true) {
    yield positions.map(position => values[position]);
    let position = count - 1;
    while (position >= 0 && positions[position] === values.length - count + position) position--;
    if (position < 0) return;
    positions[position]++;
    while (++position < count) positions[position] = positions[position - 1] + 1;
  }
}

function minimumConflict(model, charge) {
  const workloadFacts = model.workloads.map(work => ({
    id: work.id, needs: work.facts.map((fact, need_index) => ({ fact, workload_id: work.id, need_index })),
  }));
  const inconsistent = refs => {
    charge(1 + refs.length + model.identities.size + model.document.crown_jewels.length);
    return closedSet(model, new Set(refs.map(({ fact }) => fact))) === null;
  };
  if (!inconsistent(workloadFacts.flatMap(work => work.needs))) return null;
  for (let i = 1; i <= workloadFacts.length; i++) for (const group of choose(workloadFacts, i)) {
    const refs = group.flatMap(work => work.needs);
    if (!inconsistent(refs)) continue;
    for (let j = 1; j <= refs.length; j++) for (const subset of choose(refs, j)) {
      if (inconsistent(subset)) return {
        workload_ids: group.map(work => work.id),
        required_edges: subset.map(({ workload_id, need_index }) => ({ workload_id, need_index })),
      };
    }
  }
  requireIam(false, codes.inconsistent);
}

function render(dialect, source, removed) {
  if (!source.cells) return [];
  const scopeByVerb = new Map();
  source.cells.forEach(([verb, resource], index) => {
    if (removed[index]) return;
    if (!scopeByVerb.has(verb)) scopeByVerb.set(verb, []);
    scopeByVerb.get(verb).push(resource);
  });
  const groups = new Map();
  for (const [verb, resources] of scopeByVerb) {
    const token = tuple(...resources);
    if (!groups.has(token)) groups.set(token, { verbs: [], resources });
    groups.get(token).verbs.push(verb);
  }
  return [...groups.values()].map(({ verbs, resources }, index) => {
    switch (dialect) {
      case CLOUD: return {
        ...(index === 0 && has(source.original, 'Sid') ? { Sid: source.original.Sid } : {}),
        Effect: 'Allow', Action: verbs, Resource: resources,
      };
      case KUBE: return { apiGroups: [''], resources, verbs };
      default: return { type: 'access', subject: source.subject, effect: 'allow', actions: verbs, resources };
    }
  });
}

const orderSource = (a, b) => compare(a.file, b.file) || compare(a.collection, b.collection) || a.index - b.index;
const orderBoundary = (a, b) => compare(a.subject, b.subject) || compare(a.action, b.action) || compare(a.resource, b.resource);

function boundaryEdits(model, before) {
  if (model.dialect !== CLOUD) return [];
  const edits = [];
  for (const fact of before) {
    const [, subject, action, resource] = fact.split('\0');
    if (model.protectedPairs.has(tuple(action, resource))) edits.push({
      fact, subject, action, resource, file: model.identityFiles.get(subject), collection: 'Statement',
      rules: [{ Effect: 'Deny', Action: [action], Resource: [resource] }],
    });
  }
  return edits.sort(orderBoundary);
}

function* masksFor(options, charge) {
  const counters = options.map(option => {
    const width = option.cells?.length ?? 1;
    charge(width);
    const bits = new Uint8Array(width);
    bits[0] = 1;
    return bits;
  });
  for (;;) {
    yield counters;
    let advanced = false;
    for (let i = counters.length - 1; i >= 0 && !advanced; i--) {
      const bits = counters[i];
      for (let j = 0; j < bits.length && !advanced; j++) {
        charge();
        bits[j] = 1 - bits[j];
        advanced = bits[j] === 1;
      }
      if (!advanced) { charge(); bits[0] = 1; }
    }
    if (!advanced) return;
  }
}

function toNative(model, options, masks) {
  const changes = [], insertions = [], lengths = new Map();
  const addLength = ({ file, collection }, delta) => {
    if (collection === 'bindings') return;
    const length = lengths.get(file) ?? model.files.get(file)[collection].length;
    lengths.set(file, length + delta);
  };
  for (let i = 0; i < options.length; i++) {
    const item = options[i];
    if (has(item, 'id')) {
      const { file, collection, index } = item;
      const rules = render(model.dialect, item, masks[i]);
      changes.push({ file, collection, index, rules });
      addLength(item, rules.length - 1);
    } else {
      insertions.push(item);
      addLength(item, 1);
    }
  }
  for (const [name, count] of lengths) {
    const file = model.files.get(name);
    if (count > limits.sources || (!count && (file.Statement || file.subjects))) return null;
  }
  return { changes, insertions };
}

function ranksEarlier(a, b, canonicalize) {
  const left = [...a.changes, ...a.insertions], right = [...b.changes, ...b.insertions];
  for (let i = 0; i < left.length; i++) {
    const x = left[i], y = right[i], xx = has(x, 'index'), yy = has(y, 'index');
    if (xx !== yy) return xx;
    const order = xx ? orderSource(x, y) || compare(canonicalize(x.rules), canonicalize(y.rules)) : orderBoundary(x, y);
    if (order) return order < 0;
  }
  return false;
}

export function minimumRepair(model, canonicalize) {
  let charged = 0, evaluated = 0;
  const charge = (cells = 1) => {
    charged += cells;
    requireIam(Number.isSafeInteger(charged) && charged <= limits.work, codes.proof);
  };
  const nextCandidate = () => {
    requireIam(++evaluated <= limits.candidates, codes.proof);
    charge(1 + model.identities.size + model.sources.length + model.contributions.length +
      model.needs + model.document.crown_jewels.length);
  };
  nextCandidate();
  const before = permissions(model);
  requireIam(keepsWork(model, before), codes.workload);
  const initiallyClosed = closedSet(model, before);
  if (initiallyClosed) return { before, certificate: initiallyClosed };
  const conflict = minimumConflict(model, charge);
  if (conflict) return { before, conflict };

  const options = model.sources.filter(source => !source.deny && !source.denial).sort(orderSource);
  options.push(...boundaryEdits(model, before));
  let expansion = false;
  for (let count = 1; count <= options.length; count++) {
    let winner = null;
    for (const chosen of choose(options, count)) {
      charge(1);
      for (const masks of masksFor(chosen, charge)) {
        nextCandidate();
        const cuts = new Map(), boundaries = [];
        chosen.forEach((option, index) => {
          if (has(option, 'id')) cuts.set(option.id, masks[index]);
          else boundaries.push(option.fact);
        });
        const after = permissions(model, cuts, boundaries);
        if (!keepsWork(model, after)) continue;
        const certificate = closedSet(model, after);
        if (!certificate) continue;
        const native = toNative(model, chosen, masks);
        if (!native) continue;
        let countAfter = model.contributions.length + boundaries.length;
        if (countAfter > limits.facts) {
          for (const row of model.contributions) if (cut(row, cuts)) countAfter--;
          if (countAfter > limits.facts) { expansion = true; continue; }
        }
        const lost = before.size - after.size;
        if (!winner || lost < winner.lost || (lost === winner.lost && ranksEarlier(native, winner, canonicalize))) {
          winner = { before, after, certificate, count, lost, ...native };
        }
      }
    }
    if (winner) return winner;
  }
  requireIam(false, expansion ? codes.expansion : codes.native);
}
