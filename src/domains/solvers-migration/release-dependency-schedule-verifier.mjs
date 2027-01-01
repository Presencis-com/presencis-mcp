const kind = 'release_dependency_schedule';
const schema = 'presencis-release-dependency-schedule-v1';
const path = '/v1/compute/release-dependency-schedule';
const exactIntCode = 'invalid_release_dependency_schedule_request';
const boundary = 'Exact for the submitted release steps, UTC horizon, dependencies, declared recovery actions, change windows and resource limits. Recovery assumes completed changes retain their declared reversal behavior. No deployment is executed, and operational compatibility is not independently established.';
const help = 'Find the earliest safe rollout, verify complete rollback, or prove a minimum blocking set.';
const limit = 'Up to 48 units, 96 explicit or effective dependencies, eight regions and 10,080 minutes. Canonical JSON limits are 16,384 B per request and 262,144 B per response. Exact search may exhaust its proof budget.';
const description = help + ' ' + limit + ' ' + boundary;
const proofMethod = 'exact_precedence_search_v1';
const maxMinute = 10080;
const maxUnits = 48;
const maxParallel = 200;
const maxEdges = 96;
const maxWeight = 200000;
const maxAtoms = maxEdges + 8 * 7 + 2 + 32 + maxUnits + 1;
const requestBytes = 16384;
const responseBytes = 262144;
const encoder = new TextEncoder();

const idPattern = '^[a-z][a-z0-9_-]{0,31}$(?![\\s\\S])';
const utcMinutePattern = '^20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:00Z$(?![\\s\\S])';
const instantPattern = '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z$(?![\\s\\S])';
const managedPattern = '^dev_[A-Za-z0-9_.-]{1,120}$(?![\\s\\S])';
const standalonePattern = '^(?!dev_|pub[_:])[A-Za-z0-9_.-]{1,128}$(?![\\s\\S])';
const integer = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const string = (pattern, minLength, maxLength) => ({ type: 'string', pattern, minLength, maxLength });
const literal = value => ({ const: value });
const choices = (...values) => ({ type: 'string', enum: values });
const nullable = shape => ({ anyOf: [shape, { type: 'null' }] });
const list = (items, maxItems, minItems = 0, unique = false) => ({
  type: 'array', items, maxItems, minItems, ...(unique && { uniqueItems: true }),
});
const record = properties => ({
  type: 'object', properties, required: Object.keys(properties), additionalProperties: false,
});

const id = { ...string(idPattern, 1, 32), not: choices('constructor', 'prototype', '__proto__') };
const minute = integer(0, maxMinute);
const positiveMinute = integer(1, maxMinute);
const waveNumber = integer(1, maxUnits);
const utcMinute = string(utcMinutePattern, 20, 20);
const instant = string(instantPattern, 24, 24);
const digest = string('^[0-9a-f]{64}$(?![\\s\\S])', 64, 64);
const flag = { type: 'boolean' };
const ring = integer(0, 7);
const unitKind = choices('stateless', 'stateful', 'schema');
const weight = integer(1, 1000);
const locks = list(id, 2, 0, true);
const limits = record({ max_parallel: integer(0, maxParallel), max_weight: integer(0, maxWeight) });
const interval = record({ start: minute, end: positiveMinute });
const region = record({ id, limits, windows: list(interval, 4, 1), blackouts: list(interval, 4, 0, true) });
const inverse = record({ action_id: id, compatible: flag, minutes: positiveMinute, windows: list(interval, 2) });
const unit = {
  ...record({
    id, service: id, region: id, ring, kind: unitKind, deploy_minutes: positiveMinute,
    soak_minutes: minute, weight, locks, rollback: nullable(inverse),
  }),
  oneOf: [
    { properties: { ring: literal(0), soak_minutes: positiveMinute } },
    { properties: { ring: integer(1, 7) } },
  ],
};
const requestShape = record({
  release_id: id, horizon_start: utcMinute, horizon_minutes: positiveMinute, limits,
  regions: list(region, 8, 1), units: list(unit, maxUnits, 1),
  dependencies: list(record({ before: id, after: id }), maxEdges, 0, true),
});

function freezeTree(value) {
  if (value !== null && typeof value === 'object') {
    Object.values(value).forEach(freezeTree);
    Object.freeze(value);
  }
  return value;
}

const sample = freezeTree({
  release_id: 'train-a', horizon_start: '2027-01-05T00:00:00Z', horizon_minutes: 60,
  limits: { max_parallel: 2, max_weight: 3 },
  regions: [
    { id: 'eu', limits: { max_parallel: 2, max_weight: 3 }, windows: [{ start: 0, end: 60 }],
      blackouts: [{ start: 5, end: 8 }] },
    { id: 'us', limits: { max_parallel: 2, max_weight: 3 }, windows: [{ start: 4, end: 60 }], blackouts: [] },
    { id: 'apac', limits: { max_parallel: 2, max_weight: 3 }, windows: [{ start: 0, end: 60 }], blackouts: [] },
  ],
  units: [
    { id: 'a', service: 'catalog', region: 'eu', ring: 0, kind: 'schema', deploy_minutes: 3, soak_minutes: 2,
      weight: 2, locks: ['database'], rollback: { action_id: 'undo-a', compatible: true, minutes: 2,
        windows: [{ start: 9, end: 20 }] } },
    { id: 'b', service: 'catalog', region: 'us', ring: 1, kind: 'stateless', deploy_minutes: 4, soak_minutes: 0,
      weight: 2, locks: [], rollback: { action_id: 'undo-b', compatible: true, minutes: 2,
        windows: [{ start: 9, end: 20 }] } },
    { id: 'c', service: 'shipping', region: 'apac', ring: 1, kind: 'stateful', deploy_minutes: 3, soak_minutes: 0,
      weight: 1, locks: ['database'], rollback: { action_id: 'undo-c', compatible: true, minutes: 1,
        windows: [{ start: 9, end: 20 }] } },
  ],
  dependencies: [{ before: 'a', after: 'c' }],
});
const caughtSample = JSON.parse(JSON.stringify(sample));
caughtSample.dependencies.push({ before: 'c', after: 'a' });
freezeTree(caughtSample);
const input = { ...requestShape, description, examples: [sample, caughtSample] };

const coreAtom = string('^(?:global_(?:weight|parallel)|(?:windows|lock|inverse|region_weight|region_parallel):[a-z][a-z0-9_-]{0,31}|edge:[a-z][a-z0-9_-]{0,31}:[a-z][a-z0-9_-]{0,31}|blackout:[a-z][a-z0-9_-]{0,31}:[0-9]{1,5}:[0-9]{1,5}|recovery_floor:[0-9]{1,5})$(?![\\s\\S])', 6, 70);
const coreShape = record({
  phase: choices('rollout', 'rollback'), minimum_cardinality: integer(1, maxAtoms),
  atoms: list(coreAtom, maxAtoms, 1, true),
});
const findingsShape = list(record({
  unit_id: id, reason: choices('missing_inverse', 'incompatible_inverse', 'unavailable_window'),
}), maxUnits);
const unsafeIds = list(id, maxUnits, 0, true);
const verdict = choices('optimal', 'infeasible', 'rollback_blocked');
const stepFields = {
  unit_id: id, region: id, start_minute: minute, finish_minute: positiveMinute,
  start_at: instant, finish_at: instant, weight, locks, prerequisite_ids: list(id, maxUnits, 0, true),
};
const rolloutStep = record({
  ...stepFields, service: id, ring, kind: unitKind, deployment_end_minute: positiveMinute, deployment_end_at: instant,
  rollback_action_id: id, rollback_wave: waveNumber,
});
const recoveryStep = record({ ...stepFields, action_id: id });
const wavesShape = step => list(record({
  wave: waveNumber, start_minute: minute, start_at: instant, steps: list(step, maxUnits, 1),
}), maxUnits);
const rolloutSchema = record({
  schema: literal('presencis-release-rollout-plan-v1'), release_id: id, doc_sha256: digest, verdict, executable: flag,
  horizon_start: utcMinute, makespan_minutes: nullable(positiveMinute), waves: wavesShape(rolloutStep),
  peak_parallel: nullable(waveNumber), peak_weight: nullable(integer(1, maxWeight)),
  blocking_core: nullable(coreShape),
});
const rollbackSchema = record({
  schema: literal('presencis-release-rollback-plan-v1'), release_id: id, doc_sha256: digest, verdict, executable: flag,
  coverage: nullable(literal('completed_dependency_closed_subsets')), recovery_assumption: literal('stop_and_drain'),
  recovery_not_before_minute: nullable(positiveMinute), finish_minute: nullable(positiveMinute),
  waves: wavesShape(recoveryStep), first_unsafe_wave: nullable(waveNumber), last_safe_wave: nullable(integer(0, maxUnits)),
  unsafe_wave_unit_ids: unsafeIds, unavailable_recoveries: findingsShape, blocking_core: nullable(coreShape),
});

const receiptProperties = {
  request: requestShape, release_id: id, verdict, honesty_boundary: literal(boundary),
  proof_method: literal(proofMethod), unit_count: waveNumber, effective_edge_count: integer(0, maxEdges),
  makespan_minutes: rolloutSchema.properties.makespan_minutes, rollout_wave_count: nullable(waveNumber),
  rollback_finish_minute: nullable(positiveMinute), rollback_wave_count: nullable(waveNumber),
  peak_parallel: rolloutSchema.properties.peak_parallel, peak_weight: rolloutSchema.properties.peak_weight,
  rollback_guaranteed: flag, shortest_cycle: nullable(list(id, maxUnits + 1, 2)),
  blocking_core: nullable(coreShape), first_unsafe_wave: rollbackSchema.properties.first_unsafe_wave,
  last_safe_wave: rollbackSchema.properties.last_safe_wave, unsafe_wave_unit_ids: unsafeIds,
  unavailable_recoveries: findingsShape, release_rollout_plan_sha256: digest, release_rollback_plan_sha256: digest,
};

const own = (value, key) => Object.hasOwn(value, key);
const plain = value => value !== null && typeof value === 'object' &&
  [Object.prototype, null].includes(Object.getPrototypeOf(value));
const compareText = (left, right) => left === right ? 0 : left < right ? -1 : 1;
const byName = (left, right) => compareText(left.id, right.id);
const byNumber = (left, right) => left - right;
const byStart = (left, right) => left.start - right.start || left.end - right.end;
const byteCount = value => encoder.encode(value).byteLength;

function requireProof(ok) {
  if (!ok) throw new Error('Release scheduling evidence is invalid or exceeds the proof budget');
}

// Validate the closed, inline structures before performing any arithmetic.
function conforms(value, contract, allowExtraRoot = false) {
  if (own(contract, 'const') && value !== contract.const) return false;
  if (contract.enum && !contract.enum.includes(value)) return false;
  switch (contract.type) {
    case 'null':
      if (value !== null) return false;
      break;
    case 'boolean':
      if (typeof value !== 'boolean') return false;
      break;
    case 'string':
      if (typeof value !== 'string' || value.length < (contract.minLength ?? 0) ||
          value.length > (contract.maxLength ?? Infinity) ||
          contract.pattern && !new RegExp(contract.pattern, 'u').test(value)) return false;
      break;
    case 'integer':
      if (!Number.isSafeInteger(value) || value < contract.minimum || value > contract.maximum) return false;
      break;
    case 'array':
      if (!Array.isArray(value) || value.length < contract.minItems || value.length > contract.maxItems ||
          Object.keys(value).length !== value.length) return false;
      for (let index = 0; index < value.length; index++) {
        if (!own(value, index) || !conforms(value[index], contract.items)) return false;
      }
      if (contract.uniqueItems && new Set(value.map(item => plain(item) ? JSON.stringify(item) : item)).size !== value.length) {
        return false;
      }
      break;
    case 'object':
      if (!plain(value) || contract.required.some(key => !own(value, key)) ||
          (!allowExtraRoot && Object.keys(value).length !== contract.required.length)) return false;
      break;
  }
  if (contract.properties && !Object.entries(contract.properties).every(([key, child]) =>
    !own(value, key) || conforms(value[key], child))) return false;
  if (contract.not && conforms(value, contract.not)) return false;
  if (contract.anyOf && !contract.anyOf.some(child => conforms(value, child))) return false;
  return !contract.oneOf || contract.oneOf.filter(child => conforms(value, child)).length === 1;
}

function checkedCalendar(windows, horizon, merged) {
  const ordered = [...windows].sort(byStart);
  let previous;
  for (const interval of ordered) {
    requireProof(interval.start < interval.end && interval.end <= horizon);
    if (previous) requireProof(merged ? byStart(previous, interval) !== 0 : previous.end <= interval.start);
    previous = interval;
  }
  return ordered;
}

function decodeDocument(doc, helpers, { allowExtraRoot = false } = {}) {
  requireProof(conforms(doc, requestShape, allowExtraRoot));
  const when = Date.parse(doc.horizon_start), horizon = doc.horizon_minutes;
  requireProof(Number.isFinite(when) && new Date(when).toISOString() === doc.horizon_start.slice(0, -1) + '.000Z');
  const regionIndex = new Map();
  for (const row of [...doc.regions].sort(byName)) {
    requireProof(!regionIndex.has(row.id));
    regionIndex.set(row.id, {
      ...row, windows: checkedCalendar(row.windows, horizon, false), blackouts: checkedCalendar(row.blackouts, horizon, true),
    });
  }
  const jobs = new Map(), inverses = new Set(), mutexes = new Set(), serviceRings = new Map();
  for (const row of [...doc.units].sort(byName)) {
    requireProof(!jobs.has(row.id) && regionIndex.has(row.region) && row.deploy_minutes + row.soak_minutes <= horizon);
    let undo = row.rollback;
    if (undo) {
      requireProof(!inverses.has(undo.action_id) && undo.minutes <= horizon);
      inverses.add(undo.action_id);
      undo = { ...undo, windows: checkedCalendar(undo.windows, horizon, false) };
    }
    if (!serviceRings.has(row.service)) serviceRings.set(row.service, new Map());
    const rings = serviceRings.get(row.service);
    if (!rings.has(row.ring)) rings.set(row.ring, new Map());
    const peers = rings.get(row.ring);
    requireProof(!peers.has(row.region));
    peers.set(row.region, row.id);
    row.locks.forEach(lock => mutexes.add(lock));
    requireProof(mutexes.size <= 32);
    jobs.set(row.id, { ...row, undo, locks: [...row.locks].sort(), forwardDuration: row.deploy_minutes + row.soak_minutes });
  }

  const edges = new Map();
  const add = (from, to, explicit) => {
    const key = from + ':' + to;
    if (edges.has(key)) {
      requireProof(!explicit);
      edges.get(key).ring = true;
      return;
    }
    requireProof(edges.size < maxEdges);
    edges.set(key, { from, to, explicit, ring: !explicit });
  };
  for (const { before, after } of doc.dependencies) {
    requireProof(jobs.has(before) && jobs.has(after));
    add(before, after, true);
  }
  for (const rings of serviceRings.values()) {
    const occupied = [...rings.keys()].sort(byNumber);
    for (let index = 1; index < occupied.length; index++) {
      const previous = rings.get(occupied[index - 1]), next = rings.get(occupied[index]);
      for (const from of previous.values()) for (const to of next.values()) add(from, to, false);
    }
  }
  const canonical = helpers.canonicalize(doc);
  requireProof(byteCount(canonical) <= requestBytes);
  return { doc, when, horizon, regionIndex, jobs, mutexes: [...mutexes].sort(), edges: [...edges.values()], canonical };
}

function shortestDirectedCycle(model, usage) {
  const exits = new Map([...model.jobs.keys()].map(id => [id, []]));
  const entries = new Map([...model.jobs.keys()].map(id => [id, []]));
  for (const { from, to } of model.edges) {
    exits.get(from).push(to);
    entries.get(to).push(from);
  }
  for (const row of exits.values()) row.sort();
  let shortest = null;
  for (const root of model.jobs.keys()) {
    // Reverse distance from each reachable unit back to this root.
    const distance = new Map([[root, 0]]);
    for (const [to, hops] of distance) {
      const neighbors = entries.get(to);
      usage.cycle += neighbors.length + 1;
      requireProof(usage.cycle <= 142400);
      for (const from of neighbors) if (!distance.has(from)) distance.set(from, hops + 1);
    }
    let next, length = Infinity;
    for (const to of exits.get(root)) {
      const hops = distance.get(to);
      if (hops !== undefined && hops + 1 < length) {
        length = hops + 1;
        next = to;
      }
    }
    if (next === undefined || shortest && length + 1 >= shortest.length) continue;
    const cycle = [root];
    while (next !== root) {
      cycle.push(next);
      const previous = next;
      next = exits.get(previous).find(to => distance.get(to) === distance.get(previous) - 1);
    }
    // Roots are ascending. The smallest member of a minimum cycle is its
    // canonical root and gets the first opportunity to win at this length.
    shortest = [...cycle, root];
  }
  return shortest;
}

function atomOrder(left, right) {
  const [type, subject, start, end] = left.split(':');
  const [otherType, otherSubject, otherStart, otherEnd] = right.split(':');
  return compareText(type, otherType) || compareText(subject, otherSubject) ||
    (type === 'blackout' ? Number(start) - Number(otherStart) || Number(end) - Number(otherEnd)
      : compareText(start, otherStart));
}

function describePhase(model, ids, notBefore = null) {
  const recovery = notBefore !== null;
  const rows = ids.map(id => model.jobs.get(id));
  const index = new Map(ids.map((id, rank) => [id, rank]));
  const durations = rows.map(row => recovery ? row.undo?.minutes ?? 1 : row.forwardDuration);
  const links = [];
  const atoms = ['global_parallel', 'global_weight'];
  for (const { from, to } of model.edges) {
    if (!index.has(from) || !index.has(to)) continue;
    const before = recovery ? to : from, after = recovery ? from : to;
    const name = 'edge:' + before + ':' + after;
    atoms.push(name);
    links.push({ before: index.get(before), after: index.get(after), name });
  }
  let intervals = 0;
  for (const [id, region] of model.regionIndex) {
    atoms.push('windows:' + id, 'region_weight:' + id, 'region_parallel:' + id);
    intervals += region.windows.length + region.blackouts.length;
    for (const { start, end } of region.blackouts) atoms.push('blackout:' + id + ':' + start + ':' + end);
  }
  for (const lock of model.mutexes) atoms.push('lock:' + lock);
  if (recovery) {
    atoms.push('recovery_floor:' + notBefore);
    for (const row of rows) {
      atoms.push('inverse:' + row.id);
      intervals += row.undo?.windows.length ?? 0;
    }
  }
  const memberships = rows.reduce((sum, row) => sum + row.locks.length, 0);
  return { model, rows, durations, links, atoms: atoms.sort(atomOrder), recovery, notBefore,
    nodeCost: 1 + rows.length + links.length + intervals + memberships + atoms.length };
}

function phaseView(phase, enabled) {
  const { model, recovery, notBefore } = phase;
  const requires = name => enabled === null || enabled.has(name);
  const unrestricted = [{ start: 0, end: model.horizon }];
  const regionRules = new Map([...model.regionIndex].map(([id, region]) => [id, {
    windows: requires('windows:' + id) ? region.windows : unrestricted,
    blackouts: region.blackouts.filter(({ start, end }) => requires('blackout:' + id + ':' + start + ':' + end)),
    weight: requires('region_weight:' + id) ? region.limits.max_weight : Infinity,
    count: requires('region_parallel:' + id) ? region.limits.max_parallel : Infinity,
  }]));
  return {
    lower: recovery && requires('recovery_floor:' + notBefore) ? notBefore : 0,
    links: phase.links.filter(link => requires(link.name)),
    regionRules,
    recoveryWindows: phase.rows.map(row => !recovery || !requires('inverse:' + row.id) ? unrestricted
      : row.undo?.compatible ? row.undo.windows : []),
    weight: requires('global_weight') ? model.doc.limits.max_weight : Infinity,
    count: requires('global_parallel') ? model.doc.limits.max_parallel : Infinity,
    locks: model.mutexes.filter(lock => requires('lock:' + lock)),
  };
}

function firstAllowed(rule, actionWindows, lower, duration) {
  for (const regional of rule.windows) for (const action of actionWindows) {
    let start = Math.max(lower, regional.start, action.start);
    const end = Math.min(regional.end, action.end);
    for (const blackout of rule.blackouts) {
      if (blackout.start >= start + duration || start + duration > end) break;
      if (blackout.end > start) start = blackout.end;
    }
    if (start + duration <= end) return start;
  }
  return null;
}

function place(phase, view, predecessors) {
  const starts = Array(phase.rows.length).fill(null), finishes = starts.slice();
  const visiting = new Uint8Array(phase.rows.length);
  function predecessorFirst(rank) {
    if (starts[rank] !== null) return true;
    if (visiting[rank]) return false;
    visiting[rank] = 1;
    let earliest = view.lower;
    for (const earlier of predecessors[rank]) {
      if (!predecessorFirst(earlier)) return false;
      earliest = Math.max(earliest, finishes[earlier]);
    }
    const duration = phase.durations[rank];
    const start = firstAllowed(view.regionRules.get(phase.rows[rank].region), view.recoveryWindows[rank], earliest, duration);
    if (start === null) return false;
    starts[rank] = start;
    finishes[rank] = start + duration;
    visiting[rank] = 0;
    return true;
  }
  for (let rank = 0; rank < starts.length; rank++) if (!predecessorFirst(rank)) return null;
  return { starts, finishes, finish: Math.max(...finishes) };
}

function inspectLoads(phase, view, time) {
  const boundaries = [...new Set([...time.starts, ...time.finishes])].sort(byNumber);
  let peakCount = 0, peakWeight = 0;
  const collect = (ranks, limit, weighted) => {
    const selected = [];
    let sum = 0;
    for (const rank of ranks) {
      selected.push(rank);
      sum += weighted ? phase.rows[rank].weight : 1;
      if (sum > limit) break;
    }
    return selected;
  };
  for (const boundaryTime of boundaries) {
    const active = [];
    const regional = new Map([...view.regionRules.keys()].map(id => [id, { ranks: [], weight: 0 }]));
    let weight = 0;
    phase.rows.forEach((row, rank) => {
      if (time.starts[rank] > boundaryTime || time.finishes[rank] <= boundaryTime) return;
      active.push(rank);
      weight += row.weight;
      const local = regional.get(row.region);
      local.ranks.push(rank);
      local.weight += row.weight;
    });
    if (weight > view.weight) return collect(active, view.weight, true);
    if (active.length > view.count) return collect(active, view.count, false);
    for (const [id, rule] of view.regionRules) {
      const local = regional.get(id);
      if (local.weight > rule.weight) return collect(local.ranks, rule.weight, true);
    }
    for (const [id, rule] of view.regionRules) {
      const { ranks } = regional.get(id);
      if (ranks.length > rule.count) return collect(ranks, rule.count, false);
    }
    for (const lock of view.locks) {
      const holders = active.filter(rank => phase.rows[rank].locks.includes(lock));
      if (holders.length > 1) return holders.slice(0, 2);
    }
    peakCount = Math.max(peakCount, active.length);
    peakWeight = Math.max(peakWeight, weight);
  }
  time.peakCount = peakCount;
  time.peakWeight = peakWeight;
  return null;
}

function dominates(known, candidate) {
  if (known === null) return false;
  if (known.finish !== candidate.finish) return known.finish < candidate.finish;
  for (let rank = 0; rank < candidate.starts.length; rank++) {
    if (candidate.starts[rank] !== known.starts[rank]) return known.starts[rank] < candidate.starts[rank];
  }
  return true;
}

function* separate(ranks) {
  for (const earlier of ranks) for (const later of ranks) if (earlier !== later) yield [earlier, later];
}

function provePlacement(phase, usage, enabled = null, anyFeasible = false, view = phaseView(phase, enabled)) {
  const parents = phase.rows.map(() => []);
  for (const { before, after } of view.links) parents[after].push(before);
  let incumbent = null;
  const stack = [{ branch: null }];
  while (stack.length) {
    const frame = stack.at(-1), depth = stack.length - 1;
    if (!frame.children) {
      usage.nodes++;
      usage.work += phase.nodeCost + depth;
      requireProof(usage.nodes <= 2048 && usage.work <= 131072 && depth <= 128);
      if (depth === 0 && phase.rows.some((row, rank) => {
        const region = view.regionRules.get(row.region);
        return row.weight > view.weight || row.weight > region.weight || view.count < 1 || region.count < 1 ||
          firstAllowed(region, view.recoveryWindows[rank], view.lower, phase.durations[rank]) === null;
      })) return null;
      const placed = place(phase, view, parents);
      if (placed !== null && !dominates(incumbent, placed)) {
        const needed = inspectLoads(phase, view, placed);
        if (needed === null) {
          incumbent = placed;
          if (anyFeasible) return incumbent;
        } else if (needed.length > 1) frame.children = separate(needed);
      }
    }
    const child = frame.children?.next();
    if (child && !child.done) {
      const [before, after] = child.value;
      // A precedence path would have prevented these units from overlapping.
      parents[after].push(before);
      stack.push({ branch: after });
    } else {
      if (frame.branch !== null) parents[frame.branch].pop();
      stack.pop();
    }
  }
  return incumbent;
}

function hasSerialInterval(phase) {
  const duration = phase.durations.reduce((sum, value) => sum + value, 0);
  const view = phaseView(phase, null);
  const usedRegions = new Set();
  const candidates = new Set([0]);
  for (const row of phase.rows) {
    const region = view.regionRules.get(row.region);
    if (view.count === 0 || region.count === 0 || row.weight > view.weight || row.weight > region.weight) return false;
    usedRegions.add(region);
  }
  for (const region of usedRegions) {
    for (const { start } of region.windows) candidates.add(start);
    for (const { end } of region.blackouts) candidates.add(end);
  }
  // The left endpoint of any common legal interval is a listed boundary.
  return [...candidates].some(start => [...usedRegions].every(region =>
    firstAllowed(region, [{ start: 0, end: phase.model.horizon }], start, duration) === start));
}

function* chooseAtoms(atoms, size) {
  const positions = Array.from({ length: size }, (_, index) => index);
  while (true) {
    yield positions.map(index => atoms[index]);
    let cursor = size - 1;
    while (cursor >= 0 && positions[cursor] === atoms.length - size + cursor) cursor--;
    if (cursor < 0) return;
    positions[cursor]++;
    for (let index = cursor + 1; index < size; index++) positions[index] = positions[index - 1] + 1;
  }
}

function proveCore(phase, usage, cycle) {
  const preferred = cycle?.slice(1).map((id, index) => 'edge:' + cycle[index] + ':' + id).sort(atomOrder);
  const result = atoms => ({ phase: phase.recovery ? 'rollback' : 'rollout', minimum_cardinality: atoms.length, atoms });
  if (preferred && hasSerialInterval(phase)) return result(preferred);
  const upper = preferred?.length ?? phase.atoms.length;
  for (let size = 1; size <= upper; size++) {
    if (preferred?.length === size) {
      requireProof(++usage.subsets <= 1024);
      return result(preferred);
    }
    for (const atoms of chooseAtoms(phase.atoms, size)) {
      requireProof(++usage.subsets <= 1024);
      if (provePlacement(phase, usage, new Set(atoms), true) === null) return result(atoms);
    }
  }
  throw new Error('No minimum release conflict could be verified');
}

function waveTable(schedule) {
  if (schedule === null) return [];
  return [...new Set(schedule.starts)].sort(byNumber).map(start => ({
    start, ranks: schedule.starts.flatMap((time, rank) => time === start ? [rank] : []),
  }));
}

function firstBadWave(model, ids, waves, rollout, usage) {
  let low = 0, high = waves.length;
  while (high - low > 1) {
    requireProof(++usage.prefixes <= 8);
    const middle = Math.floor((low + high) / 2);
    const ranks = new Set(waves.slice(0, middle).flatMap(wave => wave.ranks));
    const selected = ids.filter((_, rank) => ranks.has(rank));
    const floor = Math.max(...[...ranks].map(rank => rollout.finishes[rank]));
    const phase = describePhase(model, selected, floor);
    if (provePlacement(phase, usage, null, true) === null) high = middle;
    else low = middle;
  }
  return high;
}

function replay(model) {
  const usage = { cycle: 0, nodes: 0, work: 0, subsets: 0, prefixes: 0 };
  const ids = [...model.jobs.keys()];
  const phase = describePhase(model, ids);
  const rollout = provePlacement(phase, usage);
  let verdict = 'infeasible', rollback = null, cycle = null, core = null, firstUnsafe = null;
  const rollWaves = waveTable(rollout), findings = [];
  if (rollout === null) {
    cycle = shortestDirectedCycle(model, usage);
    core = proveCore(phase, usage, cycle);
  } else {
    const reverse = describePhase(model, ids, rollout.finish);
    const view = phaseView(reverse, null);
    rollback = provePlacement(reverse, usage, null, false, view);
    verdict = rollback === null ? 'rollback_blocked' : 'optimal';
    if (rollback === null) {
      reverse.rows.forEach((row, rank) => {
        if (row.undo === null) findings.push({ unit_id: row.id, reason: 'missing_inverse' });
        else if (!row.undo.compatible) findings.push({ unit_id: row.id, reason: 'incompatible_inverse' });
        else if (firstAllowed(view.regionRules.get(row.region), view.recoveryWindows[rank],
          view.lower, reverse.durations[rank]) === null) findings.push({ unit_id: row.id, reason: 'unavailable_window' });
      });
      firstUnsafe = firstBadWave(model, ids, rollWaves, rollout, usage);
      core = proveCore(reverse, usage, null);
    }
  }
  return { ids, rollout, rollback, verdict, rollWaves, undoWaves: waveTable(rollback), cycle, core, firstUnsafe, findings };
}

function reconstruct(model, helpers) {
  const result = replay(model);
  const { verdict, rollout, rollback, rollWaves, undoWaves, ids, cycle, core, firstUnsafe, findings } = result;
  const executable = verdict === 'optimal';
  const doc_sha256 = helpers.sha256Hex(model.canonical);
  const release_id = model.doc.release_id;
  const timing = {
    makespan_minutes: rollout?.finish ?? null,
    rollout_wave_count: rollout ? rollWaves.length : null,
    rollback_finish_minute: rollback?.finish ?? null,
    rollback_wave_count: rollback ? undoWaves.length : null,
    peak_parallel: rollout?.peakCount ?? null,
    peak_weight: rollout?.peakWeight ?? null,
  };
  const diagnosis = {
    first_unsafe_wave: firstUnsafe,
    last_safe_wave: firstUnsafe === null ? timing.rollout_wave_count : firstUnsafe - 1,
    unsafe_wave_unit_ids: firstUnsafe === null ? [] : rollWaves[firstUnsafe - 1].ranks.map(rank => ids[rank]),
    unavailable_recoveries: findings,
    blocking_core: core,
  };
  const artifactHeader = { release_id, doc_sha256, verdict, executable };
  const timestamp = at => new Date(model.when + 60_000 * at).toISOString();
  const actionWave = new Map();
  undoWaves.forEach(({ ranks }, index) => ranks.forEach(rank => actionWave.set(rank, index + 1)));

  const render = (table, recovery) => table.map(({ start, ranks }, index) => {
    const schedule = recovery ? rollback : rollout;
    return {
      wave: index + 1, start_minute: start, start_at: timestamp(start),
      steps: ranks.map(rank => {
        const id = ids[rank], row = model.jobs.get(id), finish = schedule.finishes[rank];
        const prerequisites = model.edges.flatMap(({ from, to }) =>
          recovery ? (id === from ? [to] : []) : (id === to ? [from] : [])).sort();
        const step = {
          unit_id: id, region: row.region, start_minute: start, finish_minute: finish,
          start_at: timestamp(start), finish_at: timestamp(finish), weight: row.weight,
          locks: row.locks, prerequisite_ids: prerequisites,
        };
        if (recovery) return { ...step, action_id: row.undo.action_id };
        const deployed = start + row.deploy_minutes;
        return {
          ...step, service: row.service, ring: row.ring + 0, kind: row.kind,
          deployment_end_minute: deployed, deployment_end_at: timestamp(deployed),
          rollback_action_id: row.undo.action_id, rollback_wave: actionWave.get(rank),
        };
      }),
    };
  });
  const release_rollout_plan = {
    schema: 'presencis-release-rollout-plan-v1', ...artifactHeader, horizon_start: model.doc.horizon_start,
    makespan_minutes: timing.makespan_minutes, waves: executable ? render(rollWaves, false) : [],
    peak_parallel: timing.peak_parallel, peak_weight: timing.peak_weight, blocking_core: core,
  };
  const release_rollback_plan = {
    schema: 'presencis-release-rollback-plan-v1', ...artifactHeader,
    coverage: executable ? 'completed_dependency_closed_subsets' : null,
    recovery_assumption: 'stop_and_drain', recovery_not_before_minute: timing.makespan_minutes,
    finish_minute: timing.rollback_finish_minute, waves: executable ? render(undoWaves, true) : [], ...diagnosis,
  };
  return {
    extra: { release_rollout_plan, release_rollback_plan },
    body: {
      kind, schema, doc_sha256, request: model.doc, release_id, verdict, honesty_boundary: boundary, proof_method: proofMethod,
      unit_count: ids.length, effective_edge_count: model.edges.length, ...timing, ...diagnosis,
      rollback_guaranteed: executable, shortest_cycle: cycle,
      release_rollout_plan_sha256: helpers.sha256Hex(helpers.canonicalize(release_rollout_plan)),
      release_rollback_plan_sha256: helpers.sha256Hex(helpers.canonicalize(release_rollback_plan)),
    },
  };
}

const managedTenant = string(managedPattern, 5, 124);
const standaloneTenant = string(standalonePattern, 1, 128);
const bodyProperties = { kind: literal(kind), schema: literal(schema), doc_sha256: digest, ...receiptProperties };
const envelopeProperties = {
  observed_at: instant,
  attestation_tier: choices('public_sandbox', 'sandbox_key', 'test_billing_sandbox', 'licensed_tier1'),
  production_audit_eligible: flag, key_id: digest, receipt_sha256: digest,
  signatures: record({
    ed25519: string('^[0-9a-f]{128}$(?![\\s\\S])', 128, 128),
    ml_dsa_65: string('^[0-9a-f]{6618}$(?![\\s\\S])', 6618, 6618),
  }),
};
const anonymousReceipt = record({ ...bodyProperties, ...envelopeProperties });
const keyedReceipt = record({
  ...anonymousReceipt.properties, tenant_id: { anyOf: [managedTenant, standaloneTenant] },
});

function checkSignedIntegers(receipt) {
  if (!plain(receipt) || !conforms(receipt, own(receipt, 'tenant_id') ? keyedReceipt : anonymousReceipt)) return false;
  const { request, verdict, blocking_core, makespan_minutes, rollout_wave_count, rollback_finish_minute,
    rollback_wave_count, peak_parallel, peak_weight, first_unsafe_wave, last_safe_wave } = receipt;
  const horizon = request.horizon_minutes;
  const inHorizon = windows => windows.every(({ start, end }) => start < end && end <= horizon);
  if (request.regions.some(region => !inHorizon(region.windows) || !inHorizon(region.blackouts)) ||
      request.units.some(row => row.deploy_minutes + row.soak_minutes > horizon ||
        row.rollback !== null && (row.rollback.minutes > horizon || !inHorizon(row.rollback.windows)))) return false;

  const rollout = [makespan_minutes, rollout_wave_count, peak_parallel, peak_weight];
  if (verdict === 'infeasible') {
    return blocking_core?.phase === 'rollout' &&
      [...rollout, rollback_finish_minute, rollback_wave_count, first_unsafe_wave, last_safe_wave]
        .every(value => value === null);
  }
  if (rollout.some(value => value === null) || makespan_minutes > horizon) return false;
  if (verdict === 'optimal') {
    return blocking_core === null && rollback_finish_minute !== null && rollback_finish_minute <= horizon &&
      rollback_wave_count !== null && first_unsafe_wave === null && last_safe_wave === rollout_wave_count;
  }
  return blocking_core?.phase === 'rollback' && rollback_finish_minute === null && rollback_wave_count === null &&
    first_unsafe_wave !== null && first_unsafe_wave <= rollout_wave_count && last_safe_wave === first_unsafe_wave - 1;
}

function validEnvelope(receipt) {
  const tier = receipt.attestation_tier;
  if (receipt.production_audit_eligible !== (tier === 'licensed_tier1')) return false;
  if (tier === 'public_sandbox' ? own(receipt, 'tenant_id')
    : !conforms(receipt.tenant_id, managedTenant) &&
      !(tier === 'licensed_tier1' && conforms(receipt.tenant_id, standaloneTenant))) return false;
  const observed = new Date(receipt.observed_at);
  return Number.isFinite(observed.valueOf()) && observed.toISOString() === receipt.observed_at;
}

function verifiedExpectation(receipt, helpers) {
  requireProof(checkSignedIntegers(receipt) && validEnvelope(receipt));
  requireProof(byteCount(helpers.canonicalize(receipt)) <= responseBytes);
  const model = decodeDocument(receipt.request, helpers);
  requireProof(helpers.sha256Hex(model.canonical) === receipt.doc_sha256);
  const { body, extra } = reconstruct(model, helpers);
  const claim = Object.fromEntries(Object.keys(bodyProperties).map(key => [key, receipt[key]]));
  requireProof(helpers.canonicalize(claim) === helpers.canonicalize(body));
  // Account for the longest grade and tenant combination used by the builder.
  const upperEnvelope = {
    ...receipt, attestation_tier: 'test_billing_sandbox', production_audit_eligible: false, tenant_id: 'x'.repeat(124),
  };
  requireProof(byteCount(helpers.canonicalize({ receipt: upperEnvelope, ...extra })) <= responseBytes);
  return extra;
}

export function checkReleaseDependencyScheduleReceipt(receipt, helpers) {
  try {
    verifiedExpectation(receipt, helpers);
    return true;
  } catch {
    return false;
  }
}

const bindingRefusal = 'Signed release schedule must match the submitted scheduling document.';
export function bindReleaseDependencySchedule(document, body, helpers) {
  const { canonical, doc } = decodeDocument(document, helpers, { allowExtraRoot: true });
  requireProof(canonical === body);
  if (Object.keys(doc).some(key => !own(requestShape.properties, key))) return () => bindingRefusal;
  const expectedId = doc.release_id;
  const expectedDigest = helpers.sha256Hex(canonical);
  return receipt => {
    try {
      if (plain(receipt) && receipt.kind === kind && receipt.schema === schema &&
          receipt.release_id === expectedId && receipt.doc_sha256 === expectedDigest &&
          helpers.canonicalize(receipt.request) === canonical) return null;
    } catch {
      // Malformed receipt data is a binding refusal.
    }
    return bindingRefusal;
  };
}

function mandatoryArtifact(field, contract) {
  const digestField = field + '_sha256';
  return {
    fields: { [field]: contract }, digestField, due: () => true,
    matches(receipt, supplied, helpers) {
      try {
        if (!plain(supplied) || !own(supplied, field) || !conforms(supplied[field], contract)) return false;
        const artifact = helpers.canonicalize(supplied[field]);
        if (byteCount(artifact) > responseBytes || helpers.sha256Hex(artifact) !== receipt[digestField]) return false;
        const expectation = verifiedExpectation(receipt, helpers);
        return artifact === helpers.canonicalize(expectation[field]);
      } catch {
        return false;
      }
    },
  };
}

const releaseDependencySchedule = {
  type: 'stateless', api: kind, units: 4,
  catalog: { name: 'Release Dependency Scheduler API', domain: 'Operations planning', note: help, limit },
  release: { keywords: ['release-dependency-schedule'], scopeNote: boundary, capabilityDomain: 'Operations planning' },
  operations: [{
    path, kind, schema, method: 'scheduleReleaseDependencies', tool: 'schedule_release_dependencies',
    command: 'schedule-release-dependencies', label: 'Release dependency schedule',
    parse: { exactNumbers: true, exactIntCode, responseExactNumbers: true },
    toolDescription: help, documentDescription: input.description, documentSchema: input,
    echoes: ['release_id'], bind: bindReleaseDependencySchedule,
    verifier: {
      graded: true,
      invariants: [{ description: 'prove the release schedule and both artifact commitments', holds: checkReleaseDependencyScheduleReceipt }],
      integers: [{ description: 'carry exact bounded scheduling integers', holds: checkSignedIntegers }],
      artifacts: [
        mandatoryArtifact('release_rollout_plan', rolloutSchema),
        mandatoryArtifact('release_rollback_plan', rollbackSchema),
      ],
    },
    cli: { help },
    release: { exampleFile: 'release-dependency-schedule.json', boundary },
  }],
};
export default releaseDependencySchedule;
