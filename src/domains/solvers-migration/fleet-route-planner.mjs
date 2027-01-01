const kind = 'fleet_route_planner';
const schema = 'presencis-fleet-route-planner-v1';
const path = '/v1/compute/fleet-route-planner';
const exactIntCode = 'invalid_fleet_route_planner_request';
const boundary = 'Exact for the submitted jobs, vehicles, travel data, arrival windows, capacities, qualifications and charges. Optimal and infeasible results require complete bounded search. Recovery uses only submitted permissions and resources. Actual road conditions, physical execution and rules outside the submitted model are not attested.';
const description = 'Find an exact dispatch or prove a shortfall and price permitted recovery. ' + boundary;
const maxBytes = 24576;
const maxBill = 24_492_000_000_000_000n;
const maxNodes = 4096;
const maxProbes = 8192;

const number = (maximum, minimum = 0) => ({ type: 'integer', maximum, minimum });
const array = (items, minItems, maxItems, uniqueItems) => ({
  type: 'array', items, minItems, maxItems, ...(uniqueItems ? { uniqueItems } : {}),
});
const object = (properties, ...optional) => ({
  type: 'object', additionalProperties: false, properties,
  required: Object.keys(properties).filter(member => !optional.includes(member)),
});
const identifier = maxLength => ({
  type: 'string', minLength: 1, maxLength, pattern: `^[A-Za-z0-9][A-Za-z0-9._:-]{0,${maxLength - 1}}$(?![\\s\\S])`,
});
const id = identifier(32);
const minute = number(2880);
const quantity = number(1_000_000_000);
const skillList = array(id, 0, 8, true);
const statuses = ['active', 'reserve', 'unavailable'];
const documentFields = object({
  problem_id: identifier(128),
  location_ids: array(id, 1, 16, true),
  travel_min: array(array(minute, 1, 16), 1, 16),
  distance_m: array(array(number(1_000_000), 1, 16), 1, 16),
  vehicles: array(object({
    vehicle_id: id, status: { type: 'string', enum: statuses },
    start_depot_id: id, end_depot_id: id, capacity_weight_g: quantity, capacity_volume_ml: quantity,
    shift_start_min: minute, shift_end_min: minute, max_drive_min: minute, max_duty_min: minute,
    skills: skillList, fixed_minor: quantity, minor_per_min: quantity, minor_per_km: quantity,
    max_overtime_min: number(240), overtime_extra_minor_per_min: quantity,
  }), 1, 4),
  jobs: array(object({
    job_id: id, location_id: id, weight_g: quantity, volume_ml: quantity, service_min: number(1440),
    earliest_min: minute, latest_min: minute, required_skills: skillList, priority: number(3, 1),
    pinned_vehicle_id: id, unpin_minor: quantity,
  }, 'pinned_vehicle_id', 'unpin_minor'), 1, 8),
}, 'problem_id');

const exampleVehicles = [
  ['A', 2, 'cold'], ['B', 1, 'lift'],
].map(([vehicle_id, capacity, skill]) => ({
  vehicle_id, status: 'active', start_depot_id: 'depot', end_depot_id: 'depot',
  capacity_weight_g: capacity, capacity_volume_ml: capacity, shift_start_min: 0, shift_end_min: 60,
  max_drive_min: 60, max_duty_min: 60, skills: [skill], fixed_minor: 10, minor_per_min: 1,
  minor_per_km: 2, max_overtime_min: 0, overtime_extra_minor_per_min: 0,
}));
const locations = ['depot', 'a', 'b', 'c'];
const example = {
  problem_id: 'dispatch-01', location_ids: locations,
  travel_min: locations.map(from => locations.map(to => from === to ? 0 : 5)),
  distance_m: locations.map(from => locations.map(to => from === to ? 0 : from === 'a' && to === 'b' ? 1501 : 1000)),
  vehicles: exampleVehicles,
  jobs: [
    ['a', 10, 10, ['cold'], 'A'], ['b', 25, 30, []], ['c', 8, 12, ['lift']],
  ].map(([job_id, earliest_min, latest_min, required_skills, pinned_vehicle_id]) => ({
    job_id, location_id: job_id, earliest_min, latest_min, required_skills, weight_g: 1, volume_ml: 1,
    service_min: 5, priority: 1, ...(pinned_vehicle_id && { pinned_vehicle_id }),
  })),
};
const shortage = { ...example, vehicles: [
  exampleVehicles[0], { ...exampleVehicles[1], status: 'unavailable' },
  { ...exampleVehicles[1], status: 'reserve', vehicle_id: 'C' },
] };
const input = { ...documentFields, description, examples: [example, shortage] };

const own = Object.hasOwn;
const plain = value => value !== null && typeof value === 'object' &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
const must = predicate => {
  if (!predicate) throw new Error('Invalid fleet route certificate');
};
const scalarOrder = (a, b) => a === b ? 0 : a < b ? -1 : 1;
function sequenceOrder(a, b) {
  for (let i = 0; i < a.length; i++) {
    if (i === b.length) return 1;
    const order = scalarOrder(a[i], b[i]);
    if (order !== 0) return order;
  }
  return a.length === b.length ? 0 : -1;
}

const patterns = new Map();
function readDocumentValue(value, spec) {
  switch (spec.type) {
    case 'integer':
      must(Number.isSafeInteger(value) && value >= spec.minimum && value <= spec.maximum);
      break;
    case 'string': {
      must(typeof value === 'string');
      if (spec.enum) must(spec.enum.includes(value));
      else {
        let regex = patterns.get(spec.pattern);
        if (!regex) {
          regex = new RegExp(spec.pattern, 'u');
          patterns.set(spec.pattern, regex);
        }
        must(regex.exec(value)?.[0] === value);
      }
      break;
    }
    case 'array':
      must(Array.isArray(value) && Object.getPrototypeOf(value) === Array.prototype &&
        value.length >= spec.minItems && value.length <= spec.maxItems &&
        Reflect.ownKeys(value).length === value.length + 1);
      for (let index = 0; index < value.length; index++) {
        const item = Object.getOwnPropertyDescriptor(value, index);
        must(item?.enumerable && own(item, 'value'));
        readDocumentValue(item.value, spec.items);
      }
      if (spec.uniqueItems) must(new Set(value).size === value.length);
      break;
    case 'object':
      must(plain(value) && spec.required.every(name => own(value, name)));
      for (const key of Reflect.ownKeys(value)) {
        const field = Object.getOwnPropertyDescriptor(value, key);
        must(own(spec.properties, key) && field.enumerable && own(field, 'value'));
        readDocumentValue(field.value, spec.properties[key]);
      }
      break;
    default:
      throw new Error('Unknown fleet input field type');
  }
}

function readModel(doc) {
  readDocumentValue(doc, documentFields);
  const { location_ids, travel_min, distance_m } = doc;
  const locate = new Map(location_ids.map((id, index) => [id, index]));
  const unused = new Set(location_ids);
  const allSkills = new Set();
  const position = id => {
    must(locate.has(id));
    unused.delete(id);
    return locate.get(id);
  };
  const ordered = (items, field) => {
    const rows = new Map();
    for (const item of items) {
      must(!rows.has(item[field]));
      rows.set(item[field], item);
    }
    return [...rows.keys()].sort().map(key => rows.get(key));
  };
  for (const legs of [travel_min, distance_m]) {
    must(legs.length === locate.size);
    legs.forEach((row, i) => must(row.length === locate.size && row[i] === 0));
  }
  const vehicles = ordered(doc.vehicles, 'vehicle_id').map(spec => {
    const { shift_start_min, shift_end_min, max_overtime_min, skills } = spec;
    must(shift_start_min < shift_end_min && shift_end_min + max_overtime_min <= 2880);
    skills.forEach(skill => allSkills.add(skill));
    return { spec, from: position(spec.start_depot_id), to: position(spec.end_depot_id), skills: new Set(skills) };
  });
  const byVehicle = new Map(vehicles.map((v, i) => [v.spec.vehicle_id, i]));
  const jobs = ordered(doc.jobs, 'job_id').map((spec, rank) => {
    const pin = own(spec, 'pinned_vehicle_id') ? byVehicle.get(spec.pinned_vehicle_id) : -1;
    must(pin !== undefined && (!own(spec, 'unpin_minor') || pin >= 0) && spec.earliest_min <= spec.latest_min);
    spec.required_skills.forEach(skill => allSkills.add(skill));
    return { spec, at: position(spec.location_id), rank, pin };
  });
  must(unused.size === 0 && allSkills.size <= 32);
  return { vehicles, jobs, travel: travel_min, metres: distance_m, limit: 1 << jobs.length };
}

const nominal = { names: ['nominal'], reserve: false, late: false, unpin: false };
const combined = { names: ['least_cost', 'least_change'], reserve: true, late: true, unpin: true };
const policies = {
  nominal, least_cost: combined, least_change: combined,
  overtime_only: { names: ['overtime_only'], reserve: false, late: true, unpin: false },
  extra_vehicle_only: { names: ['extra_vehicle_only'], reserve: true, late: false, unpin: false },
};
const recoveryNames = ['least_cost', 'least_change', 'overtime_only', 'extra_vehicle_only'];
const scoreOrder = {
  nominal: [0, 4], least_cost: [0, 1, 2, 3, 4], least_change: [1, 2, 3, 0, 4],
  overtime_only: [0, 3, 4], extra_vehicle_only: [0, 2, 4],
};
function precedes(a, b, mode) {
  if (b === undefined) return true;
  for (const i of scoreOrder[mode]) {
    if (a[i] !== b[i]) return a[i] < b[i];
  }
  return false;
}

function enabled(vehicle, permissions) {
  return vehicle.spec.status === 'active' || (permissions.reserve && vehicle.spec.status === 'reserve');
}

function scaled(value) {
  return 1000n * BigInt(value);
}

function rateCard(model, vehicle, order, departure, close, detail = false) {
  const v = vehicle.spec;
  let at = vehicle.from;
  let clock = departure, driven = 0, serviced = 0, waited = 0, distance = 0, weight = 0, volume = 0;
  let unpin = 0n;
  const stops = [];
  const released = [];
  for (const index of order) {
    const j = model.jobs[index];
    const leg = model.travel[at][j.at], meters = model.metres[at][j.at];
    const arrival = Math.max(clock + leg, j.spec.earliest_min);
    const wait = arrival - clock - leg;
    const servicedAt = arrival + j.spec.service_min;
    if (detail) stops.push({
      job_id: j.spec.job_id, location_id: j.spec.location_id, wait_min: wait,
      depart_min: clock + wait, drive_min: leg, distance_m: meters, arrival_min: arrival, service_end_min: servicedAt,
    });
    if (j.pin >= 0 && j.spec.pinned_vehicle_id !== v.vehicle_id) {
      released.push(j.spec.job_id);
      unpin += scaled(j.spec.unpin_minor);
    }
    clock = servicedAt;
    at = j.at;
    driven += leg;
    serviced += j.spec.service_min;
    waited += wait;
    distance += meters;
    weight += j.spec.weight_g;
    volume += j.spec.volume_ml;
  }
  const backMinutes = model.travel[at][vehicle.to], backMeters = model.metres[at][vehicle.to];
  clock += backMinutes;
  must(clock === close);
  const duty = close - departure, overtime = Math.max(0, close - v.shift_end_min);
  const price = {
    fixed_milli_minor: scaled(v.fixed_minor), duty_milli_minor: scaled(v.minor_per_min) * BigInt(duty),
    distance_milli_minor: BigInt(v.minor_per_km) * BigInt(distance + backMeters),
    overtime_milli_minor: scaled(v.overtime_extra_minor_per_min) * BigInt(overtime), release_milli_minor: unpin,
  };
  const bill = Object.values(price).reduce((sum, value) => sum + value, 0n);
  const extra = Number(v.status === 'reserve');
  const score = [bill, released.length, extra, overtime, order.map(rank => rank + 1).join('') + '9'];
  if (!detail) return score;
  return {
    extra, released,
    route: {
      vehicle_id: v.vehicle_id, start_depot_id: v.start_depot_id, end_depot_id: v.end_depot_id,
      departure_min: departure, stops, return_drive_min: backMinutes, return_distance_m: backMeters,
      return_min: close, drive_min: driven + backMinutes, service_min: serviced, wait_min: waited,
      duty_min: duty, overtime_min: overtime, distance_m: distance + backMeters, weight_g: weight, volume_ml: volume,
      cost: Object.fromEntries([...Object.entries(price), ['total_milli_minor', bill]].map(([k, n]) => [k, n.toString()])),
    },
  };
}

function lastDispatch(model, vehicle, ranks, finish) {
  // The earliest-arrival simulation is monotone in dispatch time. Search the
  // plateau ending at the earliest feasible return, subject to every deadline.
  const fits = dispatch => {
    let at = vehicle.from;
    let now = dispatch;
    for (const rank of ranks) {
      const { spec, at: destination } = model.jobs[rank];
      now = Math.max(now + model.travel[at][destination], spec.earliest_min);
      if (now > spec.latest_min) return false;
      now += spec.service_min;
      at = destination;
    }
    return now + model.travel[at][vehicle.to] <= finish;
  };
  let low = vehicle.spec.shift_start_min, high = finish;
  while (low < high) {
    const mid = (low + high + 1) >> 1;
    if (fits(mid)) low = mid;
    else high = mid - 1;
  }
  return low;
}

function scanRoutes(model, scope, meter) {
  const { jobs, vehicles, travel, limit } = model;
  const output = Object.fromEntries(scope.names.map(name => [name, []]));
  if (scope === combined) {
    output.overtime_only = [];
    output.extra_vehicle_only = [];
  }
  for (const [vehicleIndex, vehicle] of vehicles.entries()) {
    const v = vehicle.spec;
    const rows = Object.entries(output).map(([name, collection]) => {
      const map = new Map([[0, { score: [0n, 0, 0, 0, '9'] }]]);
      collection.push(map);
      return [name, map];
    });
    if (!enabled(vehicle, scope)) continue;
    const allowed = jobs.map(j => j.spec.required_skills.every(skill => vehicle.skills.has(skill)) &&
      (j.pin < 0 || j.pin === vehicleIndex || (scope.unpin && own(j.spec, 'unpin_minor'))));
    const maxReturn = v.shift_end_min + (scope.late ? v.max_overtime_min : 0);
    const root = { mask: 0, at: vehicle.from, finish: v.shift_start_min, drive: 0, service: 0, load: 0, space: 0, next: 0 };
    const frames = [root], order = [];
    must(meter.nodes < maxNodes);
    meter.nodes++;
    while (frames.length > 0) {
      const current = frames.at(-1);
      if (current.next === jobs.length) {
        frames.pop();
        order.pop();
        continue;
      }
      const rank = current.next++;
      const bit = 1 << rank;
      if (current.mask & bit) continue;
      must(meter.probes < maxProbes);
      meter.probes++;
      if (!allowed[rank]) continue;
      const { spec, at } = jobs[rank];
      const leg = travel[current.at][at];
      const arrival = Math.max(current.finish + leg, spec.earliest_min);
      const next = {
        mask: current.mask | bit, at, finish: arrival + spec.service_min, drive: current.drive + leg,
        service: current.service + spec.service_min, load: current.load + spec.weight_g,
        space: current.space + spec.volume_ml, next: 0,
      };
      if (next.load > v.capacity_weight_g || next.space > v.capacity_volume_ml ||
          next.drive > v.max_drive_min || next.drive + next.service > v.max_duty_min ||
          arrival > spec.latest_min || next.finish > maxReturn) continue;
      must(meter.nodes < maxNodes && next.mask < limit);
      meter.nodes++;
      frames.push(next);
      order.push(rank);
      const returnLeg = travel[at][vehicle.to];
      const end = next.finish + returnLeg;
      if (end > maxReturn || next.drive + returnLeg > v.max_drive_min) continue;
      const departure = lastDispatch(model, vehicle, order, end);
      if (end - departure > v.max_duty_min) continue;
      const score = rateCard(model, vehicle, order, departure, end);
      for (const [name, table] of rows) {
        const permission = policies[name];
        if ((!permission.unpin && score[1]) || (!permission.reserve && score[2]) || (!permission.late && score[3])) continue;
        if (precedes(score, table.get(next.mask)?.score, name)) table.set(next.mask, {
          score, order: order.slice(), departure, end,
        });
      }
    }
  }
  return output;
}

function displayObjective([bill, released, extra, overtime, ordering]) {
  must(bill >= 0n && bill <= maxBill);
  return {
    total_milli_minor: String(bill), released_pin_count: released, extra_vehicle_count: extra,
    overtime_min: overtime, route_key: ordering,
  };
}

function proveCoverage(model, routeMaps, mode) {
  const count = model.vehicles.length;
  const memo = Array.from({ length: count + 1 }, () => new Map());
  const joins = Array(count).fill(0);
  const initial = { score: [0n, 0, 0, 0, ''] };
  const join = (a, b) => a.map((value, i) => value + b[i]);
  function optimal(stage, target) {
    if (stage === 0) return target === 0 ? initial : null;
    const cache = memo[stage];
    if (cache.has(target)) return cache.get(target);
    let best = null;
    for (let take = 0; ; take = (take - target) & target) {
      const route = routeMaps[stage - 1].get(take);
      const before = route && optimal(stage - 1, target ^ take);
      if (before) {
        joins[stage - 1]++;
        const score = join(before.score, route.score);
        if (precedes(score, best?.score, mode)) best = { score, route, before };
      }
      if (take === target) break;
    }
    cache.set(target, best);
    return best;
  }
  const masks = Array.from({ length: model.limit }, (_, mask) => mask);
  const final = masks.map(mask => optimal(count, mask));
  // Taking the empty route is always legal, so every earlier state has been visited.
  const rows = model.vehicles.map((v, index) => ({
    vehicle_id: v.spec.vehicle_id,
    route_masks: masks.map(mask => routeMaps[index].has(mask) ? '1' : '0').join(''),
    reachable_masks: masks.map(mask => memo[index + 1].get(mask) ? '1' : '0').join(''),
    joins: joins[index],
  }));
  return { final, certificate: { rows, full_optimum: final.at(-1) ? displayObjective(final.at(-1).score) : null } };
}

function lossAt(jobs, mask) {
  const missing = [];
  const tiers = [0, 0, 0];
  for (const j of jobs) {
    if (mask & (1 << j.rank)) continue;
    missing.push(j.spec.job_id);
    tiers[j.spec.priority - 1]++;
  }
  return { missing, tiers };
}

function schedule(model, mask, entry) {
  const chosen = [];
  for (let row = entry; row.route; row = row.before) chosen.unshift(row.route);
  const routes = [], extra_vehicle_ids = [], releases = [];
  chosen.forEach((pick, index) => {
    if (!pick.order) return;
    const v = model.vehicles[index];
    const detail = rateCard(model, v, pick.order, pick.departure, pick.end, true);
    routes.push(detail.route);
    if (detail.extra) extra_vehicle_ids.push(v.spec.vehicle_id);
    releases.push(...detail.released);
  });
  const { missing, tiers } = lossAt(model.jobs, mask);
  return {
    routes, unassigned_job_ids: missing, unassigned_by_tier: tiers, released_job_ids: releases.sort(),
    extra_vehicle_ids, objective: displayObjective(entry.score),
  };
}

function minTravel(matrix) {
  // Directed shortest paths are used only for optimistic evidence.
  return matrix.map((_, source) => {
    const best = matrix[source].slice();
    const pending = new Set(best.keys());
    while (pending.size) {
      let vertex;
      for (const i of pending) if (vertex === undefined || best[i] < best[vertex]) vertex = i;
      pending.delete(vertex);
      for (const i of pending) best[i] = Math.min(best[i], best[vertex] + matrix[vertex][i]);
    }
    return best;
  });
}

function explainSingleton(model, j, permission, shortest) {
  const job = j.spec;
  const pin = j.pin >= 0 && !(permission.unpin && own(job, 'unpin_minor')) ? job.pinned_vehicle_id : null;
  let progress = 0;
  const checks = model.vehicles.map(vehicle => {
    const v = vehicle.spec;
    const out = model.travel[vehicle.from][j.at];
    const back = model.travel[j.at][vehicle.to];
    const earliest = Math.max(job.earliest_min, v.shift_start_min + shortest[vehicle.from][j.at]);
    const arrives = Math.max(job.earliest_min, v.shift_start_min + out);
    const returns = arrives + job.service_min + back;
    const tests = [
      [pin !== null && pin !== v.vehicle_id, 'pin'],
      [v.status === 'unavailable', 'unavailable'],
      [!permission.reserve && v.status === 'reserve', 'reserve'],
      [job.required_skills.some(skill => !vehicle.skills.has(skill)), 'skill'],
      [job.weight_g > v.capacity_weight_g, 'weight'],
      [job.volume_ml > v.capacity_volume_ml, 'volume'],
      [arrives > job.latest_min, 'window'],
      [out + back > v.max_drive_min, 'drive'],
      [out + back + job.service_min > v.max_duty_min, 'duty'],
      [returns > v.shift_end_min + (permission.late ? v.max_overtime_min : 0), 'return'],
    ];
    const failed = tests.findIndex(([fails]) => fails);
    must(failed >= 0);
    const stage = failed < 3 ? 0 : failed === 3 ? 1 : failed <= 5 ? 2 : earliest > job.latest_min ? 3 : 4;
    progress = Math.max(progress, stage);
    return { vehicle_id: v.vehicle_id, rule: tests[failed][1],
      earliest_bound_min: earliest, direct_arrival_min: arrives, direct_return_min: returns };
  });
  const diagnoses = ['fleet_unavailable', 'skill_shortfall', 'capacity_shortfall', 'unreachable_window', 'route_limits'];
  return { reason: pin === null ? diagnoses[progress] : 'pin_conflict', job_ids: [job.job_id],
    max_covered: 0, pinned_vehicle_id: pin, vehicle_checks: checks };
}

function conflictIndex(model, final, permission) {
  const reachable = [];
  final.forEach((entry, mask) => { if (entry) reachable.push(mask); });
  const contained = new Set([0]);
  const open = reachable.slice();
  while (open.length) {
    const mask = open.pop();
    if (contained.has(mask)) continue;
    contained.add(mask);
    for (const { rank } of model.jobs) if (mask & (1 << rank)) open.push(mask ^ (1 << rank));
  }
  const missing = [];
  for (let mask = 1; mask < model.limit; mask++) {
    if (!contained.has(mask)) missing.push({
      mask, jobs: model.jobs.filter(j => mask & (1 << j.rank)),
    });
  }
  missing.sort((a, b) => a.jobs.length - b.jobs.length ||
    sequenceOrder(a.jobs.map(j => j.rank), b.jobs.map(j => j.rank)));
  let shortest;
  return (allowed, required) => {
    const selected = missing.find(entry => !(entry.mask & ~allowed) && (entry.mask & required) === required);
    must(selected !== undefined);
    if (selected.jobs.length === 1) {
      shortest ??= minTravel(model.travel);
      return explainSingleton(model, selected.jobs[0], permission, shortest);
    }
    const maximum = reachable.reduce((best, mask) =>
      Math.max(best, selected.jobs.filter(j => mask & (1 << j.rank)).length), 0);
    must(maximum === selected.jobs.length - 1);
    return { reason: 'joint_fleet_shortfall', job_ids: selected.jobs.map(j => j.spec.job_id), max_covered: maximum };
  };
}

function bestPartial(model, cells, diagnose) {
  let winner, covered = 0;
  cells.forEach((entry, mask) => {
    if (!entry) return;
    const { missing, tiers } = lossAt(model.jobs, mask);
    const rank = [missing.length, ...tiers, ...entry.score];
    if (winner === undefined || sequenceOrder(rank, winner) < 0) {
      winner = rank;
      covered = mask;
    }
  });
  const conflicts = [];
  for (const job of model.jobs) {
    const pending = 1 << job.rank;
    if (!(covered & pending)) conflicts.push({ job_id: job.spec.job_id, witness: diagnose(covered | pending, pending) });
  }
  return { plan: schedule(model, covered, cells[covered]), unassigned_conflicts: conflicts };
}

function recreate(model) {
  const counter = { nodes: 0, probes: 0 };
  const base = proveCoverage(model, scanRoutes(model, nominal, counter).nominal, 'nominal');
  const proof = { method: 'route_subset_dp_v1', nominal: { ...counter, table: base.certificate }, recovery: null };
  const all = model.limit - 1;
  if (base.final[all]) return { verdict: 'optimal', plan: schedule(model, all, base.final[all]), proof };
  const diagnose = conflictIndex(model, base.final, nominal);
  const witness = diagnose(all, 0);
  const partial = bestPartial(model, base.final, diagnose);
  const recovery = scanRoutes(model, combined, counter);
  proof.recovery = { nodes: counter.nodes - proof.nominal.nodes, probes: counter.probes - proof.nominal.probes };
  const repairs = {};
  for (const label of recoveryNames) {
    const { final, certificate } = proveCoverage(model, recovery[label], label);
    proof.recovery[label] = certificate;
    repairs[label] = final[all] ? schedule(model, all, final[all]) : null;
    if (label === 'least_cost') {
      repairs.best_effort = final[all] ? null : bestPartial(model, final, conflictIndex(model, final, combined));
    }
  }
  return { verdict: 'infeasible', infeasibility_reason: witness.reason, witness, partial, repairs, proof };
}

const lowerHex = (value, size) => typeof value === 'string' && value.length === size && /^[0-9a-f]+$/u.test(value);
const exactMatch = (regex, actual) => typeof actual === 'string' && regex.exec(actual)?.[0] === actual;
const managedTenant = /^dev_[A-Za-z0-9_.-]{1,120}$/u;
const standaloneTenant = /^(?!pub[_:]|dev_)[A-Za-z0-9_.-]{1,128}$/u;
const instant = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u;
const utf8 = new TextEncoder();

function signedMembers(receipt) {
  must(plain(receipt));
  const envelope = ['observed_at', 'attestation_tier', 'production_audit_eligible', 'key_id', 'receipt_sha256', 'signatures'];
  const grade = receipt.attestation_tier;
  const tenant = receipt.tenant_id;
  const managed = exactMatch(managedTenant, tenant);
  switch (grade) {
    case 'public_sandbox':
      must(!own(receipt, 'tenant_id') && receipt.production_audit_eligible === false);
      break;
    case 'sandbox_key':
    case 'test_billing_sandbox':
      must(managed && receipt.production_audit_eligible === false);
      envelope.push('tenant_id');
      break;
    case 'licensed_tier1':
      must(receipt.production_audit_eligible === true && (managed || exactMatch(standaloneTenant, tenant)));
      envelope.push('tenant_id');
      break;
    default:
      throw new Error('Unknown receipt grade');
  }
  const { observed_at, signatures } = receipt;
  must(exactMatch(instant, observed_at) && new Date(observed_at).toISOString() === observed_at);
  must(lowerHex(receipt.key_id, 64) && lowerHex(receipt.receipt_sha256, 64) &&
    plain(signatures) && Reflect.ownKeys(signatures).length === 2 && lowerHex(signatures.ed25519, 128) &&
    lowerHex(signatures.ml_dsa_65, 6618));
  return envelope;
}

// Structural equality against independently manufactured JSON checks every nested
// member, including integer types and canonical decimal strings.
function agrees(expected, actual) {
  if (expected === null || typeof expected !== 'object') return actual === expected;
  if (Array.isArray(expected) ? !Array.isArray(actual) : !plain(actual)) return false;
  const members = Reflect.ownKeys(expected);
  if (members.length !== Reflect.ownKeys(actual).length) return false;
  for (const key of members) {
    const slot = Object.getOwnPropertyDescriptor(actual, key);
    if (!slot || !own(slot, 'value') || !agrees(expected[key], slot.value)) return false;
  }
  return true;
}

export function checkFleetRoutePlannerReceipt(receipt, helpers) {
  try {
    const envelope = signedMembers(receipt);
    must(receipt.schema === schema && receipt.kind === kind && receipt.honesty_boundary === boundary &&
      lowerHex(receipt.doc_sha256, 64));
    const model = readModel(receipt.request);
    const text = helpers.canonicalize(receipt.request);
    must(utf8.encode(text).length <= maxBytes && helpers.sha256Hex(text) === receipt.doc_sha256 &&
      receipt.problem_id === (receipt.request.problem_id ?? null));
    const expected = recreate(model);
    const domain = ['request', 'schema', 'kind', 'honesty_boundary', 'doc_sha256', 'problem_id'];
    const keys = [...envelope, ...domain, ...Object.keys(expected)];
    must(Reflect.ownKeys(receipt).length === keys.length && keys.every(key => {
      const slot = Object.getOwnPropertyDescriptor(receipt, key);
      return slot?.enumerable && own(slot, 'value');
    }));
    return Object.entries(expected).every(([key, value]) => agrees(value, receipt[key]));
  } catch {
    return false;
  }
}

export function verifyFleetRoutePlannerBinding(doc, receipt, body, helpers) {
  try {
    readModel(doc);
    const canonical = helpers.canonicalize(doc);
    return (body === undefined || body === canonical) && utf8.encode(canonical).length <= maxBytes &&
      checkFleetRoutePlannerReceipt(receipt, helpers) && canonical === helpers.canonicalize(receipt.request) &&
      helpers.sha256Hex(canonical) === receipt.doc_sha256 && (doc.problem_id ?? null) === receipt.problem_id;
  } catch {
    return false;
  }
}

export function bindFleetRoutePlanner(doc, body, helpers) {
  return receipt => verifyFleetRoutePlannerBinding(doc, receipt, body, helpers) ? null :
    'The fleet route certificate must match the submitted dispatch document.';
}

const measurementMaxima = {
  departure_min: 2880, wait_min: 2880, depart_min: 2880, drive_min: 2880, arrival_min: 2880,
  service_end_min: 2880, return_drive_min: 2880, return_distance_m: 1_000_000, return_min: 2880,
  service_min: 2880, duty_min: 2880, overtime_min: 960, distance_m: 9_000_000, weight_g: 1_000_000_000,
  volume_ml: 1_000_000_000, released_pin_count: 8, extra_vehicle_count: 4, max_covered: 7,
  earliest_bound_min: 5760, direct_arrival_min: 5760, direct_return_min: 10080,
  nodes: maxNodes, probes: maxProbes, joins: 6561, unassigned_by_tier: 8,
};
function checkIntegerFields(receipt) {
  const bounded = (number, max) => Number.isSafeInteger(number) && number >= 0 && number <= max;
  function visit(value) {
    if (Array.isArray(value)) return value.every(visit);
    if (value === null || typeof value !== 'object') return typeof value !== 'number';
    return Object.entries(value).every(([key, field]) => {
      if (own(measurementMaxima, key)) {
        const max = key === 'overtime_min' && own(value, 'stops') ? 240 :
          key === 'distance_m' && own(value, 'arrival_min') ? 1_000_000 : measurementMaxima[key];
        return key === 'unassigned_by_tier' ?
          Array.isArray(field) && field.length === 3 && field.every(n => bounded(n, max)) : bounded(field, max);
      }
      if (key.endsWith('_milli_minor')) return exactMatch(/^(?:0|[1-9][0-9]{0,16})$/u, field) && BigInt(field) <= maxBill;
      return visit(field);
    });
  }
  try {
    readDocumentValue(receipt.request, documentFields);
    const { request, ...claim } = receipt;
    return visit(claim);
  } catch {
    return false;
  }
}

const help = 'Plan exact fleet routes, diagnose missed jobs and price permitted dispatch recovery.';
const limit = 'Up to 4 vehicles, 8 jobs and 16 locations. Search can refuse when its proof budget is exhausted.';

export default {
  type: 'stateless', api: kind, units: 4,
  catalog: { name: 'Fleet Route Planner API', domain: 'Operations planning', note: help, limit },
  release: { keywords: ['fleet-route-planner'], scopeNote: boundary, capabilityDomain: 'Operations planning' },
  operations: [{
    path, kind, schema, method: 'planFleetRoutes', tool: 'plan_fleet_routes', command: 'plan-fleet-routes',
    label: 'Fleet route planner',
    parse: { exactNumbers: true, exactIntCode, responseExactNumbers: true },
    toolDescription: help, documentDescription: input.description, documentSchema: input,
    optionalEchoes: ['problem_id'], bind: bindFleetRoutePlanner,
    verifier: {
      graded: true, alwaysFalse: [], artifacts: [],
      invariants: [{
        description: 'carry an exact dispatch plan or proven routing shortfall', holds: checkFleetRoutePlannerReceipt,
      }],
      integers: [{
        description: 'carry exact bounded route measurements and charges', holds: checkIntegerFields,
      }],
    },
    cli: { help },
    release: { exampleFile: 'fleet-route-planner.json', boundary },
  }],
};
