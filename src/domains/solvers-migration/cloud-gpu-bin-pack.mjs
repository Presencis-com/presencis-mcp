const kind = 'cloud_gpu_bin_pack';
const schema = 'presencis-cloud-gpu-bin-pack-v1';
const path = '/v1/compute/cloud-gpu-bin-pack';
const name = 'Cloud & GPU Cluster Cost Optimizer';
const summary = 'Find a lower-cost placement for CPU and GPU workloads, check single-node and failure-domain recovery, and calculate exact savings against your current allocation.';
const boundary = 'Results cover the submitted inventory, workload requirements, availability rules and prices. Recovery assumes workloads can restart on surviving active nodes. Optimality requires completed search. Expansion estimates use only the additional nodes supplied. No infrastructure changes, physical availability or future market prices are attested.';
const maxRequestBytes = 16_384;
const encoder = new TextEncoder();

const has = Object.hasOwn;
const plain = value => value !== null && typeof value === 'object' &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
const integer = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const constant = value => ({ const: value });
const enumeration = (...values) => ({ type: 'string', enum: values });
const string = (body, minLength, maxLength) =>
  ({ type: 'string', minLength, maxLength, pattern: '^' + body + '$(?![\\s\\S])' });
const list = (items, minItems, maxItems, uniqueItems = false) =>
  ({ type: 'array', items, minItems, maxItems, uniqueItems });
const closed = (properties, optional = []) => ({
  type: 'object', additionalProperties: false, properties,
  required: Object.keys(properties).filter(key => !optional.includes(key)),
});
const nullable = value => ({ anyOf: [value, { type: 'null' }] });

const id = string('[A-Za-z0-9][A-Za-z0-9._:-]{0,31}', 1, 32);
const problemId = string('[A-Za-z0-9][A-Za-z0-9._:-]{0,127}', 1, 128);
const currency = string('[A-Z]{3}', 3, 3);
const scale = { oneOf: [constant(2), constant(6)] };
const hours = integer(1, 744);
const basisPoints = integer(0, 10_000);
const quantity = integer(0, 1_000_000_000);
const gpuCount = integer(0, 16);
const maxVram = 1_048_576;
const vram = integer(0, maxVram);
const billingKinds = ['owned', 'reserved', 'on_demand', 'spot'];
const billing = enumeration(...billingKinds);
const hourlyRate = string('(?:0|[1-9][0-9]{0,17})', 1, 18);
const maxNodeRate = 999999999999999999n;
const amount = string('(?:0|[1-9][0-9]{0,21})', 1, 22);
const difference = string('(?:0|-?[1-9][0-9]{0,21})', 1, 23);
const hex = length => string('[0-9a-f]{' + length + '}', length, length);
const digest = hex(64);
const observedAt = string('[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z', 24, 24);
const managedTenant = string('dev_[A-Za-z0-9_.-]{1,120}', 5, 124);
const standaloneTenant = string('(?!pub[_:]|dev_)[A-Za-z0-9_.-]{1,128}', 1, 128);
const levels = { node: 'node_id', rack: 'rack_id', zone: 'zone_id', failure_domain: 'failure_domain_id' };
const activeIds = list(id, 1, 8, true);
const resources = closed({
  cpu_millicores: quantity, ram_mib: quantity, gpu_count: gpuCount, gpu_model: nullable(id),
  gpu_arch: nullable(id), vram_mib_per_gpu: vram,
  interconnect: nullable(closed({ kind: enumeration('nvlink', 'infiniband', 'other'), domain_id: id })),
  nvme_gib: quantity,
});
const poolShape = closed({ pool_id: id, protection: enumeration('none', 'node_and_domain'), max_spot_bps: basisPoints });
const nodeShape = closed({
  node_id: id, pool_id: id, inventory: enumeration('current', 'additional'), billing,
  hourly_minor: hourlyRate, region_id: id, zone_id: id, rack_id: id, failure_domain_id: id,
  hardware_tier: id, tee_tier: id, capacity: resources,
});
const workloadShape = closed({
  workload_id: id, pool_id: id, region_id: id, zone_id: id, hardware_tier: id, tee_tier: id,
  spot_allowed: { type: 'boolean' }, affinity_group: id, demand: resources,
}, ['zone_id', 'affinity_group']);
const groupShape = closed({
  group_id: id, level: enumeration(...Object.keys(levels)), workload_ids: list(id, 2, 12, true),
});
const baselineShape = closed({
  active_node_ids: activeIds, assignments: list(closed({ workload_id: id, node_id: id }), 1, 12),
});
const requestShape = closed({
  problem_id: problemId, currency, minor_scale: scale, hours_per_month: hours, max_spot_bps: basisPoints,
  pools: list(poolShape, 1, 4), nodes: list(nodeShape, 1, 8), workloads: list(workloadShape, 1, 12),
  anti_affinity: list(groupShape, 0, 8), baseline: baselineShape,
}, ['problem_id', 'baseline']);

const lossType = enumeration('node', 'failure_domain');
const assignments = list(id, 1, 12);
const usageShape = closed({
  node_id: id, cpu_millicores: quantity, ram_mib: quantity, gpu_count: gpuCount,
  requested_vram_mib: integer(0, 16 * maxVram), nvme_gib: quantity, workload_count: integer(0, 12),
});
const recoveryShape = closed({ type: lossType, id, lost_node_ids: list(id, 0, 8, true), assigned_node_ids: assignments });
const placementPlanSchema = closed({
  active_node_ids: activeIds, workload_ids: list(id, 1, 12, true), assigned_node_ids: assignments,
  usage: list(usageShape, 1, 8), recoveries: list(recoveryShape, 0, 16),
});
const baselineAmounts = {
  baseline_hourly_minor: amount, baseline_monthly_minor: amount, savings_hourly_minor: difference, savings_monthly_minor: difference,
};
const nullAmounts = Object.fromEntries(Object.keys(baselineAmounts).map(key => [key, constant(null)]));
const chargeLine = closed({ node_id: id, billing, hourly_minor: hourlyRate, monthly_minor: amount });
const savingsAuditSchema = {
  ...closed({
    currency, minor_scale: scale, hours_per_month: hours, charge_lines: list(chargeLine, 1, 8),
    hourly_minor: amount, monthly_minor: amount,
    ...Object.fromEntries(Object.entries(baselineAmounts).map(([key, value]) => [key, nullable(value)])),
    spot_workloads: integer(0, 12), total_workloads: integer(1, 12),
  }),
  oneOf: [{ properties: baselineAmounts }, { properties: nullAmounts }],
};

const limits = { portfolios: 256, scenario_lookups: 4352, cache_hits: 4352, states: 2048, probes: 5120, steps: 11776 };
const counterNames = Object.keys(limits);
const counterShape = closed(Object.fromEntries(counterNames.map(key => [key, integer(0, limits[key])])));
const proofShape = stop => closed({
  method: constant('active_set_dfs_v1'), stop,
  inventory: counterShape, optimization: counterShape, expansion: counterShape, totals: counterShape,
  cache_entries: integer(0, 256),
});
const failedScenario = { oneOf: [
  closed({ type: constant('nominal'), id: constant(null) }),
  closed({ type: lossType, id }),
] };
const diagnosis = { oneOf: [
  closed({
    first_failed_scenario: failedScenario, minimum_additional_nodes: integer(1, 3),
    expansion: closed({
      added_node_ids: list(id, 1, 3, true), added_hourly_minor: amount, added_monthly_minor: amount,
      placement: placementPlanSchema,
    }),
  }),
  closed({ first_failed_scenario: failedScenario, minimum_additional_nodes: constant(null), expansion: constant(null) }),
] };
const planFields = {
  active_node_ids: activeIds, hourly_minor: amount, monthly_minor: amount,
  lower_bound_hourly_minor: amount, recovery_scenario_count: integer(0, 16),
  placement_plan_sha256: digest, savings_audit_sha256: digest,
};
const verdictFields = new Map([
  ['optimal_plan', { ...planFields, proof: proofShape(constant('complete')) }],
  ['feasible_plan', { ...planFields, proof: proofShape(enumeration('state_limit', 'probe_limit')) }],
  ['infeasible_constraints', {
    proof: proofShape(constant('complete')), diagnosis,
    placement_plan_sha256: constant(null), savings_audit_sha256: constant(null),
  }],
]);
const tiers = ['public_sandbox', 'sandbox_key', 'test_billing_sandbox', 'licensed_tier1'];
const signedShapes = new Map(tiers.map(tier => {
  const licensed = tier === 'licensed_tier1';
  const tenant = licensed ? { anyOf: [managedTenant, standaloneTenant] } : managedTenant;
  const branches = new Map([...verdictFields].map(([verdict, fields]) => [verdict, closed({
    kind: constant(kind), schema: constant(schema), doc_sha256: digest, request: requestShape,
    problem_id: nullable(problemId), honesty_boundary: constant(boundary), verdict: constant(verdict),
    attestation_tier: constant(tier), production_audit_eligible: constant(licensed), observed_at: observedAt,
    ...(tier !== 'public_sandbox' && { tenant_id: tenant }),
    key_id: digest, receipt_sha256: digest, signatures: closed({ ed25519: hex(128), ml_dsa_65: hex(6618) }),
    ...fields,
  })]));
  return [tier, branches];
}));

const patterns = new Map();
function exactJson(value, shape) {
  if (has(shape, 'const')) return value === shape.const;
  if (shape.anyOf) return shape.anyOf.some(option => exactJson(value, option));
  if (shape.oneOf && shape.oneOf.filter(option => exactJson(value, option)).length !== 1) return false;
  switch (shape.type) {
    case 'object':
      if (!plain(value) || !shape.required.every(key => has(value, key))) return false;
      return Reflect.ownKeys(value).every(key => {
        if (typeof key !== 'string' || !has(shape.properties, key)) return false;
        const field = Object.getOwnPropertyDescriptor(value, key);
        return field.enumerable && has(field, 'value') && exactJson(field.value, shape.properties[key]);
      });
    case 'array':
      if (!Array.isArray(value) || value.length < shape.minItems || value.length > shape.maxItems ||
          Reflect.ownKeys(value).length !== value.length + 1) return false;
      for (let i = 0; i < value.length; i++) {
        const entry = Object.getOwnPropertyDescriptor(value, String(i));
        if (!entry?.enumerable || !has(entry, 'value') || !exactJson(entry.value, shape.items)) return false;
      }
      return !shape.uniqueItems || new Set(value).size === value.length;
    case 'integer':
      return Number.isSafeInteger(value) && value >= shape.minimum && value <= shape.maximum;
    case 'string':
      if (typeof value !== 'string') return false;
      if (shape.enum) return shape.enum.includes(value);
      if (value.length < shape.minLength || value.length > shape.maxLength) return false;
      if (!patterns.has(shape.pattern)) patterns.set(shape.pattern, new RegExp(shape.pattern, 'u'));
      return patterns.get(shape.pattern).test(value);
    case 'null':
      return value === null;
    case 'boolean':
      return typeof value === 'boolean';
    case undefined:
      return Object.entries(shape.properties ?? {}).every(([key, field]) => exactJson(value?.[key], field));
    default:
      return false;
  }
}

const resourceKeys = ['cpu_millicores', 'ram_mib', 'gpu_count', 'nvme_gib'];
const compare = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const sorted = (rows, key) => rows.slice().sort((a, b) => compare(a[key], b[key]));
const positions = (rows, key) => new Map(rows.map((row, index) => [row[key], index]));
const uniqueBy = (rows, key) => positions(rows, key).size === rows.length;
const paid = ({ billing }) => billing === 'owned' || billing === 'reserved';
const invalid = Symbol('invalid replay');
function requireValid(ok) {
  if (!ok) throw invalid;
}

function validResources(vector, isHost) {
  return resourceKeys.some(key => vector[key] !== 0) && (vector.gpu_count === 0
    ? vector.gpu_model === null && vector.gpu_arch === null && vector.vram_mib_per_gpu === 0 && vector.interconnect === null
    : vector.gpu_model !== null && vector.gpu_arch !== null && (!isHost || vector.vram_mib_per_gpu > 0));
}

function compatible(job, node) {
  if (job.pool_id !== node.pool_id || job.region_id !== node.region_id ||
      job.hardware_tier !== node.hardware_tier || job.tee_tier !== node.tee_tier ||
      (has(job, 'zone_id') && job.zone_id !== node.zone_id) ||
      (node.billing === 'spot' && !job.spot_allowed)) return false;
  const needs = job.demand;
  const offers = node.capacity;
  if (needs.gpu_count === 0) return true;
  if (needs.gpu_model !== offers.gpu_model || needs.gpu_arch !== offers.gpu_arch ||
      needs.vram_mib_per_gpu > offers.vram_mib_per_gpu) return false;
  const link = needs.interconnect;
  return link === null || (link.kind === offers.interconnect?.kind && link.domain_id === offers.interconnect.domain_id);
}

function inventoryFacts(doc) {
  const nodes = sorted(doc.nodes, 'node_id');
  const jobs = sorted(doc.workloads, 'workload_id');
  const pools = sorted(doc.pools, 'pool_id');
  const nodeIndex = positions(nodes, 'node_id');
  const jobIndex = positions(jobs, 'workload_id');
  const poolIndex = positions(pools, 'pool_id');
  requireValid(nodeIndex.size === nodes.length && jobIndex.size === jobs.length &&
    poolIndex.size === pools.length && uniqueBy(doc.anti_affinity, 'group_id'));

  const zones = new Map();
  const racks = new Map();
  let current = 0;
  let required = 0;
  let additional = 0;
  const failures = [{ type: 'nominal', id: null, removed: 0 }];
  const protectedDomains = new Set();
  const domainMasks = new Map();
  const hosts = nodes.map((node, i) => {
    requireValid(poolIndex.has(node.pool_id) && validResources(node.capacity, true));
    requireValid(!zones.has(node.zone_id) || zones.get(node.zone_id) === node.region_id);
    requireValid(!racks.has(node.rack_id) || racks.get(node.rack_id) === node.zone_id);
    zones.set(node.zone_id, node.region_id);
    racks.set(node.rack_id, node.zone_id);
    const bit = 1 << i;
    if (node.inventory === 'current') {
      current |= bit;
      if (paid(node)) required |= bit;
    } else {
      requireValid(!paid(node));
      additional |= bit;
    }
    const domain = node.failure_domain_id;
    domainMasks.set(domain, (domainMasks.get(domain) ?? 0) | bit);
    if (pools[poolIndex.get(node.pool_id)].protection === 'node_and_domain') {
      failures.push({ type: 'node', id: node.node_id, removed: bit });
      protectedDomains.add(domain);
    }
    return {
      capacity: resourceKeys.map(key => node.capacity[key]), spot: node.billing === 'spot', price: BigInt(node.hourly_minor),
    };
  });
  requireValid(current !== 0 && nodes.filter(node => node.inventory === 'additional').length <= 3);
  for (const id of [...protectedDomains].sort(compare)) {
    failures.push({ type: 'failure_domain', id, removed: domainMasks.get(id) });
  }
  return { nodes, jobs, pools, nodeIndex, jobIndex, poolIndex, hosts, current, required, additional, failures };
}

function placementRules(doc, facts) {
  const { nodes, jobs, pools, poolIndex, jobIndex } = facts;
  const poolSizes = pools.map(() => 0);
  const groups = new Map();
  const parts = [];
  const partOf = jobs.map((job, rank) => {
    requireValid(poolIndex.has(job.pool_id) && validResources(job.demand, false));
    const pool = poolIndex.get(job.pool_id);
    poolSizes[pool]++;
    const label = has(job, 'affinity_group') ? job.affinity_group : rank;
    if (!groups.has(label)) {
      groups.set(label, parts.length);
      parts.push({ members: [], pool, exclusions: [], contradicts: false });
    }
    const part = groups.get(label);
    parts[part].members.push(job);
    return part;
  });
  // Each restriction is checked when its later co-location group enters the prefix.
  for (const rule of doc.anti_affinity) {
    const field = levels[rule.level];
    const members = rule.workload_ids.map(id => {
      requireValid(jobIndex.has(id));
      return partOf[jobIndex.get(id)];
    }).sort((a, b) => a - b);
    for (let i = 1; i < members.length; i++) {
      const part = parts[members[i]];
      if (members[i] === members[i - 1]) {
        part.contradicts = true;
      } else {
        part.exclusions.push({ field, previous: members.slice(0, i) });
      }
    }
  }
  const blocks = parts.map(({ members, pool, exclusions, contradicts }) => ({
    needs: resourceKeys.map(key => members.reduce((sum, job) => sum + job.demand[key], 0)),
    spotUnits: 10_000 * members.length,
    pool,
    allowed: nodes.map(node => !contradicts && members.every(job => compatible(job, node))),
    exclusions,
  }));
  return {
    ...facts, blocks, partOf, globalSpotBudget: doc.max_spot_bps * jobs.length,
    poolSpotBudgets: pools.map((pool, index) => pool.max_spot_bps * poolSizes[index]),
  };
}

function fits(model, prefix, depth, target) {
  const part = model.blocks[depth];
  if (!part.allowed[target]) return false;
  const host = model.hosts[target];
  const used = part.needs.slice();
  let globalSpot = part.spotUnits;
  let poolSpot = part.spotUnits;

  for (let i = 0; i < depth; i++) {
    const previous = model.blocks[i];
    if (prefix[i] === target) {
      for (let j = 0; j < used.length; j++) used[j] += previous.needs[j];
    }
    if (host.spot && model.hosts[prefix[i]].spot) {
      globalSpot += previous.spotUnits;
      if (previous.pool === part.pool) poolSpot += previous.spotUnits;
    }
  }
  if (used.some((value, index) => value > host.capacity[index])) return false;
  if (host.spot && (globalSpot > model.globalSpotBudget || poolSpot > model.poolSpotBudgets[part.pool])) return false;
  return part.exclusions.every(({ field, previous }) =>
    previous.every(i => model.nodes[prefix[i]][field] !== model.nodes[target][field]));
}

function validPlacement(model, mask, prefix) {
  return model.blocks.every((_, depth) => {
    const node = prefix[depth];
    return Number.isInteger(node) && node >= 0 && Boolean(mask & (1 << node)) && fits(model, prefix, depth, node);
  });
}

function baselineMask(doc, model) {
  if (!has(doc, 'baseline')) return null;
  const { active_node_ids, assignments: baselineRows } = doc.baseline;
  const { nodeIndex, jobIndex, jobs, current, required, partOf } = model;
  let mask = 0;
  for (const id of active_node_ids) {
    requireValid(nodeIndex.has(id));
    mask |= 1 << nodeIndex.get(id);
  }
  requireValid((mask & current) === mask && (mask & required) === required &&
    baselineRows.length === jobs.length && uniqueBy(baselineRows, 'workload_id'));
  const prefix = Array(model.blocks.length).fill(-1);
  for (const row of baselineRows) {
    requireValid(jobIndex.has(row.workload_id) && nodeIndex.has(row.node_id));
    const part = partOf[jobIndex.get(row.workload_id)];
    const target = nodeIndex.get(row.node_id);
    requireValid(prefix[part] === -1 || prefix[part] === target);
    prefix[part] = target;
  }
  requireValid(validPlacement(model, mask, prefix));
  return mask;
}

// Each entry in the prefix is a destination for an entire co-location group.
// Backtracking advances the last destination in place; only admitted prefixes count as states.
function firstPlacement(model, mask, count) {
  const targets = [];
  for (let i = 0; i < model.nodes.length; i++) if (mask & (1 << i)) targets.push(i);
  const prefix = Array(model.blocks.length);
  const cursor = Array(prefix.length).fill(0);
  let depth = 0;
  count('states');
  while (depth >= 0) {
    if (depth === prefix.length) return prefix;
    if (cursor[depth] === targets.length) {
      cursor[depth] = 0;
      depth--;
      continue;
    }
    count('probes');
    const next = targets[cursor[depth]++];
    if (!fits(model, prefix, depth, next)) continue;
    count('states');
    prefix[depth++] = next;
  }
  return null;
}

function workMeter() {
  const empty = () => Object.fromEntries(counterNames.map(key => [key, 0]));
  const proof = {
    method: 'active_set_dfs_v1', stop: 'complete', inventory: empty(), optimization: empty(), expansion: empty(),
    totals: empty(), cache_entries: 0,
  };
  const interrupted = Symbol('interrupted replay');
  function forPhase(phase) {
    return key => {
      const step = key !== 'cache_hits' ? 1 : 0;
      if (proof.totals[key] >= limits[key] || proof.totals.steps + step > limits.steps) {
        requireValid(key === 'states' || key === 'probes');
        proof.stop = key === 'states' ? 'state_limit' : 'probe_limit';
        throw interrupted;
      }
      proof[phase][key]++;
      proof.totals[key]++;
      proof[phase].steps += step;
      proof.totals.steps += step;
    };
  }
  return { proof, forPhase, interrupted };
}

function maskNodes(model, mask) {
  return model.nodes.flatMap((_, index) => mask & (1 << index) ? [index] : []);
}

function portfolio(model, mask) {
  const indexes = maskNodes(model, mask);
  const hourly = indexes.reduce((total, index) => total + model.hosts[index].price, 0n);
  return { mask, indexes, hourly };
}

function compareExpansion(a, b) {
  const count = a.indexes.length - b.indexes.length;
  if (count !== 0) return count;
  return compare(a.hourly, b.hourly) || compareNodeVector(a.indexes, b.indexes);
}

function compareNodeVector(a, b) {
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

function compareCost(a, b) {
  return compare(a.hourly, b.hourly) || a.indexes.length - b.indexes.length || compareNodeVector(a.indexes, b.indexes);
}

function replaySearch(model) {
  const { current, additional, required, failures } = model;
  const { proof, forPhase, interrupted } = workMeter();
  const memo = new Map();

  function checkPortfolio(mask, phase) {
    const count = forPhase(phase);
    count('portfolios');
    const witnesses = [];
    for (const { type, id, removed } of failures) {
      count('scenario_lookups');
      const surviving = mask & ~removed;
      if (memo.has(surviving)) {
        count('cache_hits');
      } else {
        memo.set(surviving, firstPlacement(model, surviving, count));
        proof.cache_entries = memo.size;
      }
      const prefix = memo.get(surviving);
      if (prefix === null) return { failed: { type, id } };
      witnesses.push(prefix);
    }
    return { witnesses };
  }

  let incumbent;
  let bound;
  try {
    const full = checkPortfolio(current, 'inventory');
    if (full.failed) {
      const options = [];
      for (let mask = 1; mask <= additional; mask++) {
        if ((mask & additional) === mask) options.push(portfolio(model, mask));
      }
      options.sort(compareExpansion);
      for (const added of options) {
        const mask = current | added.mask;
        const result = checkPortfolio(mask, 'expansion');
        if (result.witnesses) return { proof, failed: full.failed, added, mask, witnesses: result.witnesses };
      }
      return { proof, failed: full.failed };
    }

    let projected = required;
    for (const prefix of full.witnesses) for (const node of prefix) projected |= 1 << node;
    requireValid(full.witnesses.every((prefix, i) => validPlacement(model, projected & ~failures[i].removed, prefix)));
    incumbent = { ...portfolio(model, projected), witnesses: full.witnesses };

    const options = [];
    for (let mask = 0; mask <= current; mask++) {
      if ((mask & current) !== mask || (mask & required) !== required) continue;
      const candidate = portfolio(model, mask);
      if (compareCost(candidate, incumbent) < 0) options.push(candidate);
    }
    options.sort(compareCost);
    for (const candidate of options) {
      bound = candidate.hourly;
      const result = checkPortfolio(candidate.mask, 'optimization');
      if (result.witnesses) return { proof, plan: { ...candidate, witnesses: result.witnesses }, bound };
    }
    return { proof, plan: incumbent, bound: incumbent.hourly };
  } catch (error) {
    if (error !== interrupted) throw error;
    requireValid(incumbent !== undefined && bound !== undefined);
    return { proof, plan: incumbent, bound };
  }
}

const nodeIds = (model, indexes) => indexes.map(index => model.nodes[index].node_id);

function renderPlacement(model, mask, witnesses) {
  const active = maskNodes(model, mask);
  const nominal = model.partOf.map(part => witnesses[0][part]);
  const rows = new Map(active.map(index => [index, {
    node_id: model.nodes[index].node_id, cpu_millicores: 0, ram_mib: 0, gpu_count: 0,
    requested_vram_mib: 0, nvme_gib: 0, workload_count: 0,
  }]));
  for (const [rank, host] of nominal.entries()) {
    const row = rows.get(host);
    const demand = model.jobs[rank].demand;
    for (const field of resourceKeys) row[field] += demand[field];
    row.requested_vram_mib += demand.gpu_count * demand.vram_mib_per_gpu;
    row.workload_count++;
  }
  return {
    active_node_ids: nodeIds(model, active),
    workload_ids: model.jobs.map(job => job.workload_id),
    assigned_node_ids: nodeIds(model, nominal),
    usage: [...rows.values()],
    recoveries: model.failures.slice(1).map(({ type, id, removed }, index) => ({
      type, id, lost_node_ids: nodeIds(model, maskNodes(model, mask & removed)),
      assigned_node_ids: nodeIds(model, model.partOf.map(part => witnesses[index + 1][part])),
    })),
  };
}

const month = (doc, rate) => (BigInt(doc.hours_per_month) * rate).toString();

function renderSavings(doc, model, plan, baseline) {
  const { hourly, indexes, witnesses } = plan;
  const reference = baseline === null ? null : portfolio(model, baseline).hourly;
  return {
    currency: doc.currency, minor_scale: doc.minor_scale, hours_per_month: doc.hours_per_month,
    charge_lines: indexes.map(index => {
      const { node_id, billing, hourly_minor } = model.nodes[index];
      return { node_id, billing, hourly_minor, monthly_minor: month(doc, model.hosts[index].price) };
    }),
    hourly_minor: hourly.toString(), monthly_minor: month(doc, hourly),
    baseline_hourly_minor: reference?.toString() ?? null,
    baseline_monthly_minor: reference === null ? null : month(doc, reference),
    savings_hourly_minor: reference === null ? null : (reference - hourly).toString(),
    savings_monthly_minor: reference === null ? null : month(doc, reference - hourly),
    spot_workloads: model.partOf.filter(part => model.hosts[witnesses[0][part]].spot).length,
    total_workloads: model.jobs.length,
  };
}

const hashJson = (value, helpers) => helpers.sha256Hex(helpers.canonicalize(value));

function reconstruct(doc, helpers) {
  const model = placementRules(doc, inventoryFacts(doc));
  const baseline = baselineMask(doc, model);
  const { proof, failed, added, mask, witnesses, plan, bound } = replaySearch(model);
  if (failed) {
    return {
      fields: {
        verdict: 'infeasible_constraints', proof, placement_plan_sha256: null, savings_audit_sha256: null,
        diagnosis: {
          first_failed_scenario: failed,
          minimum_additional_nodes: added?.indexes.length ?? null,
          expansion: added ? {
            added_node_ids: nodeIds(model, added.indexes),
            added_hourly_minor: added.hourly.toString(), added_monthly_minor: month(doc, added.hourly),
            placement: renderPlacement(model, mask, witnesses),
          } : null,
        },
      },
      artifacts: {},
    };
  }
  const placement_plan = renderPlacement(model, plan.mask, plan.witnesses);
  const savings_audit = renderSavings(doc, model, plan, baseline);
  return {
    fields: {
      verdict: proof.stop === 'complete' ? 'optimal_plan' : 'feasible_plan', proof,
      active_node_ids: placement_plan.active_node_ids,
      hourly_minor: savings_audit.hourly_minor, monthly_minor: savings_audit.monthly_minor,
      lower_bound_hourly_minor: bound.toString(), recovery_scenario_count: placement_plan.recoveries.length,
      placement_plan_sha256: hashJson(placement_plan, helpers), savings_audit_sha256: hashJson(savings_audit, helpers),
    },
    artifacts: { placement_plan, savings_audit },
  };
}

function checkIntegerFields(receipt) {
  // The closed shapes cover every signed integer and decimal string, including the expansion witness.
  if (!plain(receipt)) return false;
  const tier = Object.getOwnPropertyDescriptor(receipt, 'attestation_tier')?.value;
  const verdict = Object.getOwnPropertyDescriptor(receipt, 'verdict')?.value;
  const branch = signedShapes.get(tier)?.get(verdict);
  if (branch === undefined || !exactJson(receipt, branch)) return false;
  const hours = BigInt(receipt.request.hours_per_month);
  if (verdict === 'infeasible_constraints') {
    const witness = receipt.diagnosis.expansion;
    if (witness === null) return true;
    const maximum = maxNodeRate * BigInt(witness.added_node_ids.length);
    return BigInt(witness.added_hourly_minor) <= maximum && BigInt(witness.added_monthly_minor) <= maximum * hours;
  }
  const maximum = maxNodeRate * BigInt(receipt.active_node_ids.length);
  return BigInt(receipt.hourly_minor) <= maximum && BigInt(receipt.monthly_minor) <= maximum * hours &&
    BigInt(receipt.lower_bound_hourly_minor) <= maximum;
}

function verifiedReplay(receipt, helpers) {
  requireValid(checkIntegerFields(receipt) && new Date(receipt.observed_at).toISOString() === receipt.observed_at);
  const canonical = helpers.canonicalize(receipt.request);
  requireValid(encoder.encode(canonical).length <= maxRequestBytes && helpers.sha256Hex(canonical) === receipt.doc_sha256 &&
    receipt.problem_id === (receipt.request.problem_id ?? null));
  const { fields, artifacts } = reconstruct(receipt.request, helpers);
  const claims = Object.fromEntries(Object.keys(verdictFields.get(receipt.verdict)).concat('verdict').map(key => [key, receipt[key]]));
  requireValid(helpers.canonicalize(claims) === helpers.canonicalize(fields));
  return artifacts;
}

export function checkCloudGpuBinPackReceipt(receipt, helpers) {
  try {
    verifiedReplay(receipt, helpers);
    return true;
  } catch {
    return false;
  }
}

export function verifyCloudGpuBinPackBinding(doc, receipt, body, helpers) {
  try {
    if (typeof body !== 'string' || body.length > maxRequestBytes || !exactJson(doc, requestShape)) return false;
    const expected = helpers.canonicalize(doc);
    return body === expected && receipt?.problem_id === (doc.problem_id ?? null) &&
      checkCloudGpuBinPackReceipt(receipt, helpers) && expected === helpers.canonicalize(receipt.request);
  } catch {
    return false;
  }
}

export function bindCloudGpuBinPack(doc, body, helpers) {
  return receipt => verifyCloudGpuBinPackBinding(doc, receipt, body, helpers) ? null :
    'The cloud GPU packing receipt must match the submitted placement document.';
}

const isPlan = receipt => receipt.verdict === 'optimal_plan' || receipt.verdict === 'feasible_plan';
const placementGroup = closed({ placement_plan: placementPlanSchema });
const savingsGroup = closed({ savings_audit: savingsAuditSchema });

function matchArtifact(receipt, group, helpers, field, groupShape, commitment) {
  try {
    if (!isPlan(receipt) || !exactJson(group, groupShape)) return false;
    const expected = verifiedReplay(receipt, helpers)[field];
    const canonical = helpers.canonicalize(group[field]);
    return canonical === helpers.canonicalize(expected) && helpers.sha256Hex(canonical) === receipt[commitment];
  } catch {
    return false;
  }
}

function matchesCloudGpuPlacement(receipt, group, helpers) {
  return matchArtifact(receipt, group, helpers, 'placement_plan', placementGroup, 'placement_plan_sha256');
}

function matchesCloudGpuSavings(receipt, group, helpers) {
  return matchArtifact(receipt, group, helpers, 'savings_audit', savingsGroup, 'savings_audit_sha256');
}

function examples() {
  const labels = { pool_id: 'compute', region_id: 'eu', hardware_tier: 'gpu', tee_tier: 'standard' };
  const vector = {
    cpu_millicores: 1000, ram_mib: 4096, gpu_count: 1, gpu_model: 'G1', gpu_arch: 'A1',
    vram_mib_per_gpu: 8192, interconnect: null, nvme_gib: 16,
  };
  const sample = {
    problem_id: 'cluster-1', currency: 'EUR', minor_scale: 2, hours_per_month: 730, max_spot_bps: 5000,
    pools: [{ pool_id: 'compute', protection: 'node_and_domain', max_spot_bps: 5000 }],
    nodes: ['a', 'b', 'c', 'd'].map((node_id, index) => ({
      node_id, ...labels, inventory: 'current', billing: billingKinds[index],
      hourly_minor: ['100', '200', '400', '50'][index], zone_id: node_id, rack_id: node_id,
      failure_domain_id: node_id, capacity: { ...vector },
    })),
    workloads: ['w1', 'w2'].map(workload_id => ({
      workload_id, ...labels, spot_allowed: true, demand: { ...vector },
    })),
    anti_affinity: [{ group_id: 'spread', level: 'zone', workload_ids: ['w1', 'w2'] }],
    baseline: {
      active_node_ids: ['a', 'b', 'c'],
      assignments: [{ workload_id: 'w1', node_id: 'a' }, { workload_id: 'w2', node_id: 'b' }],
    },
  };
  const expansion = {
    ...sample, problem_id: 'cluster-expansion',
    nodes: sample.nodes.map((node, i) => ({ ...node, inventory: i < 2 ? 'current' : 'additional' })),
    baseline: { ...sample.baseline, active_node_ids: ['a', 'b'] },
  };
  return [sample, expansion];
}

const documentDescription = summary + ' ' + boundary;
export default {
  type: 'stateless', api: kind, units: 4,
  catalog: {
    name, domain: 'Operations planning', note: summary,
    limit: 'Up to eight nodes and twelve workloads. Search can refuse when its proof budget is exhausted.',
  },
  release: { keywords: ['cloud-gpu-bin-pack'], scopeNote: boundary, capabilityDomain: 'Operations planning' },
  operations: [{
    path, kind, schema, method: 'packCloudGpu', tool: 'pack_cloud_gpu', command: 'pack-cloud-gpu',
    label: 'Cloud GPU packing', parse: {
      exactNumbers: true, exactIntCode: 'invalid_cloud_gpu_bin_pack_request', responseExactNumbers: true,
    },
    documentSchema: { ...requestShape, description: documentDescription, examples: examples() },
    documentDescription, toolDescription: summary, optionalEchoes: ['problem_id'], maxResponseBytes: 65_536,
    bind: bindCloudGpuBinPack,
    verifier: {
      graded: true,
      invariants: [{
        description: 'prove the placement, recoveries, costs, search outcome and artifact commitments',
        holds: checkCloudGpuBinPackReceipt,
      }],
      integers: [{
        description: 'carry exact bounded resources, work counts and monetary amounts',
        holds: checkIntegerFields,
      }],
      artifacts: [
        { fields: { placement_plan: placementPlanSchema }, digestField: 'placement_plan_sha256', due: isPlan, matches: matchesCloudGpuPlacement },
        { fields: { savings_audit: savingsAuditSchema }, digestField: 'savings_audit_sha256', due: isPlan, matches: matchesCloudGpuSavings },
      ],
    },
    cli: { help: summary },
    release: { exampleFile: 'cloud-gpu-bin-pack.json', boundary },
  }],
};
