const kind = 'optimal_assignment';
const schema = 'presencis-optimal-assignment-v1';
const path = '/v1/compute/optimal-assignment';
const parse = { exactNumbers: true, exactIntCode: 'invalid_optimal_assignment_request', responseExactNumbers: true };
const boundary = 'Exact for the submitted integer network and constraints. Independent mathematical verification requires the original request. No real-world assignment is executed.';
const maxNodes = 64, maxArcs = 512, maxGroups = 32, maxMembers = 16, maxPins = 64, maxId = 64;
const maxSupply = 1_000_000, maxCapacity = 1_000_000, maxCost = 1_000_000_000;
const maxLimit = 16_000_000;
const idPattern = '^[^\\p{Cc}\\p{Cs}\\p{Zl}\\p{Zp}]+$(?![\\s\\S])';
const idRegex = new RegExp(idPattern, 'u');
const problemPattern = '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$';
const problemRegex = new RegExp(problemPattern, 'u');
const tail = 'common_tail', head = 'common_head';
const imbalance = 'unbalanced_supply_demand', pinConflict = 'pin_exceeds_capacity';
const groupConflict = 'pin_exceeds_group_limit', cutReason = 'supply_demand_cut';

const has = Object.hasOwn;
const abs = n => n < 0n ? -n : n;
const sum = values => values.reduce((total, value) => total + value, 0n);
const id = value => typeof value === 'string' && value.length <= 2 * maxId && idRegex.test(value) && [...value].length <= maxId;
const problemId = value => typeof value === 'string' && value.length <= 128 && problemRegex.test(value);
const digest = value => typeof value === 'string' && value.length === 64 && /^[0-9a-f]{64}$/u.test(value);

function check(condition) {
  if (!condition) throw new TypeError('Invalid optimal assignment document or certificate.');
}

function shape(value, required, optional = []) {
  check(value !== null && typeof value === 'object' && [null, Object.prototype].includes(Object.getPrototypeOf(value)));
  const keys = Object.keys(value);
  check(keys.length <= required.length + optional.length && required.every(key => has(value, key)) &&
    keys.every(key => required.includes(key) || optional.includes(key)));
}

function rows(value, min, max) {
  check(Array.isArray(value) && value.length >= min && value.length <= max);
  return value;
}

function integer(value, low, high) {
  check(Number.isSafeInteger(value) && value >= low && value <= high);
  return BigInt(value);
}

function optional(record, field, fallback) {
  return has(record, field) ? record[field] : fallback;
}

function scalarOrder(left, right) {
  const a = left[Symbol.iterator](), b = right[Symbol.iterator]();
  for (;;) {
    const first = a.next(), second = b.next();
    if (first.done || second.done) return Number(second.done) - Number(first.done);
    const difference = first.value.codePointAt(0) - second.value.codePointAt(0);
    if (difference !== 0) return difference;
  }
}

const arcOrder = (a, b) => scalarOrder(a.from, b.from) || scalarOrder(a.to, b.to) || scalarOrder(a.arc_id, b.arc_id);

function requestGraph(doc) {
  shape(doc, ['nodes', 'arcs'], ['problem_id', 'groups', 'pins']);
  if (has(doc, 'problem_id')) check(problemId(doc.problem_id));
  const supplies = new Map(), arcs = new Map(), groups = new Map(), membership = new Map();
  let totalSupply = 0n, totalDemand = 0n;
  for (const node of rows(doc.nodes, 2, maxNodes)) {
    shape(node, ['node_id', 'supply']);
    check(id(node.node_id) && !supplies.has(node.node_id));
    const supply = integer(node.supply, -maxSupply, maxSupply);
    supplies.set(node.node_id, supply);
    if (supply > 0n) totalSupply += supply;
    else totalDemand -= supply;
  }
  for (const arc of rows(doc.arcs, 1, maxArcs)) {
    shape(arc, ['arc_id', 'from', 'to', 'capacity', 'cost'], ['min_flow']);
    check(id(arc.arc_id) && !arcs.has(arc.arc_id) && arc.from !== arc.to &&
      supplies.has(arc.from) && supplies.has(arc.to));
    const capacity = integer(arc.capacity, 0, maxCapacity);
    arcs.set(arc.arc_id, {
      arc_id: arc.arc_id, from: arc.from, to: arc.to, capacity,
      cost: integer(arc.cost, -maxCost, maxCost), lower: integer(optional(arc, 'min_flow', 0), 0, arc.capacity),
    });
  }
  const pinned = new Set();
  for (const key of rows(optional(doc, 'pins', []), 0, maxPins)) {
    check(arcs.has(key) && !pinned.has(key));
    pinned.add(key);
    const arc = arcs.get(key);
    if (arc.lower === 0n) arc.lower = 1n;
  }
  for (const group of rows(optional(doc, 'groups', []), 0, maxGroups)) {
    shape(group, ['group_id', 'arc_ids', 'limit']);
    check(id(group.group_id) && !groups.has(group.group_id));
    const members = [];
    let lower = 0n;
    for (const key of rows(group.arc_ids, 1, maxMembers)) {
      const arc = arcs.get(key);
      check(arc !== undefined && !membership.has(key));
      membership.set(key, group.group_id);
      members.push(arc);
      lower += arc.lower;
    }
    const commonTail = members.every(arc => arc.from === members[0].from);
    check(commonTail || members.every(arc => arc.to === members[0].to));
    groups.set(group.group_id, {
      axis: commonTail ? tail : head, anchor: commonTail ? members[0].from : members[0].to,
      members, lower, limit: integer(group.limit, 0, maxLimit),
    });
  }
  return { problem: optional(doc, 'problem_id', null), supplies, arcs, groups, membership, totalSupply, totalDemand };
}

const signedPattern = /^(?:0|-?[1-9][0-9]*)$(?![\s\S])/u;
const unsignedPattern = /^(?:0|[1-9][0-9]*)$(?![\s\S])/u;
function decimal(text, bound, signed = false) {
  check(typeof text === 'string' && text.length <= String(bound).length + Number(signed) &&
    (signed ? signedPattern : unsignedPattern).test(text));
  const value = BigInt(text);
  check(abs(value) <= bound);
  return value;
}

function orderedIds(values, limit, keyOf, visit, minimum = 0) {
  let previous;
  for (const row of rows(values, minimum, limit)) {
    const key = keyOf(row);
    check(id(key) && (previous === undefined || scalarOrder(previous, key) < 0));
    visit(row, key);
    previous = key;
  }
}

const commonFields = [
  'kind', 'schema', 'doc_sha256', 'problem_id', 'verdict', 'honesty_boundary',
  'key_id', 'attestation_tier', 'production_audit_eligible',
];
const sealFields = ['receipt_sha256', 'signatures', 'observed_at', 'tenant_id'];
const optimalFields = ['assignments', 'group_usage', 'objective', 'demand_satisfied', 'dual_potentials'];
const reasonFields = new Map([
  [imbalance, ['total_supply', 'total_demand', 'net_supply']],
  [pinConflict, ['arc_id', 'forced_pin_flow', 'capacity']],
  [groupConflict, ['group_id', 'forced_pin_flow', 'limit']],
  [cutReason, ['cut_nodes', 'cut_groups', 'cut_net_supply', 'cut_outbound_capacity', 'deficit']],
]);

function receiptShape(receipt) {
  check(receipt !== null && typeof receipt === 'object');
  if (receipt.verdict === 'optimal') {
    shape(receipt, [...commonFields, ...optimalFields], sealFields);
  } else {
    const fields = reasonFields.get(receipt.infeasibility_reason);
    check(receipt.verdict === 'infeasible' && fields !== undefined);
    shape(receipt, [...commonFields, 'infeasibility_reason', ...fields], sealFields);
  }
  check(receipt.kind === kind && receipt.schema === schema && digest(receipt.doc_sha256) && digest(receipt.key_id) &&
    receipt.honesty_boundary === boundary && (receipt.problem_id === null || problemId(receipt.problem_id)));
  const tier = receipt.attestation_tier;
  check(receipt.production_audit_eligible === (tier === 'licensed_tier1'));
  if (tier === 'public_sandbox') {
    check(!has(receipt, 'tenant_id'));
  } else {
    const tenant = receipt.tenant_id;
    check(['sandbox_key', 'test_billing_sandbox', 'licensed_tier1'].includes(tier) && has(receipt, 'tenant_id') &&
      typeof tenant === 'string' && tenant.length > 0 && tenant.length <= 512 && [...tenant].length <= 256 &&
      !/^pub[_:]/u.test(tenant));
  }
}

function cutSide(receipt) {
  // The two lists use disjoint vertex namespaces, even when a label is shared.
  const nodes = new Set(), groups = new Set();
  orderedIds(receipt.cut_nodes, maxNodes - 1, value => value, value => nodes.add(value), 1);
  orderedIds(receipt.cut_groups, maxGroups, value => value, value => groups.add(value));
  return { nodes, groups };
}

function localInfeasibility(receipt) {
  switch (receipt.infeasibility_reason) {
    case imbalance: {
      const supply = decimal(receipt.total_supply, 64_000_000n), demand = decimal(receipt.total_demand, 64_000_000n);
      const net = decimal(receipt.net_supply, 64_000_000n, true);
      check(net !== 0n && net === supply - demand && supply + demand <= 64_000_000n);
      return;
    }
    case pinConflict:
      check(id(receipt.arc_id) && receipt.forced_pin_flow === '1' && receipt.capacity === '0');
      return;
    case groupConflict:
      check(id(receipt.group_id) && decimal(receipt.forced_pin_flow, 16_000_000n) > decimal(receipt.limit, 16_000_000n));
      return;
    case cutReason: {
      cutSide(receipt);
      const net = decimal(receipt.cut_net_supply, 544_000_000n, true);
      const outbound = decimal(receipt.cut_outbound_capacity, 1_024_000_000n);
      const deficit = decimal(receipt.deficit, 544_000_000n);
      check(deficit > 0n && deficit === net - outbound);
    }
  }
}

function readOptimal(receipt) {
  shape(receipt.dual_potentials, ['nodes', 'groups']);
  const { nodes: nodeRows, groups: groupRows } = receipt.dual_potentials;
  const nodes = new Map(), groups = new Map(), assignments = new Map(), usage = new Map();
  const boundedPotential = value => decimal(value, 95_000_000_000n, true);
  const rowId = field => row => {
    shape(row, [field, 'potential']);
    return row[field];
  };
  orderedIds(nodeRows, maxNodes, rowId('node_id'), (row, key) => nodes.set(key, boundedPotential(row.potential)), 2);
  orderedIds(groupRows, maxGroups, rowId('group_id'), (row, key) => groups.set(key, boundedPotential(row.potential)));
  check(nodes.get(nodeRows[0].node_id) === 0n);
  let highest = 0n, lowest = 0n;
  for (const potentials of [nodes, groups]) for (const value of potentials.values()) {
    if (value > highest) highest = value;
    if (value < lowest) lowest = value;
  }
  check(highest - lowest <= BigInt(nodes.size + groups.size - 1) * BigInt(maxCost));

  const outgoing = new Map(), incoming = new Map();
  let previous, objective = 0n, forced = 0n;
  for (const row of rows(receipt.assignments, 0, maxArcs)) {
    shape(row, ['arc_id', 'from', 'to', 'flow', 'min_flow', 'capacity', 'unit_cost', 'line_cost']);
    check(id(row.arc_id) && !assignments.has(row.arc_id) && row.from !== row.to && nodes.has(row.from) && nodes.has(row.to) &&
      (previous === undefined || arcOrder(previous, row) < 0));
    const flow = decimal(row.flow, 1_000_000n), lower = decimal(row.min_flow, 1_000_000n);
    const capacity = decimal(row.capacity, 1_000_000n), cost = decimal(row.unit_cost, 1_000_000_000n, true);
    const line = decimal(row.line_cost, 1_000_000_000_000_000n, true);
    check(flow > 0n && lower <= flow && flow <= capacity && line === flow * cost);
    objective += line;
    forced += lower;
    outgoing.set(row.from, (outgoing.get(row.from) ?? 0n) + flow);
    incoming.set(row.to, (incoming.get(row.to) ?? 0n) + flow);
    assignments.set(row.arc_id, { from: row.from, to: row.to, flow, lower, capacity, cost });
    previous = row;
  }
  const balances = new Map();
  let demand = 0n;
  for (const name of nodes.keys()) {
    const net = (outgoing.get(name) ?? 0n) - (incoming.get(name) ?? 0n);
    check(abs(net) <= BigInt(maxSupply));
    balances.set(name, net);
    if (net > 0n) demand += net;
  }
  check(decimal(receipt.demand_satisfied, 32_000_000n) === demand &&
    decimal(receipt.objective, 512_000_000_000_000_000n, true) === objective);

  let groupedFlow = 0n;
  orderedIds(receipt.group_usage, maxGroups, row => {
    shape(row, ['group_id', 'axis', 'total_flow', 'limit']);
    return row.group_id;
  }, (row, key) => {
    check(groups.has(key) && (row.axis === tail || row.axis === head));
    const flow = decimal(row.total_flow, 16_000_000n), limit = decimal(row.limit, 16_000_000n);
    check(flow <= limit);
    groupedFlow += flow;
    usage.set(key, { axis: row.axis, flow, limit });
  });
  check(usage.size === groups.size);
  return { nodes, groups, assignments, usage, balances, outgoing, incoming, demand, forced, highest, groupedFlow };
}

function slackHolds({ flow, lower, capacity }, reduced) {
  return (flow === capacity || reduced >= 0n) && (flow === lower || reduced <= 0n);
}

function gcd(a, b) {
  while (b !== 0n) [a, b] = [b, a % b];
  return a;
}

const ascending = (a, b) => a < b ? -1 : a > b ? 1 : 0;

function checkWholeArcUsage({ assignments, usage, groupedFlow }) {
  if (groupedFlow === 0n) return;
  const flows = Array.from(assignments.values(), row => row.flow).sort(ascending);
  const total = sum(flows), minimum = flows[0], divisor = flows.reduce(gcd, 0n);
  const byAxis = new Map([[tail, []], [head, []]]);
  for (const { axis, flow } of usage.values()) {
    if (flow === 0n) continue;
    check(flow <= total && flow >= minimum && flow % divisor === 0n &&
      (flow === total || total - flow >= minimum));
    byAxis.get(axis).push(flow);
  }
  for (const values of byAxis.values()) {
    values.sort(ascending);
    const axisTotal = sum(values);
    check(values.length <= flows.length && axisTotal <= total &&
      (axisTotal === 0n || axisTotal === total || total - axisTotal >= minimum));
    let usagePrefix = 0n, flowPrefix = 0n;
    let eligibleCount = 0, eligibleFlow = 0n;
    for (const [i, value] of values.entries()) {
      usagePrefix += value;
      flowPrefix += flows[i];
      check(usagePrefix >= flowPrefix);
      // Each group in this prefix can only use arcs with flow at most value.
      while (eligibleCount < flows.length && flows[eligibleCount] <= value) {
        eligibleFlow += flows[eligibleCount];
        eligibleCount++;
      }
      check(eligibleCount >= i + 1 && usagePrefix <= eligibleFlow);
      // When every arc is used by a different group, every group is a single arc.
      if (values.length === flows.length) check(value === flows[i]);
    }
  }
  check(groupedFlow <= total);
}

// Each visible member contributes its flow on the potential interval allowed by
// its residual directions. Sweep bounded integer keys to check group throughput
// without searching all assignments for every group.
function checkMemberVolume(proof, axis) {
  const ceiling = 95_000_000_000n;
  const events = [];
  for (const row of proof.assignments.values()) {
    const pivot = axis === tail ? proof.nodes.get(row.to) - row.cost : proof.nodes.get(row.from) + row.cost;
    const lower = (axis === tail ? row.flow < row.capacity : row.flow > row.lower) ? pivot : -ceiling;
    const upper = (axis === tail ? row.flow > row.lower : row.flow < row.capacity) ? pivot : ceiling;
    if (lower > upper || lower > ceiling || upper < -ceiling) continue;
    const start = lower < -ceiling ? -ceiling : lower, end = upper > ceiling ? ceiling : upper;
    events.push({ value: start + ceiling, change: row.flow }, { value: end + ceiling + 1n, change: -row.flow });
  }
  for (const [key, row] of proof.usage) {
    if (row.axis === axis && row.flow > 0n) events.push({ value: proof.groups.get(key) + ceiling, required: row.flow });
  }
  let ordered = events, scratch = Array(events.length);
  const offsets = new Uint16Array(256);
  for (let shift = 0n; shift < 40n; shift += 8n) {
    offsets.fill(0);
    const bucket = row => Number((row.value >> shift) & 255n);
    for (const row of ordered) offsets[bucket(row)]++;
    let at = 0;
    for (const [i, count] of offsets.entries()) {
      offsets[i] = at;
      at += count;
    }
    for (const row of ordered) scratch[offsets[bucket(row)]++] = row;
    [ordered, scratch] = [scratch, ordered];
  }
  let available = 0n;
  for (const event of ordered) {
    if (event.change !== undefined) available += event.change;
    else check(available >= event.required);
  }
}

function localOptimal(proof) {
  const { nodes, groups, assignments, usage, groupedFlow, forced } = proof;
  // Membership and zero-flow arcs are absent here. Check necessary conditions over
  // visible flow, including dual constraints for directly checkable arcs.
  checkWholeArcUsage(proof);
  const axes = new Map();
  for (const [axis, totals] of [[tail, proof.outgoing], [head, proof.incoming]]) {
    let maxFlow = 0n, low = null, high = null, lowestNode = 0n, highestNode = 0n;
    for (const [node, potential] of nodes) {
      if (potential < lowestNode) lowestNode = potential;
      if (potential > highestNode) highestNode = potential;
      const flow = totals.get(node) ?? 0n;
      if (flow > maxFlow) maxFlow = flow;
      if (flow === 0n) continue;
      if (low === null || potential < low) low = potential;
      if (high === null || potential > high) high = potential;
    }
    axes.set(axis, {
      maxFlow, low, high, lowestNode, highestNode,
      minGroup: null, maxGroup: null, atPotential: new Map(), throughput: 0n,
    });
  }
  for (const [group, { axis, flow, limit }] of usage) {
    const stats = axes.get(axis), potential = groups.get(group);
    if (flow === 0n) {
      if (limit > 0n) check(axis === tail ? stats.highestNode >= potential : stats.lowestNode <= potential);
      continue;
    }
    check(flow <= stats.maxFlow && flow <= BigInt(assignments.size) * BigInt(maxCapacity));
    // The shared endpoint must support the bundle's applicable inequalities.
    if (axis === tail) {
      if (flow < limit) check(stats.high >= potential);
      if (flow > forced) check(stats.low <= potential);
    } else {
      if (flow < limit) check(stats.low <= potential);
      if (flow > forced) check(stats.high >= potential);
    }
    if (stats.minGroup === null || potential < stats.minGroup) stats.minGroup = potential;
    if (stats.maxGroup === null || potential > stats.maxGroup) stats.maxGroup = potential;
    const atPotential = stats.atPotential.get(potential) ?? 0n;
    if (flow > atPotential) stats.atPotential.set(potential, flow);
    if (flow > stats.throughput) stats.throughput = flow;
  }
  function canGroup(row, stats, target, tailAxis) {
    if (stats.throughput < row.flow) return false;
    if (row.flow < row.capacity && row.flow > row.lower) return (stats.atPotential.get(target) ?? 0n) >= row.flow;
    const needForward = row.flow < row.capacity;
    const needReverse = row.flow > row.lower;
    if (tailAxis) return (!needForward || stats.maxGroup >= target) && (!needReverse || stats.minGroup <= target);
    return (!needForward || stats.minGroup <= target) && (!needReverse || stats.maxGroup >= target);
  }

  let mustGroup = 0n;
  for (const row of assignments.values()) {
    const from = nodes.get(row.from), to = nodes.get(row.to);
    if (slackHolds(row, row.cost + from - to)) continue;
    check(canGroup(row, axes.get(tail), to - row.cost, true) || canGroup(row, axes.get(head), from + row.cost, false));
    mustGroup += row.flow;
  }
  check(mustGroup <= groupedFlow);
  for (const axis of [tail, head]) {
    if (axes.get(axis).throughput > 0n) checkMemberVolume(proof, axis);
  }
}

function precedence(graph) {
  if (graph.totalSupply !== graph.totalDemand) return { reason: imbalance };
  let conflict;
  for (const arc of graph.arcs.values()) {
    if (arc.lower > arc.capacity && (conflict === undefined || arcOrder(arc, conflict) < 0)) conflict = arc;
  }
  if (conflict !== undefined) return { reason: pinConflict, id: conflict.arc_id };
  for (const [key, group] of graph.groups) {
    if (group.lower > group.limit && (conflict === undefined || scalarOrder(key, conflict) < 0)) conflict = key;
  }
  return conflict === undefined ? null : { reason: groupConflict, id: conflict };
}

function verifyCut(graph, receipt) {
  const { nodes, groups } = cutSide(receipt);
  check(nodes.size < graph.supplies.size);
  let net = 0n, outbound = 0n;
  for (const key of nodes) {
    check(graph.supplies.has(key));
    net += graph.supplies.get(key);
  }
  for (const key of groups) check(graph.groups.has(key));
  for (const arc of graph.arcs.values()) {
    const from = nodes.has(arc.from), to = nodes.has(arc.to);
    if (from) net -= arc.lower;
    if (to) net += arc.lower;
    const key = graph.membership.get(arc.arc_id);
    if (key === undefined) {
      if (from && !to) outbound += arc.capacity - arc.lower;
      continue;
    }
    if (graph.groups.get(key).axis === tail ? groups.has(key) && !to : from && !groups.has(key)) {
      outbound += arc.capacity - arc.lower;
    }
  }
  for (const [key, group] of graph.groups) {
    const anchored = nodes.has(group.anchor), inside = groups.has(key);
    if (group.axis === tail ? anchored && !inside : inside && !anchored) outbound += group.limit - group.lower;
  }
  check(net > outbound && receipt.cut_net_supply === String(net) &&
    receipt.cut_outbound_capacity === String(outbound) && receipt.deficit === String(net - outbound));
}

function verifyOptimal(graph, proof) {
  const { nodes, groups, balances, assignments, usage, demand, highest } = proof;
  check(nodes.size === graph.supplies.size && groups.size === graph.groups.size && demand === graph.totalSupply);
  const vertices = new Map(), bundles = new Map();
  const tight = [], reached = new Set();
  function index(potentials, result) {
    for (const [id, potential] of potentials) {
      const rank = tight.length;
      tight.push([]);
      result.set(id, { rank, potential });
      if (potential === highest) reached.add(rank);
    }
  }
  index(nodes, vertices);
  index(groups, bundles);
  function edge(from, to, flow, lower, capacity, cost) {
    const reduced = cost + from.potential - to.potential;
    check(flow >= lower && flow <= capacity && slackHolds({ flow, lower, capacity }, reduced));
    if (reduced === 0n) {
      if (flow < capacity) tight[from.rank].push(to.rank);
      if (flow > lower) tight[to.rank].push(from.rank);
    }
  }

  const inspected = { nodes: 0, arcs: 0, groups: 0, members: 0 };
  for (const [name, supply] of graph.supplies) {
    inspected.nodes++;
    check(balances.get(name) === supply);
  }
  for (const key of assignments.keys()) check(graph.arcs.has(key));
  for (const arc of graph.arcs.values()) {
    inspected.arcs++;
    const row = assignments.get(arc.arc_id), flow = row?.flow ?? 0n;
    if (row !== undefined) check(row.from === arc.from && row.to === arc.to &&
      row.lower === arc.lower && row.capacity === arc.capacity && row.cost === arc.cost);
    const key = graph.membership.get(arc.arc_id);
    const from = vertices.get(arc.from), to = vertices.get(arc.to);
    if (key === undefined) {
      edge(from, to, flow, arc.lower, arc.capacity, arc.cost);
    } else if (graph.groups.get(key).axis === tail) {
      edge(bundles.get(key), to, flow, arc.lower, arc.capacity, arc.cost);
    } else {
      edge(from, bundles.get(key), flow, arc.lower, arc.capacity, arc.cost);
    }
  }
  for (const [key, group] of graph.groups) {
    inspected.groups++;
    const row = usage.get(key);
    check(row !== undefined && row.limit === group.limit && row.axis === group.axis);
    let flow = 0n;
    for (const arc of group.members) {
      inspected.members++;
      flow += assignments.get(arc.arc_id)?.flow ?? 0n;
    }
    check(flow === row.flow);
    const anchor = vertices.get(group.anchor), bundle = bundles.get(key);
    if (group.axis === tail) edge(anchor, bundle, flow, group.lower, group.limit, 0n);
    else edge(bundle, anchor, flow, group.lower, group.limit, 0n);
  }
  // Tight residual reachability certifies the virtual-source distances.
  for (const rank of reached) for (const next of tight[rank]) reached.add(next);
  check(reached.size === tight.length);
  return inspected;
}

function verifyForRequest(graph, receipt) {
  check(receipt.problem_id === graph.problem);
  const conflict = precedence(graph);
  if (conflict === null) {
    if (receipt.verdict === 'optimal') return verifyOptimal(graph, readOptimal(receipt));
    check(receipt.infeasibility_reason === cutReason);
    verifyCut(graph, receipt);
    return;
  }
  check(receipt.verdict === 'infeasible' && receipt.infeasibility_reason === conflict.reason);
  switch (conflict.reason) {
    case imbalance:
      check(receipt.total_supply === String(graph.totalSupply) && receipt.total_demand === String(graph.totalDemand));
      break;
    case pinConflict:
      check(receipt.arc_id === conflict.id);
      break;
    case groupConflict: {
      const group = graph.groups.get(conflict.id);
      check(receipt.group_id === conflict.id && receipt.forced_pin_flow === String(group.lower) && receipt.limit === String(group.limit));
    }
  }
}

export function checkOptimalAssignmentReceipt(receipt) {
  receiptShape(receipt);
  if (receipt.verdict === 'optimal') localOptimal(readOptimal(receipt));
  else localInfeasibility(receipt);
  return true;
}

export function verifyOptimalAssignmentBinding(doc, receipt, body) {
  // The registry calls after comparing the receipt digest to its request digest.
  const graph = requestGraph(doc);
  // For validated integer JSON, property order does not change the byte length.
  check(new TextEncoder().encode(body ?? JSON.stringify(doc)).length <= 524_288);
  receiptShape(receipt);
  if (receipt.verdict === 'infeasible') localInfeasibility(receipt);
  return verifyForRequest(graph, receipt);
}

export function bindOptimalAssignment(doc, body) {
  return receipt => {
    try {
      verifyOptimalAssignmentBinding(doc, receipt, body);
      return null;
    } catch {
      return 'The optimal assignment certificate must match the submitted network and constraints.';
    }
  };
}

const schemaInteger = (minimum, maximum, extra) => ({ type: 'integer', minimum, maximum, ...extra });
const array = (items, maxItems, extra) => ({ type: 'array', items, maxItems, ...extra });
const record = (properties, required = Object.keys(properties)) => ({
  type: 'object', properties, required, additionalProperties: false,
});
const choices = (...values) => ({ type: 'string', enum: values });
const graphId = { type: 'string', pattern: idPattern, minLength: 1, maxLength: maxId };
const problemIdSchema = { type: 'string', pattern: problemPattern, minLength: 1, maxLength: 128 };
const ids = (max, minItems = 0) => array(graphId, max, { minItems, uniqueItems: true });
const endpoints = { arc_id: graphId, from: graphId, to: graphId };
const requiredArc = ['arc_id', 'from', 'to', 'capacity', 'cost'];
const sample = {
  nodes: [{ node_id: 's', supply: 3 }, { node_id: 't', supply: -3 }],
  arcs: [
    { arc_id: 'a', from: 's', to: 't', capacity: 2, cost: -3, min_flow: 1 },
    { arc_id: 'b', from: 's', to: 't', capacity: 2, cost: 1 },
    { arc_id: 'c', from: 's', to: 't', capacity: 3, cost: 5 },
  ],
  groups: [{ group_id: 'team', arc_ids: ['a', 'b'], limit: 2 }],
  pins: ['a'],
};
const caughtSample = {
  nodes: [{ node_id: 's', supply: 2 }, { node_id: 'w', supply: 1 }, { node_id: 't', supply: -3 }],
  arcs: [
    { arc_id: 'a', from: 's', to: 't', capacity: 2, cost: 0, min_flow: 1 },
    { arc_id: 'b', from: 'w', to: 't', capacity: 1, cost: 0 },
  ],
  groups: [{ group_id: 'team', arc_ids: ['a', 'b'], limit: 2 }],
  pins: ['a'],
};
const input = {
  ...record({
    problem_id: problemIdSchema,
    nodes: array(record({ node_id: graphId, supply: schemaInteger(-maxSupply, maxSupply) }), maxNodes, { minItems: 2 }),
    arcs: array(record({
      ...endpoints, capacity: schemaInteger(0, maxCapacity), cost: schemaInteger(-maxCost, maxCost),
      min_flow: schemaInteger(0, maxCapacity, { default: 0, description: 'Cannot exceed the capacity of this arc.' }),
    }, requiredArc), maxArcs, { minItems: 1 }),
    groups: array(record({ group_id: graphId, arc_ids: ids(maxMembers, 1), limit: schemaInteger(0, maxLimit) }), maxGroups, { default: [] }),
    pins: { ...ids(maxPins), default: [] },
  }, ['nodes', 'arcs']),
  examples: [sample, caughtSample],
  description: 'Supply is net export. IDs are unique within each family. Arc endpoints must name distinct nodes. Groups are disjoint and each shares a tail or a head. Pins name arcs and enforce a minimum flow of one.',
};

const help = 'Solve exact integer assignment with signed costs, minimum flows and shared group limits.';

export default {
  type: 'stateless', api: kind, units: 3,
  catalog: {
    name: 'Optimal Assignment API', domain: 'Operations planning', note: help,
    limit: 'Up to 64 nodes, 512 arcs, 32 groups and 64 pins',
  },
  release: { keywords: ['optimal-assignment'], scopeNote: boundary, capabilityDomain: 'Operations planning' },
  operations: [{
    path, kind, schema, parse,
    method: 'solveOptimalAssignment', tool: 'solve_optimal_assignment', command: 'solve-optimal-assignment',
    label: 'Optimal assignment', toolDescription: help, documentDescription: input.description, documentSchema: input,
    optionalEchoes: ['problem_id'], bind: bindOptimalAssignment,
    verifier: {
      graded: true, alwaysFalse: [], artifacts: [],
      invariants: [{
        description: 'carry consistent exact assignment or infeasibility fields and the fixed scope',
        holds: checkOptimalAssignmentReceipt,
      }],
    },
    cli: { help },
    release: { exampleFile: 'optimal-assignment.json', boundary },
  }],
};
