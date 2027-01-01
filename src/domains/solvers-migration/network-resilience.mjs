const kind = 'network_resilience';
const schema = 'presencis-network-resilience-v1';
const path = '/v1/compute/network-resilience';
const requestError = 'invalid_network_resilience_request';
const parse = { exactNumbers: true, exactIntCode: requestError };
const maxNodes = 64, maxLinks = 512, maxPaths = 16, maxWeight = 1_000_000_000;
const maxLinkWeight = BigInt(maxWeight);
const maxSum = 512_000_000_000n;
const maxPotential = 125_000_000_000n;
const modes = ['edge', 'node'];
const objectives = ['min_links', 'min_isolation_cost'];
const authenticatedTiers = ['licensed_tier1', 'sandbox_key', 'test_billing_sandbox'];
const verdicts = ['disconnected', 'insufficient_survivability', 'fragile_spof', 'resilient'];
const findings = [
  'no_st_path', 'disconnected_projection', 'insufficient_disjoint_paths', 'fault_budget_unmet',
  'single_route_bottleneck', 'bridge_present', 'articulation_present', 'cascade_exposure',
];
const boundary = 'Results cover the submitted live links and declared direction. Structural results use the undirected projection with each physical link counted once. Routing, capacity and cascade solve independent objectives under the submitted failure assumptions. Request-bound offline checks prove routing cost, disjoint count, source-to-target flow and cascade optimality, and check the global partition weight. The solver computes the global optimum. No operational availability, traffic demand, unsubmitted failure or executed breaker action is attested.';

const scalarPattern = '^[^\\p{Cc}\\p{Cs}\\p{Zl}\\p{Zp}]+$(?![\\s\\S])';
const scalarId = new RegExp(scalarPattern, 'u');
const topologyId = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$(?![\s\S])/u;
const int = (minimum, maximum, extra) => ({ type: 'integer', minimum, maximum, ...extra });
const array = (items, maxItems, extra) => ({ type: 'array', items, maxItems, ...extra });
const record = (properties, required = Object.keys(properties)) => ({
  type: 'object', properties, required, additionalProperties: false,
});
const choice = (values, extra) => ({ type: 'string', enum: values, ...extra });
const flag = { type: 'boolean' };
const identifier = { type: 'string', minLength: 1, maxLength: maxNodes, pattern: scalarPattern };
const topology = { type: 'string', minLength: 1, maxLength: 128, pattern: '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' };
const nodeSet = (minItems = 0) => array(identifier, maxNodes, { minItems, uniqueItems: true });
const weight = int(1, maxWeight);
const endpoints = { link_id: identifier, from: identifier, to: identifier };
const sample = {
  nodes: ['gateway', 'west', 'east', 'service'],
  links: [
    { link_id: 'gw-west', from: 'gateway', to: 'west', capacity: 8, cost: 1 },
    { link_id: 'west-service', from: 'west', to: 'service', capacity: 8, cost: 2 },
    { link_id: 'gw-east', from: 'gateway', to: 'east', capacity: 5, cost: 2 },
    { link_id: 'east-service', from: 'east', to: 'service', capacity: 6, cost: 3 },
  ],
  source: 'gateway', target: 'service', disjoint_mode: 'node', fault_budget: 1,
  cascade_isolation: { fault_origins: ['gateway'], protected_targets: ['service'] },
};
const caughtSample = { ...sample, links: sample.links.map(link =>
  link.link_id === 'gw-east' ? { ...link, health_failed: true } : link) };
const input = {
  ...record({
    nodes: nodeSet(2),
    links: array(record({
      ...endpoints, capacity: weight, cost: weight, live: { ...flag, default: true },
      health_failed: { ...flag, default: false }, isolation_cost: { ...weight, default: 1 },
    }, ['link_id', 'from', 'to', 'capacity', 'cost']), maxLinks),
    source: identifier, target: identifier, topology_id: topology,
    directed: { ...flag, default: true }, k_disjoint: int(1, maxPaths, { default: 2 }),
    fault_budget: int(0, maxPaths - 1, { default: 0 }), disjoint_mode: choice(modes, { default: 'edge' }),
    cascade_isolation: record({
      fault_origins: nodeSet(1), protected_targets: nodeSet(1), objective: choice(objectives, { default: 'min_links' }),
    }, ['fault_origins', 'protected_targets']),
  }, ['nodes', 'links', 'source', 'target']),
  description: 'Terminals and link endpoints must name submitted nodes. Links must have distinct endpoints and unique IDs. The requested path count must exceed the fault budget. Cascade terminal sets must be disjoint.',
  examples: [sample, caughtSample],
};
const rowLists = n => Array.from({ length: n }, () => []);
const equal = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
const integer = (v, min, max) => Number.isSafeInteger(v) && v >= min && v <= max;
const isId = v => typeof v === 'string' && v.length <= 2 * maxNodes && scalarId.test(v) && [...v].length <= maxNodes;
const size = (v, min, max) => Array.isArray(v) && v.length >= min && v.length <= max;
const isObject = v => v !== null && typeof v === 'object' && [null, Object.prototype].includes(Object.getPrototypeOf(v));
const has = Object.hasOwn;

function check(condition) {
  if (!condition) throw new TypeError('Invalid network resilience document or proof.');
}

function shape(value, required, optional = []) {
  check(isObject(value));
  const keys = Object.keys(value);
  check(keys.length <= required.length + optional.length && required.every(key => has(value, key)) &&
    keys.every(key => required.includes(key) || optional.includes(key)));
}

function optional(doc, key, fallback, valid) {
  if (!has(doc, key)) return fallback;
  check(valid(doc[key]));
  return doc[key];
}

function unique(values, low, high, valid) {
  check(size(values, low, high) && values.every(valid));
  const set = new Set(values);
  check(set.size === values.length);
  return set;
}

// Byte order in UTF-8 preserves Unicode scalar order. Bucket passes also handle proper prefixes.
function rankedNames(names) {
  const encoder = new TextEncoder();
  let rows = names.map(name => ({ name, bytes: encoder.encode(name) }));
  let sorted = Array(rows.length);
  const offsets = new Uint16Array(257);
  const width = Math.max(...rows.map(row => row.bytes.length));
  const bucket = (row, at) => (row.bytes[at] ?? -1) + 1;
  for (let at = width - 1; at >= 0; at--) {
    offsets.fill(0);
    for (const row of rows) offsets[bucket(row, at)]++;
    let start = 0;
    for (const [i, count] of offsets.entries()) {
      offsets[i] = start;
      start += count;
    }
    for (const row of rows) sorted[offsets[bucket(row, at)]++] = row;
    [rows, sorted] = [sorted, rows];
  }
  return rows.map(row => row.name);
}

function readGraph(doc) {
  shape(doc, ['nodes', 'links', 'source', 'target'],
    ['topology_id', 'directed', 'k_disjoint', 'fault_budget', 'disjoint_mode', 'cascade_isolation']);
  const topology_id = optional(doc, 'topology_id', null, v => typeof v === 'string' && v.length <= 128 && topologyId.test(v));
  const directed = optional(doc, 'directed', true, v => typeof v === 'boolean');
  const k_disjoint = optional(doc, 'k_disjoint', 2, v => integer(v, 1, maxPaths));
  const fault_budget = optional(doc, 'fault_budget', 0, v => integer(v, 0, maxPaths - 1));
  const disjoint_mode = optional(doc, 'disjoint_mode', 'edge', v => modes.includes(v));
  check(k_disjoint > fault_budget);
  unique(doc.nodes, 2, maxNodes, isId);
  const names = rankedNames(doc.nodes);
  const rank = new Map(names.map((name, i) => [name, i]));
  const source = rank.get(doc.source), target = rank.get(doc.target);
  check(source !== undefined && target !== undefined && source !== target);

  check(size(doc.links, 0, maxLinks));
  const byId = new Map(), links = [], out = rowLists(names.length);
  let excluded = 0;
  for (const row of doc.links) {
    shape(row, ['link_id', 'from', 'to', 'capacity', 'cost'], ['isolation_cost', 'live', 'health_failed']);
    const { link_id: id, capacity, cost } = row;
    check(isId(id) && !byId.has(id) && integer(capacity, 1, maxWeight) && integer(cost, 1, maxWeight));
    let from = rank.get(row.from), to = rank.get(row.to);
    check(from !== undefined && to !== undefined && from !== to);
    if (!directed && from > to) [from, to] = [to, from];
    const live = optional(row, 'live', true, v => typeof v === 'boolean');
    const failed = optional(row, 'health_failed', false, v => typeof v === 'boolean');
    const isolation = optional(row, 'isolation_cost', 1, v => integer(v, 1, maxWeight));
    const link = { id, from, to, capacity: BigInt(capacity), cost: BigInt(cost), isolation: BigInt(isolation), live: live && !failed };
    byId.set(id, link);
    if (link.live) {
      links.push(link);
      out[from].push({ to, link });
      if (!directed) out[to].push({ to: from, link });
    } else excluded++;
  }

  let cascade = null;
  if (has(doc, 'cascade_isolation')) {
    const demand = doc.cascade_isolation;
    shape(demand, ['fault_origins', 'protected_targets'], ['objective']);
    const readSet = values => new Set([...unique(values, 1, maxNodes, name => rank.has(name))].map(name => rank.get(name)));
    const origins = readSet(demand.fault_origins), targets = readSet(demand.protected_targets);
    check([...targets].every(node => !origins.has(node)));
    cascade = { origins, targets, objective: optional(demand, 'objective', 'min_links', v => objectives.includes(v)) };
  }
  return {
    names, rank, source, target, directed, byId, links, out, excluded, cascade, missingLinks: 0,
    nodeMode: disjoint_mode === 'node',
    echoes: {
      topology_id, directed, k_disjoint, fault_budget, disjoint_mode, source: doc.source, target: doc.target,
      node_count: names.length, submitted_link_count: byId.size, admitted_link_count: links.length,
    },
  };
}

const decimalPattern = /^(?:0|[1-9][0-9]*)$(?![\s\S])/u;
const bound = String(maxSum), linkBound = String(maxWeight), potentialBound = String(maxPotential);
const pathBound = String((maxNodes - 1) * maxWeight), capacitySumBound = String(maxPaths * maxWeight);
function decimalForm(v, ceiling, positive = false) {
  check(typeof v === 'string' && v.length <= ceiling.length &&
    (v.length < ceiling.length || v <= ceiling) && decimalPattern.test(v) && (!positive || v !== '0'));
}
function decimal(v, ceiling = bound) {
  decimalForm(v, ceiling);
  return BigInt(v);
}

function rows(values, max, visit) {
  check(size(values, 0, max));
  for (const row of values) visit(row);
}
function ids(values, min, max) {
  return unique(values, min, max, isId);
}
function physicalRows(values, members = []) {
  rows(values, maxLinks, row => {
    shape(row, ['link_id', 'from', 'to', ...members]);
    check(isId(row.link_id) && isId(row.from) && isId(row.to));
    for (const field of members) decimalForm(row[field], linkBound, true);
  });
}

function integerFieldsHold(receipt) {
  const r = receipt.disjoint_routing, structure = receipt.structural_resilience;
  return integer(receipt.k_disjoint, 1, maxPaths) && integer(receipt.fault_budget, 0, maxPaths - 1) &&
    integer(receipt.node_count, 2, maxNodes) && integer(receipt.submitted_link_count, 0, maxLinks) &&
    integer(receipt.admitted_link_count, 0, maxLinks) && integer(r?.max_disjoint_paths, 0, maxLinks) &&
    integer(r?.achieved_disjoint_paths, 0, maxPaths) && integer(structure?.connected_components, 1, maxNodes) &&
    integer(structure?.cycle_rank, 0, maxLinks) && size(r?.disjoint_paths, 0, maxPaths) &&
    r.disjoint_paths.every((p, i) => integer(p?.path_index, 0, maxPaths - 1) && p.path_index === i &&
      integer(p.hop_count, 1, maxNodes - 1));
}

function checkSummary(receipt) {
  const r = receipt.disjoint_routing, structure = receipt.structural_resilience, cascade = receipt.cascade_isolation;
  const count = r.max_disjoint_paths;
  const applied = [
    count === 0, structure.connected_components > 1, r.achieved_disjoint_paths < receipt.k_disjoint,
    count <= receipt.fault_budget, count === 1, structure.bridges.length > 0, structure.articulation_points.length > 0,
    cascade !== null && cascade.exposed_protected_targets.length > 0,
  ];
  const verdict = applied[0] || applied[1] ? verdicts[0] : applied[2] ? verdicts[1] :
    applied[4] || applied[5] || applied[6] ? verdicts[2] : verdicts[3];
  check(size(receipt.finding_codes, 0, findings.length) &&
    equal(receipt.finding_codes, findings.filter((_, i) => applied[i])) && receipt.verdict === verdict);
}

function certificateShape(receipt) {
  shape(receipt, [
    'kind', 'schema', 'doc_sha256', 'topology_id', 'directed', 'source', 'target', 'k_disjoint', 'fault_budget',
    'disjoint_mode', 'node_count', 'submitted_link_count', 'admitted_link_count', 'excluded_link_ids',
    'disjoint_routing', 'st_flow_cut', 'structural_resilience', 'cascade_isolation', 'finding_codes', 'verdict',
    'honesty_boundary',
  ], ['key_id', 'receipt_sha256', 'signatures', 'observed_at', 'tenant_id', 'attestation_tier', 'production_audit_eligible']);
  check(receipt.kind === kind && receipt.schema === schema &&
    typeof receipt.doc_sha256 === 'string' && /^[0-9a-f]{64}$(?![\s\S])/u.test(receipt.doc_sha256));
  if (receipt.attestation_tier === 'public_sandbox') {
    check(!has(receipt, 'tenant_id'));
  } else {
    check(authenticatedTiers.includes(receipt.attestation_tier));
    if (has(receipt, 'tenant_id')) {
      const tenant = receipt.tenant_id;
      check(typeof tenant === 'string' && tenant.length > 0 && tenant.length <= 512 && [...tenant].length <= 256 && !/^pub[_:]/u.test(tenant));
    }
  }
  check(integerFieldsHold(receipt) && receipt.k_disjoint > receipt.fault_budget &&
    receipt.honesty_boundary === boundary && typeof receipt.directed === 'boolean' && modes.includes(receipt.disjoint_mode) &&
    isId(receipt.source) && isId(receipt.target) && receipt.source !== receipt.target &&
    (receipt.topology_id === null ||
      (typeof receipt.topology_id === 'string' && receipt.topology_id.length <= 128 && topologyId.test(receipt.topology_id))));
  check(receipt.admitted_link_count + ids(receipt.excluded_link_ids, 0, maxLinks).size === receipt.submitted_link_count);

  const r = receipt.disjoint_routing;
  shape(r, ['disjoint_paths', 'achieved_disjoint_paths', 'max_disjoint_paths', 'survivability_satisfied',
    'total_disjoint_cost', 'aggregate_bottleneck_capacity', 'menger_cut_witness', 'cost_potentials']);
  check(r.disjoint_paths.length === r.achieved_disjoint_paths && r.max_disjoint_paths <= receipt.admitted_link_count &&
    r.achieved_disjoint_paths === Math.min(receipt.k_disjoint, r.max_disjoint_paths) &&
    r.survivability_satisfied === (r.achieved_disjoint_paths === receipt.k_disjoint));
  let hops = 0, pathCost = 0n, pathCapacity = 0n;
  for (const p of r.disjoint_paths) {
    shape(p, ['path_index', 'nodes', 'link_ids', 'hop_count', 'total_cost', 'bottleneck_capacity']);
    hops += p.hop_count;
    check(hops <= receipt.admitted_link_count && size(p.nodes, p.hop_count + 1, p.hop_count + 1) &&
      size(p.link_ids, p.hop_count, p.hop_count) && p.nodes.every(isId) && p.link_ids.every(isId));
    const cost = decimal(p.total_cost, pathBound), capacity = decimal(p.bottleneck_capacity, linkBound);
    check(cost > 0n && capacity > 0n && p.nodes[0] === receipt.source && p.nodes.at(-1) === receipt.target);
    pathCost += cost;
    pathCapacity += capacity;
  }
  decimalForm(r.total_disjoint_cost, bound);
  decimalForm(r.aggregate_bottleneck_capacity, capacitySumBound);
  check(r.total_disjoint_cost === String(pathCost) && r.aggregate_bottleneck_capacity === String(pathCapacity));
  check(size(r.cost_potentials, receipt.node_count, receipt.node_count));
  let prior = null, hasSource = false, hasTarget = false;
  for (const p of r.cost_potentials) {
    shape(p, ['node', 'in', 'out']);
    check(isId(p.node) && (prior === null || byScalar(prior, p.node) < 0));
    decimalForm(p.in, potentialBound);
    decimalForm(p.out, potentialBound);
    if (p.node === receipt.source) hasSource = true;
    if (p.node === receipt.target) hasTarget = true;
    if (p.node === receipt.source || r.achieved_disjoint_paths === 0) check(p.in === '0' && p.out === '0');
    if (p.node === receipt.target || receipt.disjoint_mode === 'edge') check(p.in === p.out);
    prior = p.node;
  }
  check(hasSource && hasTarget);
  const witness = r.menger_cut_witness;
  shape(witness, ['cut_nodes', 'cut_link_ids', 'unit_flow']);
  ids(witness.cut_nodes, 0, maxNodes);
  ids(witness.cut_link_ids, 0, maxLinks);
  check(witness.cut_nodes.length + witness.cut_link_ids.length === r.max_disjoint_paths);
  physicalRows(witness.unit_flow);
  check((witness.unit_flow.length === 0) === (r.max_disjoint_paths === 0));

  const st = receipt.st_flow_cut;
  shape(st, ['max_flow', 'min_cut_capacity', 'min_cut_partition', 'min_cut_edges', 'edge_flows']);
  decimalForm(st.max_flow, bound);
  check(st.max_flow === st.min_cut_capacity);
  shape(st.min_cut_partition, ['source_side', 'target_side']);
  ids(st.min_cut_partition.source_side, 1, maxNodes);
  ids(st.min_cut_partition.target_side, 1, maxNodes);
  physicalRows(st.min_cut_edges, ['capacity']);
  physicalRows(st.edge_flows, ['flow', 'capacity']);

  const structure = receipt.structural_resilience;
  shape(structure, ['connected_components', 'cycle_rank', 'articulation_points', 'bridges', 'global_min_cut']);
  check(structure.connected_components <= receipt.node_count &&
    structure.cycle_rank === receipt.admitted_link_count - receipt.node_count + structure.connected_components);
  ids(structure.articulation_points, 0, maxNodes);
  physicalRows(structure.bridges, ['capacity']);
  const global = structure.global_min_cut;
  shape(global, ['weight', 'partition', 'cut_link_ids']);
  decimalForm(global.weight, bound);
  shape(global.partition, ['side_a', 'side_b']);
  ids(global.partition.side_a, 1, maxNodes);
  ids(global.partition.side_b, 1, maxNodes);
  ids(global.cut_link_ids, 0, maxLinks);

  const cascade = receipt.cascade_isolation;
  if (cascade !== null) {
    shape(cascade, ['objective', 'fault_origins', 'protected_targets', 'blast_radius_before_cut',
      'exposed_protected_targets', 'already_isolated', 'breaker_cut_link_ids', 'breaker_cut_cost',
      'quarantined_nodes_after_cut', 'protected_nodes_safe', 'cascade_flow_witness']);
    check(objectives.includes(cascade.objective) && cascade.protected_nodes_safe === true &&
      typeof cascade.already_isolated === 'boolean');
    for (const field of ['fault_origins', 'protected_targets', 'blast_radius_before_cut', 'quarantined_nodes_after_cut']) {
      ids(cascade[field], 1, maxNodes);
    }
    ids(cascade.exposed_protected_targets, 0, maxNodes);
    ids(cascade.breaker_cut_link_ids, 0, maxLinks);
    decimalForm(cascade.breaker_cut_cost, bound);
    physicalRows(cascade.cascade_flow_witness, ['flow', 'weight']);
  }
  checkSummary(receipt);
}

function byScalar(a, b) {
  for (let at = 0; at < Math.min(a.length, b.length);) {
    const x = a.codePointAt(at), y = b.codePointAt(at);
    if (x !== y) return x - y;
    at += x > 0xffff ? 2 : 1;
  }
  return a.length - b.length;
}

const linkOrder = (a, b) => a.from - b.from || a.to - b.to || byScalar(a.id, b.id);

function checkedNodes(graph, names) {
  let last = -1;
  const result = new Set();
  for (const name of names) {
    const index = graph.rank.get(name);
    check(index > last);
    result.add(index);
    last = index;
  }
  return result;
}

function partition(graph, left, right) {
  const a = checkedNodes(graph, left), b = checkedNodes(graph, right);
  check(a.size > 0 && b.size > 0 && a.size + b.size === graph.names.length && [...b].every(node => !a.has(node)));
  return a;
}

function listedLinks(graph, values, live, unpack = id => id) {
  const result = new Map();
  let prior = null;
  check(values.length <= (live ? graph.links.length : graph.excluded));
  for (const row of values) {
    const link = graph.byId.get(unpack(row));
    check(link && link.live === live && (prior === null || linkOrder(prior, link) < 0));
    result.set(link, row);
    prior = link;
  }
  return result;
}
const rowId = row => row.link_id;

function orientation(graph, link, from, to) {
  if (from === graph.names[link.from] && to === graph.names[link.to]) return 1n;
  check(!graph.directed && from === graph.names[link.to] && to === graph.names[link.from]);
  return -1n;
}

function flood(out, starts, permits = () => true) {
  const reached = new Set(starts), queue = [...starts];
  for (let head = 0; head < queue.length; head++) for (const arc of out[queue[head]]) {
    if (!reached.has(arc.to) && permits(arc)) {
      reached.add(arc.to);
      queue.push(arc.to);
    }
  }
  return reached;
}

const sameSet = (a, b) => a.size === b.size && [...a].every(v => b.has(v));
const interior = (graph, node) => graph.nodeMode && node !== graph.source && node !== graph.target;

// Endpoints from path hops and witness rows describe the same physical links.
// The receipt can omit unused links and does not carry every link's capacity.
function graphFromReceipt(receipt) {
  const { disjoint_routing: routing, st_flow_cut: st, structural_resilience: structure, cascade_isolation: cascade } = receipt;
  const names = routing.cost_potentials.map(row => row.node);
  const rank = new Map(names.map((node, i) => [node, i]));
  const excluded = new Set(receipt.excluded_link_ids);
  const byId = new Map(), links = [], out = rowLists(names.length);
  const { directed } = receipt;
  const add = (id, fromName, toName, capacity) => {
    let from = rank.get(fromName), to = rank.get(toName);
    check(from !== undefined && to !== undefined && from !== to && !excluded.has(id));
    if (!directed && from > to) [from, to] = [to, from];
    const prior = byId.get(id);
    if (prior) {
      check(prior.from === from && prior.to === to);
      if (capacity !== undefined) {
        check(prior.capacity === undefined || prior.capacity === capacity);
        prior.capacity = capacity;
      }
      return;
    }
    const link = { id, from, to, live: true, capacity };
    byId.set(id, link);
    links.push(link);
    out[from].push({ to, link });
    if (!directed) out[to].push({ to: from, link });
  };
  for (const path of routing.disjoint_paths) {
    for (const [i, id] of path.link_ids.entries()) add(id, path.nodes[i], path.nodes[i + 1]);
  }
  for (const rows of [st.edge_flows, st.min_cut_edges, structure.bridges]) {
    for (const row of rows) add(row.link_id, row.from, row.to, BigInt(row.capacity));
  }
  for (const rows of [routing.menger_cut_witness.unit_flow, cascade?.cascade_flow_witness ?? []]) {
    for (const row of rows) add(row.link_id, row.from, row.to);
  }
  const mentioned = new Set(byId.keys());
  for (const id of structure.global_min_cut.cut_link_ids) {
    check(!excluded.has(id));
    mentioned.add(id);
  }
  check(mentioned.size <= receipt.admitted_link_count);
  return {
    names, rank, byId, links, out, directed, source: rank.get(receipt.source), target: rank.get(receipt.target),
    nodeMode: receipt.disjoint_mode === 'node', missingLinks: receipt.admitted_link_count - links.length,
  };
}

function checkLocalStructure(graph, structure) {
  const projection = walkProjection(graph);
  checkStructuralRows(graph, structure, projection);
  const { components, componentOf, firstComponent } = projection;
  const exactComponents = structure.connected_components === components;
  check(structure.connected_components <= components && structure.connected_components >= components - graph.missingLinks);

  const cut = structure.global_min_cut;
  const side = partition(graph, cut.partition.side_a, cut.partition.side_b);
  const disconnected = cut.weight === '0';
  check(side.has(0) && (structure.connected_components > 1) === disconnected);
  if (disconnected) {
    if (exactComponents) {
      check(sameSet(side, firstComponent));
    } else {
      // Side A is the first final component. Merging its disclosed components uses up part of the component deficit.
      const sideComponents = new Set([...side].map(node => componentOf[node]));
      check(sideComponents.size - 1 <= components - structure.connected_components);
    }
  }
  const cutIds = new Set(cut.cut_link_ids);
  for (const link of graph.links) {
    check((side.has(link.from) !== side.has(link.to)) === cutIds.has(link.id));
  }

  let knownWeight = 0n, unknown = 0n, prior = null;
  for (const id of cutIds) {
    const link = graph.byId.get(id);
    if (link) {
      check(prior === null || linkOrder(prior, link) < 0);
      prior = link;
    }
    if (link?.capacity === undefined) unknown++;
    else knownWeight += link.capacity;
  }
  const weight = decimal(cut.weight);
  check(weight >= knownWeight + unknown && weight <= knownWeight + unknown * maxLinkWeight);
  if (exactComponents) return componentOf;
  if (disconnected) return graph.names.map((_, node) => Number(side.has(node)));
}

function checkReceiptCertificates(receipt) {
  certificateShape(receipt);
  const graph = graphFromReceipt(receipt);
  const componentOf = checkLocalStructure(graph, receipt.structural_resilience);
  const routing = receipt.disjoint_routing, st = receipt.st_flow_cut;
  checkPaths(graph, routing, true);
  verifyMenger(graph, routing);
  checkCapacity(graph, st, componentOf);
  const flow = decimal(st.max_flow);
  check((routing.max_disjoint_paths === 0) === (flow === 0n) &&
    BigInt(routing.max_disjoint_paths) <= flow && BigInt(routing.aggregate_bottleneck_capacity) <= flow);
  if (!graph.directed && flow === 0n) check(receipt.structural_resilience.connected_components > 1);
  checkCascade(graph, receipt.cascade_isolation, componentOf);
}

function pathOrder(a, b) {
  if (a.total !== b.total) return a.total < b.total ? -1 : 1;
  if (a.ids.length !== b.ids.length) return a.ids.length - b.ids.length;
  for (const [i, node] of a.nodes.entries()) if (node !== b.nodes[i]) return node - b.nodes[i];
  for (const [i, id] of a.ids.entries()) {
    const order = byScalar(id, b.ids[i]);
    if (order) return order;
  }
  return 0;
}

function checkPaths(graph, routing, receiptOnly = false) {
  const entry = [], exit = [];
  for (const [node, row] of routing.cost_potentials.entries()) {
    check(row.node === graph.names[node]);
    const a = decimal(row.in, potentialBound), b = decimal(row.out, potentialBound);
    check(interior(graph, node) || a === b);
    if (node === graph.source || routing.achieved_disjoint_paths === 0) check(a === 0n && b === 0n);
    entry.push(a);
    exit.push(b);
  }
  const used = new Map(), through = new Set();
  let last = null, totalCost = 0n, totalCapacity = 0n;
  for (const path of routing.disjoint_paths) {
    const nodes = path.nodes.map(name => graph.rank.get(name));
    check(nodes[0] === graph.source && nodes.at(-1) === graph.target &&
      nodes.every(node => node !== undefined) && new Set(nodes).size === nodes.length);
    let total = 0n, capacity = maxLinkWeight, allCapacitiesKnown = true;
    let leastCost = 0n, greatestCost = 0n;
    for (const [i, id] of path.link_ids.entries()) {
      const link = graph.byId.get(id);
      check(link?.live && !used.has(link));
      used.set(link, orientation(graph, link, path.nodes[i], path.nodes[i + 1]));
      if (receiptOnly) {
        const from = nodes[i], to = nodes[i + 1];
        // The used arc's reverse residual bounds cost above. An unused opposite arc bounds it below.
        const increase = entry[to] - exit[from];
        const opposite = graph.directed ? 0n : entry[from] - exit[to];
        const lower = opposite > 1n ? opposite : 1n;
        const upper = increase < maxLinkWeight ? increase : maxLinkWeight;
        check(lower <= upper);
        leastCost += lower;
        greatestCost += upper;
      } else {
        total += link.cost;
      }
      if (link.capacity === undefined) allCapacitiesKnown = false;
      else if (link.capacity < capacity) capacity = link.capacity;
      if (interior(graph, nodes[i])) {
        check(!through.has(nodes[i]));
        through.add(nodes[i]);
      }
    }
    if (receiptOnly) {
      total = decimal(path.total_cost, pathBound);
      const claimed = decimal(path.bottleneck_capacity, linkBound);
      check(total >= leastCost && total <= greatestCost &&
        (allCapacitiesKnown ? claimed === capacity : claimed <= capacity));
      // The first augmentation uses a shortest path whose arcs become tight after the potential update.
      if (routing.achieved_disjoint_paths === 1) check(total === entry[graph.target]);
      capacity = claimed;
    }
    const order = { total, nodes, ids: path.link_ids };
    check((last === null || pathOrder(last, order) < 0) &&
      path.total_cost === String(total) && path.bottleneck_capacity === String(capacity));
    last = order;
    totalCost += total;
    totalCapacity += capacity;
  }
  check(routing.total_disjoint_cost === String(totalCost) && routing.aggregate_bottleneck_capacity === String(totalCapacity));
  // Each unit arc has exactly one residual orientation. The reverse has the negated original cost.
  const reduced = (u, v, cost, carries) => {
    const slack = cost + u - v;
    check(carries ? slack <= 0n : slack >= 0n);
  };
  for (const [i, potential] of entry.entries()) if (interior(graph, i)) reduced(potential, exit[i], 0n, through.has(i));
  for (const link of graph.links) {
    const carries = used.get(link);
    // The path bounds already cover both orientations of each used link when cost is undisclosed.
    if (receiptOnly && carries !== undefined) continue;
    const cost = link.cost ?? maxLinkWeight;
    reduced(exit[link.from], entry[link.to], cost, carries === 1n);
    if (!graph.directed) reduced(exit[link.to], entry[link.from], cost, carries === -1n);
  }
}

function netBalances(graph, flows, origins, targets, value) {
  const balance = Array(graph.names.length).fill(0n);
  for (const [link, signed] of flows) {
    balance[link.from] += signed;
    balance[link.to] -= signed;
  }
  let supply = 0n, demand = 0n;
  for (const [node, net] of balance.entries()) {
    if (origins.has(node)) {
      check(net >= 0n);
      supply += net;
    } else if (targets.has(node)) {
      check(net <= 0n);
      demand -= net;
    } else check(net === 0n);
  }
  check(supply === value && demand === value);
}

function verifyMenger(graph, routing) {
  const { cut_nodes, cut_link_ids, unit_flow } = routing.menger_cut_witness;
  const cutNodes = checkedNodes(graph, cut_nodes);
  check([...cutNodes].every(node => interior(graph, node)));
  const cutLinks = listedLinks(graph, cut_link_ids, true);
  if (graph.nodeMode) for (const link of cutLinks.keys()) {
    check((link.from === graph.source && link.to === graph.target) ||
      (!graph.directed && link.to === graph.source && link.from === graph.target));
  }
  const signed = new Map(), arrivals = new Uint16Array(graph.names.length);
  for (const [link, row] of listedLinks(graph, unit_flow, true, rowId)) {
    const sign = orientation(graph, link, row.from, row.to);
    signed.set(link, sign);
    const to = sign === 1n ? link.to : link.from;
    if (interior(graph, to)) check(++arrivals[to] <= 1);
  }
  check([...cutLinks.keys()].every(link => signed.has(link)) &&
    [...cutNodes].every(node => arrivals[node] === 1));
  netBalances(graph, signed, new Set([graph.source]), new Set([graph.target]), BigInt(routing.max_disjoint_paths));
  const remaining = flood(graph.out, [graph.source], arc => !cutNodes.has(arc.to) && !cutLinks.has(arc.link));
  check(!remaining.has(graph.target));
}

function readFlows(graph, rows, weight, field) {
  const signed = new Map();
  for (const [link, row] of listedLinks(graph, rows, true, rowId)) {
    const amount = decimal(row.flow, linkBound), cap = weight(link);
    check(amount > 0n && amount <= cap && row[field] === String(cap));
    signed.set(link, amount * orientation(graph, link, row.from, row.to));
  }
  return signed;
}

function crossing(graph, side, link) {
  const from = side.has(link.from), to = side.has(link.to);
  if (from === to) return 0n;
  return from ? 1n : graph.directed ? 0n : -1n;
}

function checkComponentBoundary(componentOf, reached, starts) {
  if (componentOf === undefined) return;
  const allowed = new Set(Array.from(starts, node => componentOf[node]));
  check([...reached].every(node => allowed.has(componentOf[node])));
}

function checkCapacity(graph, st, componentOf) {
  const side = partition(graph, st.min_cut_partition.source_side, st.min_cut_partition.target_side);
  check(side.has(graph.source) && !side.has(graph.target));
  checkComponentBoundary(componentOf, side, [graph.source]);
  const flows = readFlows(graph, st.edge_flows, link => link.capacity, 'capacity');
  const cuts = listedLinks(graph, st.min_cut_edges, true, rowId);
  const residual = rowLists(graph.names.length);
  const value = decimal(st.max_flow);
  let cutWeight = 0n;
  for (const link of graph.links) {
    // An undisclosed capacity is positive and carries no listed flow.
    const net = flows.get(link) ?? 0n, capacity = link.capacity ?? 1n, cut = crossing(graph, side, link);
    if (net < capacity) residual[link.from].push({ to: link.to });
    if (net > (graph.directed ? 0n : -capacity)) residual[link.to].push({ to: link.from });
    if (cut !== 0n) {
      const row = cuts.get(link);
      check(row && orientation(graph, link, row.from, row.to) === cut &&
        row.capacity === String(capacity) && net === cut * capacity);
      cutWeight += capacity;
    } else {
      check(!cuts.has(link));
      if (side.has(link.from) !== side.has(link.to)) check(net === 0n);
    }
  }
  const reachable = flood(residual, [graph.source]);
  check(cutWeight === value && (graph.missingLinks ? [...reachable].every(node => side.has(node)) : sameSet(side, reachable)));
  netBalances(graph, flows, new Set([graph.source]), new Set([graph.target]), value);
}

function walkProjection(graph) {
  const adj = rowLists(graph.names.length);
  for (const link of graph.links) {
    adj[link.from].push([link.to, link]);
    adj[link.to].push([link.from, link]);
  }
  const order = new Map(), bridges = new Set(), points = new Set();
  const firstComponent = new Set(), componentOf = [];
  let components = 0;
  function walk(node, incoming) {
    const here = order.size;
    order.set(node, here);
    componentOf[node] = components;
    if (components === 1) firstComponent.add(node);
    let lowest = here, children = 0;
    for (const [to, edge] of adj[node]) {
      if (edge === incoming) continue;
      if (order.has(to)) {
        lowest = Math.min(lowest, order.get(to));
      } else {
        children++;
        const below = walk(to, edge);
        if (below > here) bridges.add(edge);
        if (incoming && below >= here) points.add(node);
        lowest = Math.min(lowest, below);
      }
    }
    if (!incoming && children > 1) points.add(node);
    return lowest;
  }
  for (const node of graph.names.keys()) if (!order.has(node)) {
    components++;
    walk(node, null);
  }
  return { components, componentOf, firstComponent, points, bridges };
}

function checkStructuralRows(graph, structure, { points, bridges }) {
  const exact = graph.missingLinks === 0;
  const listedPoints = checkedNodes(graph, structure.articulation_points);
  const listed = listedLinks(graph, structure.bridges, true, rowId);
  if (exact) check(sameSet(points, listedPoints) && listed.size === bridges.size);
  for (const [link, row] of listed) {
    check(row.from === graph.names[link.from] && row.to === graph.names[link.to] &&
      row.capacity === String(link.capacity) && (!exact || bridges.has(link)));
  }
}

function verifyStructure(graph, structure) {
  const projection = walkProjection(graph);
  const { components, firstComponent } = projection;
  check(components === structure.connected_components);
  checkStructuralRows(graph, structure, projection);
  const cut = structure.global_min_cut;
  const side = partition(graph, cut.partition.side_a, cut.partition.side_b);
  check(side.has(0) && (components === 1 || sameSet(firstComponent, side)));
  const cutLinks = listedLinks(graph, cut.cut_link_ids, true);
  let sum = 0n;
  for (const link of graph.links) {
    const crossed = side.has(link.from) !== side.has(link.to);
    check(crossed === cutLinks.has(link));
    if (crossed) sum += link.capacity;
  }
  check(cut.weight === String(sum));
}

function checkCascade(graph, cascade, componentOf) {
  const receiptOnly = graph.cascade === undefined;
  if (!receiptOnly) check((graph.cascade === null) === (cascade === null));
  if (cascade === null) return;
  const origins = checkedNodes(graph, cascade.fault_origins), targets = checkedNodes(graph, cascade.protected_targets);
  if (!receiptOnly) {
    check(cascade.objective === graph.cascade.objective &&
      sameSet(origins, graph.cascade.origins) && sameSet(targets, graph.cascade.targets));
  }
  const before = checkedNodes(graph, cascade.blast_radius_before_cut);
  const after = checkedNodes(graph, cascade.quarantined_nodes_after_cut);
  const exposed = checkedNodes(graph, cascade.exposed_protected_targets);
  check([...origins].every(node => after.has(node)) && [...after].every(node => before.has(node)) &&
    [...targets].every(node => !after.has(node) && before.has(node) === exposed.has(node)) &&
    [...exposed].every(node => targets.has(node)) && cascade.already_isolated === (exposed.size === 0));
  checkComponentBoundary(componentOf, before, origins);

  const breakers = listedLinks(graph, cascade.breaker_cut_link_ids, true);
  let weight = () => 1n;
  if (cascade.objective === 'min_isolation_cost') {
    const weights = receiptOnly ? new Map(cascade.cascade_flow_witness.map(row => [row.link_id, BigInt(row.weight)])) : null;
    weight = receiptOnly ? link => weights.get(link.id) : link => link.isolation;
  }
  const flows = readFlows(graph, cascade.cascade_flow_witness, weight, 'weight');
  const value = decimal(cascade.breaker_cut_cost);
  check((value === 0n) === (breakers.size === 0) && (value === 0n) === cascade.already_isolated);
  if (cascade.already_isolated) check(flows.size === 0 && sameSet(before, after));

  let sum = 0n;
  for (const link of graph.links) {
    check(crossing(graph, before, link) === 0n);
    const cut = crossing(graph, after, link);
    const net = flows.get(link) ?? 0n;
    check((cut !== 0n) === breakers.has(link));
    if (cut !== 0n) {
      check(flows.has(link) && net === cut * weight(link));
      sum += weight(link);
    } else if (after.has(link.from) !== after.has(link.to)) check(net === 0n);
  }
  check(sum === value);
  netBalances(graph, flows, origins, targets, value);
  if (graph.missingLinks === 0) {
    check(sameSet(before, flood(graph.out, origins)) &&
      sameSet(after, flood(graph.out, origins, arc => !breakers.has(arc.link))));
  }
}

export function bindNetworkResilience(doc) {
  return receipt => {
    try {
      const graph = readGraph(doc);
      certificateShape(receipt);
      for (const [field, expected] of Object.entries(graph.echoes)) check(receipt[field] === expected);
      check(listedLinks(graph, receipt.excluded_link_ids, false).size === graph.excluded);
      checkPaths(graph, receipt.disjoint_routing);
      verifyMenger(graph, receipt.disjoint_routing);
      checkCapacity(graph, receipt.st_flow_cut);
      verifyStructure(graph, receipt.structural_resilience);
      checkCascade(graph, receipt.cascade_isolation);
      return null;
    } catch {
      return 'The network resilience receipt and its graph certificates must match the submitted graph.';
    }
  };
}

const help = 'Solve exact disjoint failover paths, maximum flow and minimum cut, structural failure points, and optional cascade isolation.';

export default {
  type: 'stateless', api: kind, units: 3,
  catalog: {
    name: 'Network Resilience API', domain: 'Network operations', note: help,
    limit: 'Up to 64 nodes and 512 links',
  },
  release: { keywords: ['network-resilience'], scopeNote: boundary, capabilityDomain: 'Network operations' },
  operations: [{
    path, kind, schema, parse,
    method: 'solveNetworkResilience', tool: 'solve_network_resilience', command: 'solve-network-resilience',
    label: 'Network resilience', toolDescription: help, documentDescription: input.description, documentSchema: input,
    bind: bindNetworkResilience,
    verifier: {
      graded: true, alwaysFalse: [], artifacts: [],
      invariants: [{
        description: 'carry bounded network certificates, consistent findings and the fixed scope',
        holds(receipt) { checkReceiptCertificates(receipt); return true; },
      }],
      integers: [{ description: 'carry integer graph counts, budgets, path indices and hop counts', holds: integerFieldsHold }],
    },
    cli: { help },
    release: { exampleFile: 'network-resilience.json', boundary },
  }],
};
