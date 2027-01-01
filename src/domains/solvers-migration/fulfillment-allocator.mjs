const kind = 'fulfillment_allocator';
const schema = 'presencis-fulfillment-allocator-v1';
const path = '/v1/compute/fulfillment-allocator';
const exactIntCode = 'invalid_fulfillment_allocator_request';
const summary = 'Allocate orders across warehouses at the lowest shipping cost while respecting available stock, handling limits, product restrictions and delivery promises. Receive picking instructions or a verified explanation of the shortage.';
const boundary = 'Results cover the submitted inventory, handling limits, shipping services, eligibility tags and delivery times. Availability and carrier performance are assumed as supplied. Reservations are proposed quantities. No inventory is changed, shipment booked or delivery guaranteed.';
const description = summary + ' ' + boundary +
  ' The request allows at most eight order lines total, three tiers per warehouse and zone, and 16,384 canonical JSON bytes.' +
  ' Entity identifiers, SKUs within an order, and carrier and tier pairs within each warehouse and zone must be unique.' +
  ' Every declared SKU must occur in an order and have one inventory row per warehouse. Lanes must reference a declared warehouse and an order zone.' +
  ' Each shipment covers one order at one warehouse. The signed proof, picking quantities, balances and costs are checked against the submitted request. Recovery options defer complete orders.';
const method = 'bounded_line_vectors_v1';
const maxBytes = 16_384;
const maxCombinations = 4096;
const maxUnits = 8_000_000;
const tariffCap = 1_000_000_000_000;
const encoder = new TextEncoder();
const failures = Object.freeze(['no_split', 'stock', 'pick_capacity', 'pack_capacity', 'common_carrier']);
const blockers = Object.freeze([
  'stock', 'pick_capacity', 'pack_capacity', 'warehouse_tags', 'no_lane', 'cutoff', 'deadline', 'carrier_tags',
]);

const integer = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const string = (minLength, maxLength, pattern) => ({ type: 'string', minLength, maxLength, pattern });
const array = (items, minItems, maxItems) => ({ type: 'array', items, minItems, maxItems });
const record = (properties, required = Object.keys(properties)) =>
  ({ type: 'object', properties, required, additionalProperties: false });
const literal = value => ({ const: value });
const choices = (...values) => ({ enum: values });
const nullable = shape => ({ anyOf: [shape, { type: 'null' }] });
const id = string(1, 24, '^[A-Za-z0-9][A-Za-z0-9._-]{0,23}$(?![\\s\\S])');
const currencyCode = string(3, 3, '^[A-Z]{3}$(?![\\s\\S])');
const date = { ...string(10, 10, '^20[0-9]{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])$(?![\\s\\S])'), format: 'date' };
const instant = string(24, 24, '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z$(?![\\s\\S])');
const tags = {
  ...array(string(6, 32, '^(?:hazmat|cold_chain|(?:customs|sovereign):[a-z][a-z0-9_-]{0,21})$(?![\\s\\S])'), 0, 6),
  uniqueItems: true,
};
const money = string(1, 19, '^(?:0|[1-9][0-9]{0,18})$(?![\\s\\S])');
const savings = string(1, 20, '^(?:0|-?[1-9][0-9]{0,18})$(?![\\s\\S])');
const managed = string(5, 124, '^dev_[A-Za-z0-9_.-]{1,120}$(?![\\s\\S])');
const standalone = string(1, 128, '^(?!pub[_:]|dev_)[A-Za-z0-9_.-]{1,128}$(?![\\s\\S])');
const grades = Object.freeze(['public_sandbox', 'sandbox_key', 'test_billing_sandbox', 'licensed_tier1']);
const minute = integer(0, 1439);
const deadline = integer(0, 23_039);
const scale = integer(0, 4);
const tariff = integer(0, tariffCap);
const stock = integer(0, 1_000_000_000);
const pack = integer(0, 1_000_000);
const quantity = integer(1, 1_000_000);
const lineUnits = integer(0, 1_000_000);
const units = integer(0, maxUnits);
const mask = integer(0, 255);
const count = integer(0, maxCombinations);
const digest = string(64, 64, '^[a-f0-9]{64}$(?![\\s\\S])');

const lineShape = record({ sku: id, quantity });
const requestFields = {
  problem_id: id,
  dispatch_date: date,
  currency: currencyCode,
  minor_scale: scale,
  skus: array(record({ sku: id, required_tags: tags }), 1, 8),
  warehouses: array(record({
    warehouse_id: id, ready_minute: minute, pick_capacity: stock, pack_capacity: pack, tags,
    inventory: array(record({ sku: id, on_hand: stock }), 1, 8),
  }), 1, 4),
  orders: array(record({
    order_id: id, zone_id: id, ready_minute: minute, deadline_minute: deadline, no_split: { type: 'boolean' },
    split_penalty_minor: tariff, required_tags: tags, lines: array(lineShape, 1, 8),
  }), 1, 8),
  lanes: array(record({
    lane_id: id, warehouse_id: id, zone_id: id, carrier_id: id, tier_id: id,
    cutoff_minute: minute, transit_days: integer(0, 14), transit_hours: integer(0, 23), tags,
    base_minor: tariff, per_unit_minor: tariff, minimum_minor: tariff,
  }), 0, 24),
  baseline_total_minor: money,
};
const requestShape = record(requestFields, Object.keys(requestFields).filter(key => key !== 'baseline_total_minor'));

const sample = {
  "problem_id": "dispatch-01",
  "dispatch_date": "2026-12-28",
  "currency": "EUR",
  "minor_scale": 2,
  "skus": [
    {"sku":"C","required_tags":["cold_chain"]},
    {"sku":"D","required_tags":["hazmat"]}
  ],
  "warehouses": [
    {
      "warehouse_id":"A",
      "ready_minute":480,
      "pick_capacity":3,
      "pack_capacity":2,
      "tags":["cold_chain","hazmat","customs:eu"],
      "inventory":[{"sku":"C","on_hand":2},{"sku":"D","on_hand":1}]
    },
    {
      "warehouse_id":"B",
      "ready_minute":480,
      "pick_capacity":1,
      "pack_capacity":1,
      "tags":["cold_chain","customs:eu"],
      "inventory":[{"sku":"C","on_hand":1},{"sku":"D","on_hand":0}]
    }
  ],
  "orders": [
    {
      "order_id":"Oa",
      "zone_id":"EU",
      "ready_minute":480,
      "deadline_minute":2100,
      "no_split":false,
      "split_penalty_minor":40,
      "required_tags":["customs:eu"],
      "lines":[{"sku":"C","quantity":2},{"sku":"D","quantity":1}]
    },
    {
      "order_id":"Ob",
      "zone_id":"EU",
      "ready_minute":480,
      "deadline_minute":1500,
      "no_split":true,
      "split_penalty_minor":40,
      "required_tags":["customs:eu"],
      "lines":[{"sku":"C","quantity":1}]
    }
  ],
  "lanes": [
    {
      "lane_id":"AS",
      "warehouse_id":"A",
      "zone_id":"EU",
      "carrier_id":"carrier-a",
      "tier_id":"standard",
      "cutoff_minute":600,
      "transit_days":1,
      "transit_hours":0,
      "tags":["cold_chain","hazmat","customs:eu"],
      "base_minor":100,
      "per_unit_minor":10,
      "minimum_minor":130
    },
    {
      "lane_id":"AE",
      "warehouse_id":"A",
      "zone_id":"EU",
      "carrier_id":"carrier-a",
      "tier_id":"express",
      "cutoff_minute":600,
      "transit_days":0,
      "transit_hours":6,
      "tags":["cold_chain","hazmat","customs:eu"],
      "base_minor":180,
      "per_unit_minor":20,
      "minimum_minor":0
    },
    {
      "lane_id":"BS",
      "warehouse_id":"B",
      "zone_id":"EU",
      "carrier_id":"carrier-b",
      "tier_id":"standard",
      "cutoff_minute":660,
      "transit_days":1,
      "transit_hours":0,
      "tags":["cold_chain","customs:eu"],
      "base_minor":80,
      "per_unit_minor":20,
      "minimum_minor":110
    }
  ],
  "baseline_total_minor":"600"
};
const caughtSample = {
  ...sample,
  orders: [{ ...sample.orders[0], no_split: true }, sample.orders[1]],
};
const input = { ...requestShape, description, examples: [sample, caughtSample] };

const allocation = {
  ...array(array(lineUnits, 1, 4), 1, 8),
  description: 'Dense matrix with one row per line sorted by order ID then SKU and one column per warehouse sorted by ID. Omitted lines have all-zero rows.',
};
const shipmentCount = integer(0, 32);
const amounts = { shipment_count: shipmentCount, freight_minor: money, split_minor: money, total_minor: money };
const baselines = { baseline_total_minor: nullable(money), savings_minor: nullable(savings) };
const baselinePair = { oneOf: [
  { properties: { baseline_total_minor: money, savings_minor: savings } },
  { properties: { baseline_total_minor: literal(null), savings_minor: literal(null) } },
] };
const totals = { ...record({ ...amounts, ...baselines }), ...baselinePair };
const solution = { ...record({ allocation, ...amounts, ...baselines }), ...baselinePair };
const proof = {
  ...record({
    method: literal(method), line_count: integer(1, 8), warehouse_count: integer(1, 4),
    vector_counts: array(integer(0, maxCombinations - 1), 1, 8), combinations: integer(1, maxCombinations),
    feasible_by_mask: array(count, 2, 256),
  }),
  description: 'Dimensions match the request. Each canonical line has one vector count.' +
    ' Combinations equal the product of one plus each vector count and may not exceed 4,096.' +
    ' Each bit in a mask retains the corresponding canonical line. There are two to the power of line_count entries, starting with one for the empty mask.' +
    ' Their sum may not exceed combinations. The full mask is feasible for an optimum.' +
    ' For an infeasible result the conflict mask is nonempty and infeasible, and each recovery mask is feasible.',
};
const shipment = record({
  order_id: id, lane_id: id, carrier_id: id, tier_id: id, cutoff_minute: minute,
  arrival_minute: integer(0, 22_979), units: integer(1, maxUnits), picks: array(lineShape, 1, 8),
  base_minor: money, variable_minor: money, minimum_minor: money, minimum_topup_minor: money, freight_minor: money,
});
const warehouseManifest = record({
  warehouse_id: id, pick_capacity: stock, picked_units: units, pick_remaining: stock,
  pack_capacity: pack, packs_used: integer(0, 8), pack_remaining: pack,
  stock: array(record({ sku: id, on_hand: stock, reserved: units, remaining: stock }), 1, 8),
  shipments: array(shipment, 0, 8),
});
const conflict = record({
  mask: integer(1, 255),
  lines: array(record({
    order_id: id, sku: id, quantity,
    site_limits: array(record({
      warehouse_id: id, maximum_units: lineUnits,
      blockers: { ...array(choices(...blockers), 0, blockers.length), uniqueItems: true },
    }), 1, 4),
  }), 1, 8),
  deletions: array(record({
    removed_line_index: integer(0, 7), retained_mask: mask, allocation, total_minor: money,
  }), 1, 8),
  rejection_counts: record(Object.fromEntries(failures.map(reason => [reason, count]))),
});
const recovery = record({
  action: choices('defer_orders', 'defer_all'),
  deferred_order_ids: { ...array(id, 1, 8), uniqueItems: true },
  deferred_units: integer(1, maxUnits), retained_mask: mask, allocation,
  selected_lanes: array(record({ order_id: id, warehouse_id: id, lane_id: id }), 0, 32),
  ...amounts,
});
const reportHeader = { problem_id: id, dispatch_date: date, currency: currencyCode, minor_scale: scale };
const reportSchema = { oneOf: [
  record({
    verdict: literal('optimal'), ...reportHeader,
    warehouses: array(warehouseManifest, 1, 4),
    orders: array(record({ order_id: id, ...amounts, shipment_count: integer(1, 4) }), 1, 8),
    totals,
  }),
  record({
    verdict: literal('infeasible'), ...reportHeader, conflict, recoveries: array(recovery, 1, 2),
  }),
] };
const receiptProperties = {
  problem_id: id, request: requestShape, verdict: choices('optimal', 'infeasible'), proof,
  fulfillment_report_sha256: digest, inventory_committed: literal(false), shipments_booked: literal(false),
  honesty_boundary: literal(boundary),
  solution, conflict_mask: integer(1, 255), recovery_masks: { ...array(mask, 1, 2), uniqueItems: true },
};
const receiptRequired = Object.keys(receiptProperties).filter(key => !['solution', 'conflict_mask', 'recovery_masks'].includes(key));

const signingFields = {
  key_id: digest,
  receipt_sha256: digest,
  signatures: record({
    ed25519: string(128, 128, '^[a-f0-9]{128}$(?![\\s\\S])'),
    ml_dsa_65: string(6618, 6618, '^[a-f0-9]{6618}$(?![\\s\\S])'),
  }),
  observed_at: instant,
  attestation_tier: choices(...grades),
  production_audit_eligible: { type: 'boolean' },
  tenant_id: { anyOf: [managed, standalone] },
};

function jsonObject(value) {
  if (!value || typeof value !== 'object') return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

const patterns = new Map();
function accepts(value, spec) {
  if (Object.hasOwn(spec, 'const') && value !== spec.const) return false;
  if (spec.enum && !spec.enum.includes(value)) return false;
  if (spec.anyOf && !spec.anyOf.some(branch => accepts(value, branch))) return false;
  if (spec.oneOf && spec.oneOf.filter(branch => accepts(value, branch)).length !== 1) return false;
  switch (spec.type) {
    case 'object':
      if (!jsonObject(value) || !spec.required.every(key => Object.hasOwn(value, key))) return false;
      break;
    case 'array':
      if (!Array.isArray(value) || value.length < spec.minItems || value.length > spec.maxItems ||
          Reflect.ownKeys(value).length !== value.length + 1) return false;
      if (spec.uniqueItems && new Set(value).size !== value.length) return false;
      for (let i = 0; i < value.length; i++) {
        const slot = Object.getOwnPropertyDescriptor(value, i);
        if (!slot || !Object.hasOwn(slot, 'value') || !accepts(slot.value, spec.items)) return false;
      }
      break;
    case 'string':
      if (typeof value !== 'string' || value.length < spec.minLength || value.length > spec.maxLength) return false;
      if (!patterns.has(spec.pattern)) patterns.set(spec.pattern, new RegExp(spec.pattern, 'u'));
      if (!patterns.get(spec.pattern).test(value)) return false;
      break;
    case 'integer':
      if (!Number.isSafeInteger(value) || value < spec.minimum || value > spec.maximum) return false;
      break;
    case 'boolean':
      if (typeof value !== 'boolean') return false;
      break;
    case 'null':
      if (value !== null) return false;
      break;
  }
  if (spec.properties) {
    if (!jsonObject(value)) return false;
    for (const key of Reflect.ownKeys(value)) {
      const slot = Object.getOwnPropertyDescriptor(value, key);
      if (!Object.hasOwn(spec.properties, key)) {
        if (spec.additionalProperties === false) return false;
        continue;
      }
      if (!slot.enumerable || !Object.hasOwn(slot, 'value') || !accepts(slot.value, spec.properties[key])) return false;
    }
  }
  return true;
}

function hasAllocationDimensions(matrix, lines, sites) {
  return matrix.length === lines && matrix.every(row => row.length === sites);
}

function receiptShape(receipt) {
  if (!jsonObject(receipt)) return false;
  const branch = receipt.verdict === 'optimal' ? ['solution'] : ['conflict_mask', 'recovery_masks'];
  const seal = Object.keys(signingFields).filter(key => key !== 'tenant_id' || receipt.attestation_tier !== 'public_sandbox');
  const keys = ['kind', 'schema', 'doc_sha256', ...receiptRequired, ...branch, ...seal];
  const properties = { kind: literal(kind), schema: literal(schema), doc_sha256: digest, ...receiptProperties, ...signingFields };
  if (!accepts(receipt, record(Object.fromEntries(keys.map(key => [key, properties[key]]))))) return false;

  const lines = receipt.request.orders.reduce((sum, order) => sum + order.lines.length, 0);
  const sites = receipt.request.warehouses.length;
  const evidence = receipt.proof;
  if (evidence.line_count !== lines || evidence.warehouse_count !== sites ||
      evidence.vector_counts.length !== lines || evidence.feasible_by_mask.length !== (1 << lines) ||
      evidence.feasible_by_mask[0] !== 1 ||
      evidence.vector_counts.reduce((product, count) => product * (1 + count), 1) !== evidence.combinations ||
      evidence.feasible_by_mask.reduce((sum, count) => sum + count, 0) > evidence.combinations) return false;

  if (receipt.verdict === 'optimal') return hasAllocationDimensions(receipt.solution.allocation, lines, sites);
  const maskCount = evidence.feasible_by_mask.length;
  return receipt.conflict_mask < maskCount && receipt.recovery_masks.every(mask => mask < maskCount);
}

function checkGrade(receipt) {
  const tier = receipt.attestation_tier;
  if (receipt.production_audit_eligible !== (tier === 'licensed_tier1') ||
      new Date(receipt.observed_at).toJSON() !== receipt.observed_at) return false;
  if (tier === 'public_sandbox') return !Object.hasOwn(receipt, 'tenant_id');
  return accepts(receipt.tenant_id, managed) || (tier === 'licensed_tier1' && accepts(receipt.tenant_id, standalone));
}

function demand(condition) {
  if (!condition) throw Error('Invalid fulfillment certificate.');
}

function requestFacts(doc, canonicalize) {
  demand(accepts(doc, requestShape));
  const midnight = doc.dispatch_date + 'T00:00:00.000Z';
  demand(new Date(midnight).toJSON() === midnight);
  demand(encoder.encode(canonicalize(doc)).length <= maxBytes);
  const index = (rows, name) => {
    const byId = new Map(rows.map(row => [row[name], row]));
    demand(byId.size === rows.length);
    return byId;
  };
  const skuInfo = index(doc.skus, 'sku');
  const sitesById = index(doc.warehouses, 'warehouse_id');
  const ordersById = index(doc.orders, 'order_id');
  const lanesById = index(doc.lanes, 'lane_id');
  const warehouseIds = [...sitesById.keys()].sort();
  const orderIds = [...ordersById.keys()].sort();
  const skuIds = [...skuInfo.keys()].sort();
  const zones = new Set(doc.orders.map(order => order.zone_id));

  const facilities = warehouseIds.map(id => {
    const site = sitesById.get(id);
    const inventory = index(site.inventory, 'sku');
    demand(inventory.size === skuIds.length && skuIds.every(sku => inventory.has(sku)));
    return { site, balance: skuIds.map(sku => inventory.get(sku).on_hand), routes: new Map() };
  });
  for (const id of [...lanesById.keys()].sort()) {
    const lane = lanesById.get(id);
    demand(sitesById.has(lane.warehouse_id) && zones.has(lane.zone_id));
    const routes = facilities[warehouseIds.indexOf(lane.warehouse_id)].routes;
    const group = routes.get(lane.zone_id) ?? [];
    demand(group.length < 3 && group.every(row => row.carrier_id !== lane.carrier_id || row.tier_id !== lane.tier_id));
    group.push({
      ...lane, arrival: lane.cutoff_minute + (lane.transit_days * 24 + lane.transit_hours) * 60,
      base: BigInt(lane.base_minor), unit: BigInt(lane.per_unit_minor), minimum: BigInt(lane.minimum_minor),
    });
    routes.set(lane.zone_id, group);
  }

  const usedSkus = new Set();
  const orders = [];
  const atoms = [];
  for (const id of orderIds) {
    const order = ordersById.get(id);
    const rows = index(order.lines, 'sku');
    let mask = 0;
    let units = 0;
    for (const sku of [...rows.keys()].sort()) {
      demand(skuInfo.has(sku));
      const { quantity } = rows.get(sku);
      usedSkus.add(sku);
      mask |= 1 << atoms.length;
      units += quantity;
      atoms.push({
        sku, quantity, order, skuIndex: skuIds.indexOf(sku), orderIndex: orders.length,
        tags: new Set([...order.required_tags, ...skuInfo.get(sku).required_tags]),
      });
    }
    orders.push({ order, mask, units, penalty: BigInt(order.split_penalty_minor) });
  }
  demand(atoms.length <= 8 && usedSkus.size === skuIds.length);
  return { skuIds, facilities, orders, atoms };
}

function covers(tags, needed) {
  for (const tag of needed) if (!tags.includes(tag)) return false;
  return true;
}

function lineLimits({ facilities }, atom) {
  return facilities.map(({ site, routes, balance }) => {
    const maximum = Math.min(atom.quantity, site.pick_capacity, balance[atom.skuIndex]);
    const ready = Math.max(atom.order.ready_minute, site.ready_minute);
    const options = routes.get(atom.order.zone_id) ?? [];
    const passing = options.filter(lane => ready <= lane.cutoff_minute);
    const arriving = passing.filter(lane => lane.arrival <= atom.order.deadline_minute);
    const eligible = arriving.some(lane => covers(lane.tags, atom.tags));
    const reasons = {
      stock: balance[atom.skuIndex] === 0,
      pick_capacity: site.pick_capacity === 0,
      pack_capacity: site.pack_capacity === 0,
      warehouse_tags: !covers(site.tags, atom.tags),
      no_lane: options.length === 0,
      cutoff: options.length > 0 && passing.length === 0,
      deadline: passing.length > 0 && arriving.length === 0,
      carrier_tags: arriving.length > 0 && !eligible,
    };
    const evidence = blockers.filter(reason => reasons[reason]);
    return { warehouse_id: site.warehouse_id, maximum_units: evidence.length ? 0 : maximum, blockers: evidence };
  });
}

function vectorCardinality(atom, caps) {
  const target = BigInt(atom.quantity);
  if (atom.order.no_split) return caps.reduce((count, cap) => cap === atom.quantity ? count + 1n : count, 0n);
  const degree = BigInt(caps.length - 1);
  function inclusion(w, remaining) {
    if (remaining < 0n) return 0n;
    if (w === caps.length) {
      let coefficient = 1n;
      for (let k = degree; k >= 1n; k--) coefficient *= remaining + k;
      for (let k = 2n; k <= degree; k++) coefficient /= k;
      return coefficient;
    }
    return inclusion(w + 1, remaining) - inclusion(w + 1, remaining - BigInt(caps[w]) - 1n);
  }
  return inclusion(0, target);
}

function possibleRows(atom, caps, size) {
  const width = caps.length;
  const out = [caps.map(() => 0)];
  if (atom.order.no_split) {
    for (let w = 0; w < width; w++) {
      if (caps[w] === atom.quantity) out.push(caps.map((_, index) => index === w ? atom.quantity : 0));
    }
  } else if (size > 0n) {
    // Store the sum already assigned, rather than the outstanding quantity.
    const buffer = [];
    const remainingCapacity = caps.map((_, w) => caps.slice(w + 1).reduce((a, b) => a + b, 0));
    function fill(w, assigned) {
      if (w === width) {
        out.push(buffer.slice());
        return;
      }
      const stop = Math.min(atom.quantity, assigned + caps[w]);
      for (let next = Math.max(assigned, atom.quantity - remainingCapacity[w]); next <= stop; next++) {
        buffer[w] = next - assigned;
        fill(w + 1, next);
      }
    }
    fill(0, 0);
  }
  demand(BigInt(out.length - 1) === size);
  return out;
}

const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
function compareLists(left, right) {
  const length = Math.min(left.length, right.length);
  for (let i = 0; i < length; i++) {
    const result = compare(left[i], right[i]);
    if (result !== 0) return result;
  }
  return left.length - right.length;
}
const add = (a, b) => a + b;

function quoteShipment(facility, order, picks) {
  const units = picks.reduce((sum, pick) => sum + pick.quantity, 0);
  const required = new Set(picks.flatMap(pick => [...pick.atom.tags]));
  if (!covers(facility.site.tags, required)) return null;
  const routes = facility.routes.get(order.zone_id) ?? [];
  const possible = [];
  for (const lane of routes) {
    if (order.ready_minute > lane.cutoff_minute || facility.site.ready_minute > lane.cutoff_minute ||
        order.deadline_minute < lane.arrival || !covers(lane.tags, required)) continue;
    const variable = lane.unit * BigInt(units);
    const price = lane.base + variable < lane.minimum ? lane.minimum : lane.base + variable;
    possible.push({ lane, units, variable, price });
  }
  possible.sort((a, b) => compare(a.price, b.price) || compare(a.lane.arrival, b.lane.arrival) ||
    compare(a.lane.lane_id, b.lane.lane_id));
  return possible[0] ?? null;
}

function priceMatrix({ facilities, skuIds, orders, atoms }, matrix) {
  const sites = [];
  const shipmentsByOrder = new Array(orders.length).fill(0);
  for (let w = 0; w < facilities.length; w++) {
    const cases = new Map();
    const stock = skuIds.map(() => 0);
    let picked = 0;
    for (let i = 0; i < atoms.length; i++) {
      const quantity = matrix[i][w];
      if (quantity === 0) continue;
      const atom = atoms[i];
      stock[atom.skuIndex] += quantity;
      picked += quantity;
      if (!cases.has(atom.orderIndex)) {
        cases.set(atom.orderIndex, []);
        shipmentsByOrder[atom.orderIndex]++;
      }
      cases.get(atom.orderIndex).push({ atom, quantity });
    }
    sites.push({ cases, stock, picked, facility: facilities[w] });
  }
  if (orders.some(({ order }, index) => order.no_split && shipmentsByOrder[index] > 1)) return 'no_split';
  if (sites.some(({ stock, facility }) => stock.some((quantity, i) => quantity > facility.balance[i]))) return 'stock';
  if (sites.some(({ picked, facility }) => picked > facility.site.pick_capacity)) return 'pick_capacity';
  if (sites.some(({ cases, facility }) => cases.size > facility.site.pack_capacity)) return 'pack_capacity';

  const orderFreight = orders.map(() => 0n);
  const quoted = [];
  for (const { cases, facility } of sites) {
    const shipments = [];
    for (const [index, picks] of cases) {
      const chosen = quoteShipment(facility, orders[index].order, picks);
      if (!chosen) return 'common_carrier';
      orderFreight[index] += chosen.price;
      shipments.push({ index, picks, ...chosen });
    }
    quoted.push(shipments);
  }
  const orderSplit = orders.map(({ penalty }, i) => BigInt(Math.max(0, shipmentsByOrder[i] - 1)) * penalty);
  const freight = orderFreight.reduce(add, 0n);
  const split = orderSplit.reduce(add, 0n);
  return {
    sites, quoted, shipmentsByOrder, orderFreight, orderSplit, freight, split,
    count: shipmentsByOrder.reduce(add, 0), total: freight + split,
  };
}

function exhaustive(model, vectors, product) {
  const extent = 1 << vectors.length;
  const feasible = Array(extent).fill(0);
  const best = Array(extent).fill(null);
  const rejections = Array.from({ length: extent }, () => Object.fromEntries(failures.map(reason => [reason, 0])));
  for (let serial = 0; serial < product; serial++) {
    let remainder = serial;
    let mask = 0;
    const matrix = vectors.map((rows, i) => {
      const digit = remainder % rows.length;
      remainder = Math.floor(remainder / rows.length);
      if (digit !== 0) mask |= 1 << i;
      return rows[digit];
    });
    const result = priceMatrix(model, matrix);
    if (typeof result === 'string') {
      rejections[mask][result]++;
      continue;
    }
    feasible[mask]++;
    const before = best[mask];
    const order = before && (compare(result.total, before.total) || compare(result.count, before.count) ||
      compareLists(before.matrix.flat(), matrix.flat()));
    if (!before || order < 0) best[mask] = { ...result, matrix };
  }
  demand(feasible[0] === 1);
  return { feasible, best, rejections };
}

function costSummary(plan) {
  return {
    freight_minor: String(plan.freight), split_minor: String(plan.split),
    shipment_count: plan.count, total_minor: String(plan.total),
  };
}

function optimalCertificate(header, doc, model, plan) {
  const warehouseRows = plan.sites.map(({ facility, stock, picked }, w) => {
    const { site, balance } = facility;
    const shipments = plan.quoted[w].map(({ index, picks, lane, units, price, variable }) => ({
      order_id: model.orders[index].order.order_id, lane_id: lane.lane_id, carrier_id: lane.carrier_id, tier_id: lane.tier_id,
      cutoff_minute: lane.cutoff_minute, arrival_minute: lane.arrival, units,
      picks: picks.map(({ atom, quantity }) => ({ sku: atom.sku, quantity })),
      base_minor: String(lane.base), variable_minor: String(variable), minimum_minor: String(lane.minimum),
      minimum_topup_minor: String(price - lane.base - variable), freight_minor: String(price),
    }));
    return {
      warehouse_id: site.warehouse_id,
      pick_capacity: site.pick_capacity, picked_units: picked, pick_remaining: site.pick_capacity - picked,
      pack_capacity: site.pack_capacity, packs_used: shipments.length, pack_remaining: site.pack_capacity - shipments.length,
      stock: model.skuIds.map((sku, s) => ({
        sku, on_hand: balance[s], reserved: stock[s], remaining: balance[s] - stock[s],
      })),
      shipments,
    };
  });
  const orders = model.orders.map(({ order }, i) => ({
    order_id: order.order_id, shipment_count: plan.shipmentsByOrder[i],
    freight_minor: String(plan.orderFreight[i]), split_minor: String(plan.orderSplit[i]),
    total_minor: String(plan.orderFreight[i] + plan.orderSplit[i]),
  }));
  const baseline = doc.baseline_total_minor ?? null;
  const totals = {
    ...costSummary(plan), baseline_total_minor: baseline,
    savings_minor: baseline === null ? null : String(BigInt(baseline) - plan.total),
  };
  return {
    report: { ...header, verdict: 'optimal', warehouses: warehouseRows, orders, totals },
    branch: { solution: { ...totals, allocation: plan.matrix } },
  };
}

function firstConflict(atoms, feasible) {
  for (let size = 1; size <= atoms.length; size++) {
    const selected = [];
    function find(from, mask) {
      if (selected.length === size) return feasible[mask] === 0 ? mask : 0;
      const missing = size - selected.length;
      for (let i = from; i <= atoms.length - missing; i++) {
        selected.push(i);
        const conflict = find(i + 1, mask | (1 << i));
        if (conflict) return conflict;
        selected.pop();
      }
      return 0;
    }
    const mask = find(0, 0);
    if (mask) return { mask, selected };
  }
  throw Error('Missing fulfillment conflict.');
}

function* maximalRecoveryMasks(orders, feasible) {
  for (let excluded = 1; excluded < (1 << orders.length); excluded++) {
    let retained = 0;
    for (let i = 0; i < orders.length; i++) {
      if (!(excluded & (1 << i))) retained |= orders[i].mask;
    }
    if (feasible[retained] && !orders.some(({ mask }, i) => (excluded & (1 << i)) && feasible[retained | mask])) {
      yield retained;
    }
  }
}

function rankRecovery({ orders }, { best, feasible }) {
  const options = [];
  for (const retained of maximalRecoveryMasks(orders, feasible)) {
    const deferred = orders.filter(({ mask }) => (retained & mask) === 0);
    const ids = deferred.map(({ order }) => order.order_id);
    const units = deferred.reduce((sum, order) => sum + order.units, 0);
    options.push({ ids, units, retained, plan: best[retained] });
  }
  options.sort((a, b) => a.ids.length - b.ids.length || a.units - b.units ||
    compare(a.plan.total, b.plan.total) || a.plan.count - b.plan.count || compareLists(a.ids, b.ids) ||
    compareLists(b.plan.matrix.flat(), a.plan.matrix.flat()));
  return options.slice(0, 2);
}

function infeasibleCertificate(header, model, table, limits) {
  const { mask, selected } = firstConflict(model.atoms, table.feasible);
  const conflict = {
    mask,
    lines: selected.map(i => {
      const { sku, order, quantity } = model.atoms[i];
      return { order_id: order.order_id, sku, quantity, site_limits: limits[i] };
    }),
    deletions: selected.map(i => {
      const retained_mask = mask ^ (1 << i);
      const plan = table.best[retained_mask];
      demand(plan !== null);
      return { removed_line_index: i, retained_mask, allocation: plan.matrix, total_minor: String(plan.total) };
    }),
    rejection_counts: table.rejections[mask],
  };
  const recoveries = rankRecovery(model, table).map(({ ids, units, retained, plan }) => {
    const selected_lanes = plan.quoted.flatMap((rows, w) => rows.map(({ index, lane }) => ({
      order_id: model.orders[index].order.order_id, warehouse_id: model.facilities[w].site.warehouse_id,
      lane_id: lane.lane_id,
    })));
    selected_lanes.sort((a, b) => compare(a.order_id, b.order_id) || compare(a.warehouse_id, b.warehouse_id));
    return {
      action: retained ? 'defer_orders' : 'defer_all', deferred_order_ids: ids, deferred_units: units,
      retained_mask: retained, allocation: plan.matrix, selected_lanes, ...costSummary(plan),
    };
  });
  return {
    report: { ...header, verdict: 'infeasible', conflict, recoveries },
    branch: { conflict_mask: mask, recovery_masks: recoveries.map(row => row.retained_mask) },
  };
}

function pickCountsByOrder(orders, allocation) {
  let firstLine = 0;
  return orders.map(({ lines }) => {
    const rows = allocation.slice(firstLine, firstLine + lines.length);
    firstLine += lines.length;
    return rows[0].map((_, w) => rows.reduce((count, row) => count + Number(row[w] > 0), 0));
  });
}

function checkReportDimensions(report, receipt) {
  const { request, proof: { line_count, warehouse_count } } = receipt;
  demand(report.verdict === receipt.verdict);
  // Allocation rows are grouped by canonical order ID.
  const orders = [...request.orders].sort((a, b) => compare(a.order_id, b.order_id));
  if (report.verdict === 'optimal') {
    demand(report.warehouses.length === warehouse_count && report.orders.length === orders.length);
    const warehouseIds = request.warehouses.map(row => row.warehouse_id).sort();
    const pickCounts = pickCountsByOrder(orders, receipt.solution.allocation);
    for (const [w, { warehouse_id, stock, shipments }] of report.warehouses.entries()) {
      const expected = orders.flatMap(({ order_id }, i) => {
        const pickCount = pickCounts[i][w];
        return pickCount > 0 ? [{ order_id, pickCount }] : [];
      });
      demand(warehouse_id === warehouseIds[w] && stock.length === request.skus.length &&
        shipments.length === expected.length);
      demand(shipments.every(({ order_id, picks }, i) => order_id === expected[i].order_id &&
        picks.length === expected[i].pickCount));
    }
    return;
  }
  const { conflict, recoveries } = report;
  let conflictLines = 0;
  for (let bits = receipt.conflict_mask; bits !== 0; bits &= bits - 1) conflictLines++;
  demand(conflict.lines.length === conflictLines && conflict.deletions.length === conflictLines &&
    conflict.lines.every(({ site_limits }) => site_limits.length === warehouse_count) &&
    recoveries.length === receipt.recovery_masks.length);
  demand(conflict.deletions.every(({ allocation }) => hasAllocationDimensions(allocation, line_count, warehouse_count)));
  for (const [r, { allocation, deferred_order_ids, retained_mask, selected_lanes }] of recoveries.entries()) {
    demand(hasAllocationDimensions(allocation, line_count, warehouse_count));
    const allocatedMask = allocation.reduce((mask, row, i) => row.some(units => units > 0) ? mask | (1 << i) : mask, 0);
    demand(retained_mask === receipt.recovery_masks[r] && retained_mask === allocatedMask);
    const pickCounts = pickCountsByOrder(orders, allocation);
    const deferred = [];
    let requiredLanes = 0;
    for (const [i, { order_id, no_split }] of orders.entries()) {
      const count = pickCounts[i].filter(Boolean).length;
      if (count === 0) deferred.push(order_id);
      else demand(!no_split || count === 1);
      requiredLanes += count;
    }
    demand(selected_lanes.length === requiredLanes && deferred_order_ids.length === deferred.length &&
      deferred_order_ids.every((id, i) => id === deferred[i]));
  }
}

function reconstruct(receipt, { canonicalize, sha256Hex }, suppliedReport) {
  demand(receiptShape(receipt) && checkGrade(receipt));
  if (suppliedReport) checkReportDimensions(suppliedReport, receipt);
  const doc = receipt.request;
  const model = requestFacts(doc, canonicalize);
  demand(receipt.doc_sha256 === sha256Hex(canonicalize(doc)) && receipt.problem_id === doc.problem_id);
  if (receipt.verdict === 'infeasible') {
    // Check the recovery count against the signed table before regenerating it.
    const candidates = maximalRecoveryMasks(model.orders, receipt.proof.feasible_by_mask);
    let recoveryCount = 0;
    for (const _ of candidates) {
      if (++recoveryCount === 2) break;
    }
    demand(receipt.recovery_masks.length === recoveryCount);
  }

  const limits = model.atoms.map(atom => lineLimits(model, atom));
  if (suppliedReport?.verdict === 'infeasible') {
    const conflictLimits = limits.filter((_, i) => (receipt.conflict_mask & (1 << i)) !== 0);
    demand(suppliedReport.conflict.lines.every(({ site_limits }, i) => site_limits.every(({ blockers }, w) =>
      blockers.length === conflictLimits[i][w].blockers.length)));
  }
  const capacities = limits.map(sites => sites.map(site => site.maximum_units));
  const sizes = model.atoms.map((atom, i) => vectorCardinality(atom, capacities[i]));
  const product = sizes.reduce((acc, count) => acc * (1n + count), 1n);
  demand(product === BigInt(receipt.proof.combinations) &&
    sizes.every((size, i) => size === BigInt(receipt.proof.vector_counts[i])));
  const vectors = model.atoms.map((atom, i) => possibleRows(atom, capacities[i], sizes[i]));
  const table = exhaustive(model, vectors, Number(product));
  const { problem_id, dispatch_date, currency, minor_scale } = doc;
  const header = { problem_id, dispatch_date, currency, minor_scale };
  const optimum = table.best.at(-1);
  const { report, branch } = optimum ?
    optimalCertificate(header, doc, model, optimum) : infeasibleCertificate(header, model, table, limits);
  const expectedProof = {
    method, line_count: model.atoms.length, warehouse_count: model.facilities.length,
    vector_counts: sizes.map(Number), combinations: Number(product), feasible_by_mask: table.feasible,
  };
  demand(receipt.verdict === report.verdict && canonicalize(receipt.proof) === canonicalize(expectedProof));
  for (const [key, value] of Object.entries(branch)) demand(canonicalize(receipt[key]) === canonicalize(value));
  const encoded = canonicalize(report);
  demand(receipt.fulfillment_report_sha256 === sha256Hex(encoded));
  return encoded;
}

export function checkFulfillmentAllocatorReceipt(receipt, helpers) {
  try {
    reconstruct(receipt, helpers);
    return true;
  } catch {
    return false;
  }
}

export function verifyFulfillmentAllocatorBinding(doc, receipt, body, helpers) {
  try {
    const { canonicalize, sha256Hex } = helpers;
    const encoded = canonicalize(doc);
    return receipt.kind === kind && receipt.schema === schema && (body === undefined || body === encoded) &&
      encoded === canonicalize(receipt.request) && sha256Hex(encoded) === receipt.doc_sha256 &&
      Object.hasOwn(doc, 'problem_id') && receipt.problem_id === doc.problem_id;
  } catch {
    return false;
  }
}

export function bindFulfillmentAllocator(doc, body, helpers) {
  return receipt => verifyFulfillmentAllocatorBinding(doc, receipt, body, helpers) ? null :
    'The fulfillment receipt must match the submitted request.';
}

export function fulfillmentReportMatches(receipt, artifacts, helpers) {
  try {
    return jsonObject(artifacts) && Reflect.ownKeys(artifacts).length === 1 &&
      Object.hasOwn(artifacts, 'fulfillment_report') &&
      accepts(artifacts.fulfillment_report, reportSchema) &&
      reconstruct(receipt, helpers, artifacts.fulfillment_report) === helpers.canonicalize(artifacts.fulfillment_report);
  } catch {
    return false;
  }
}

const toolDescription = summary + ' ' + boundary;
const help = 'Allocate orders, price shipments and verify the picking instructions or shortage report.';
const limit = 'Up to four warehouses, eight order lines and twenty-four carrier lanes. The complete search covers up to 4,096 allocation combinations.';
export default {
  type: 'stateless', api: kind, units: 4,
  catalog: { name: 'Fulfillment Allocator API', domain: 'Operations planning', note: summary, limit },
  release: { keywords: ['fulfillment-allocator'], scopeNote: boundary, capabilityDomain: 'Operations planning' },
  operations: [{
    path, kind, schema, method: 'allocateFulfillment', tool: 'allocate_fulfillment', command: 'allocate-fulfillment',
    label: 'Fulfillment allocator',
    parse: { exactNumbers: true, exactIntCode, responseExactNumbers: true },
    documentSchema: input, documentDescription: input.description, toolDescription,
    echoes: ['problem_id'], bind: bindFulfillmentAllocator, maxResponseBytes: 65536,
    verifier: {
      graded: true,
      alwaysFalse: ['inventory_committed', 'shipments_booked'],
      invariants: [{
        description: 'carry an exact fulfillment plan or verified conflict with the matching report commitment',
        holds: checkFulfillmentAllocatorReceipt,
      }],
      integers: [{
        description: 'carry bounded integer quantities and canonical monetary amounts',
        holds: receiptShape,
      }],
      artifacts: [{
        fields: { fulfillment_report: reportSchema }, digestField: 'fulfillment_report_sha256',
        due: () => true, matches: fulfillmentReportMatches,
      }],
    },
    cli: { help },
    release: { exampleFile: 'fulfillment-allocator.json', boundary },
  }],
};
