import {
  CURRENCY_EXPONENTS, FINDINGS, HONESTY, MAX_MINOR, NOVATED, VERDICTS, WASH_EDGE_LIMIT, WASH_LIMIT_ERROR,
} from './obligation-netting-schema.mjs';

const asMinor = value => {
  if (value < -BigInt(MAX_MINOR) || value > BigInt(MAX_MINOR)) throw new RangeError('Netting amount is out of bounds.');
  const number = Number(value);
  if (!Number.isSafeInteger(number) || BigInt(number) !== value) throw new RangeError('Netting amount must be exact.');
  return number;
};

function normalizedCycle(cycle) {
  const first = cycle.indexOf(Math.min(...cycle));
  return [...cycle.slice(first), ...cycle.slice(0, first)];
}

function repeatedGroup(cycle, participants) {
  const groups = cycle.map(index => participants[index].owner_group_index).filter(group => group !== null);
  return groups.reduce((smallest, group, index) =>
    groups.indexOf(group) === index ? smallest : Math.min(smallest, group), Infinity);
}

function witnessFor(cycle, participants) {
  const group = repeatedGroup(cycle, participants);
  return Number.isFinite(group) ? { participant_indices: normalizedCycle(cycle), repeated_owner_group_index: group } : null;
}

function residualCycle(edges, neighbors) {
  const finished = new Set();
  for (const root of neighbors.keys()) {
    if (finished.has(root)) continue;
    const stack = [{ vertex: root, cursor: 0 }];
    const active = new Map([[root, 0]]);
    while (stack.length) {
      const frame = stack.at(-1);
      const next = neighbors[frame.vertex][frame.cursor++];
      if (next === undefined) {
        finished.add(frame.vertex);
        active.delete(frame.vertex);
        stack.pop();
      } else if (edges[frame.vertex].has(next) && !finished.has(next)) {
        if (active.has(next)) return stack.slice(active.get(next)).map(item => item.vertex);
        active.set(next, stack.length);
        stack.push({ vertex: next, cursor: 0 });
      }
    }
  }
  return null;
}

export class WashSearchLimit extends Error {
  constructor() {
    super(WASH_LIMIT_ERROR);
  }
}

function searchOriginal(neighbors, positions) {
  let remaining = WASH_EDGE_LIMIT;

  function* inspectedNeighbors(vertex) {
    for (const next of neighbors[vertex]) {
      if (remaining-- === 0) throw new WashSearchLimit();
      yield next;
    }
  }

  function returnPath(start, end, excluded = new Set()) {
    const paths = [[start]];
    const seen = new Set(paths[0]);
    for (const path of paths) {
      for (const next of inspectedNeighbors(path.at(-1))) {
        if (seen.has(next) || excluded.has(next)) continue;
        const extended = [...path, next];
        if (next === end) return extended;
        seen.add(next);
        paths.push(extended);
      }
    }
    return null;
  }

  function* forwardPaths(start, end) {
    const path = [start];
    const pending = [inspectedNeighbors(start)];
    while (pending.length) {
      const { value, done } = pending.at(-1).next();
      if (done) {
        path.pop();
        pending.pop();
      } else if (!path.includes(value)) {
        if (value === end) yield path;
        else {
          path.push(value);
          pending.push(inspectedNeighbors(value));
        }
      }
    }
  }

  for (const [start, position] of positions.entries()) {
    if (position.owner_group_index === null) continue;
    for (let end = start + 1; end < positions.length; end++) {
      if (positions[end].owner_group_index !== position.owner_group_index ||
          !returnPath(start, end) || !returnPath(end, start)) continue;
      for (const path of forwardPaths(start, end)) {
        const back = returnPath(end, start, new Set(path.slice(1)));
        if (back) return witnessFor([...path, ...back.slice(0, -1)], positions);
      }
    }
  }
  return null;
}

function replayCycles(gross, positions) {
  const residual = gross.map(row => new Map(row));
  const neighbors = gross.map(row => [...row.keys()]);
  const cycles = [];
  let removed = 0n;

  function subtract(cycle) {
    const next = index => cycle[(index + 1) % cycle.length];
    const amounts = cycle.map((from, index) => residual[from].get(next(index)));
    const delta = amounts.reduce((least, amount) => amount < least ? amount : least);
    for (const [index, from] of cycle.entries()) {
      const to = next(index);
      const remainder = amounts[index] - delta;
      if (remainder === 0n) residual[from].delete(to);
      else residual[from].set(to, remainder);
    }
    cycles.push({ participant_indices: normalizedCycle(cycle), delta_minor: asMinor(delta) });
    removed += delta * BigInt(cycle.length);
  }

  for (const [from, row] of residual.entries()) {
    for (const to of row.keys()) {
      if (to <= from || !residual[to].has(from)) continue;
      const cycle = [from, to];
      const witness = witnessFor(cycle, positions);
      if (witness) return { witness };
      subtract(cycle);
    }
  }
  for (let cycle = residualCycle(residual, neighbors); cycle; cycle = residualCycle(residual, neighbors)) {
    const witness = witnessFor(cycle, positions);
    if (witness) return { witness };
    subtract(cycle);
  }
  const witness = searchOriginal(neighbors, positions);
  return witness ? { witness } : { witness: null, residual, cycles, removed };
}

function largestFirst(left, right) {
  return right.balance > left.balance ? 1 : right.balance < left.balance ? -1 : left.index - right.index;
}

function matchPositions(positions) {
  const debtors = [], creditors = [], transfers = [];
  for (const [index, value] of positions.entries()) {
    if (value < 0n) debtors.push({ index, balance: -value });
    if (value > 0n) creditors.push({ index, balance: value });
  }
  while (debtors.length && creditors.length) {
    debtors.sort(largestFirst);
    creditors.sort(largestFirst);
    const [debtor] = debtors;
    const [creditor] = creditors;
    const amount = debtor.balance < creditor.balance ? debtor.balance : creditor.balance;
    transfers.push([debtor.index, creditor.index, amount]);
    if ((debtor.balance -= amount) === 0n) debtors.shift();
    if ((creditor.balance -= amount) === 0n) creditors.shift();
  }
  if (debtors.length || creditors.length || transfers.length > positions.length - 1) {
    throw new Error('Unbalanced settlement.');
  }
  return transfers.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
}

function* mapEdges(graph) {
  for (const [from, row] of graph.entries()) {
    for (const [to, amount] of row) yield [from, to, amount];
  }
}

function tally(size, edges) {
  const balances = Array.from({ length: size }, () => ({ incoming: 0n, outgoing: 0n }));
  let total = 0n;
  for (const [from, to, amount] of edges) {
    balances[from].outgoing += amount;
    balances[to].incoming += amount;
    total += amount;
  }
  return { balances, total, nets: balances.map(row => row.incoming - row.outgoing) };
}

function limits(positions, balances) {
  return positions.flatMap(({ participant_id, liquidity_ceiling_minor }, index) => {
    const required = balances[index].outgoing;
    if (liquidity_ceiling_minor === null || required <= BigInt(liquidity_ceiling_minor)) return [];
    return [{
      participant_id, required_minor: asMinor(required), shortfall_minor: asMinor(required - BigInt(liquidity_ceiling_minor)),
    }];
  });
}

// Inputs are bounded canonical participants and ascending, unique directed aggregate edges.
export function replayCalculation({ batch_id, currency, settlement_mode, positions, gross_flows }) {
  const size = positions.length;
  const gross = Array.from({ length: size }, () => new Map());
  let count = 0;
  for (const edge of gross_flows) {
    gross[edge.from_index].set(edge.to_index, BigInt(edge.amount_minor));
    count += edge.obligation_count;
  }
  const original = tally(size, mapEdges(gross));
  const cycles = replayCycles(gross, positions);
  const blocked = cycles.witness !== null;
  const bilateral = settlement_mode !== NOVATED;
  const transfers = blocked ? [] : bilateral ? [...mapEdges(cycles.residual)] : matchPositions(original.nets);
  const pre = limits(positions, original.balances);
  const settled = blocked ? null : tally(size, transfers);
  const post = blocked ? null : limits(positions, settled.balances);
  const resolved = blocked ? null : pre
    .filter(entry => post.every(item => item.participant_id !== entry.participant_id)).map(entry => entry.participant_id);
  const gridlock = blocked ? null : pre.length > 0 && post.length === 0;
  const saved = blocked ? null : original.total - settled.total;
  if (!blocked) {
    const residual = tally(size, mapEdges(cycles.residual));
    if (residual.total + cycles.removed !== original.total || settled.total > residual.total ||
        original.nets.some((net, index) => residual.nets[index] !== net || settled.nets[index] !== net ||
          settled.balances[index].outgoing > original.balances[index].outgoing)) {
      throw new Error('Netting amounts do not conserve participant positions.');
    }
  }
  return {
    batch_id, currency, minor_unit_exponent: CURRENCY_EXPONENTS[currency], settlement_mode,
    participant_count: size, obligation_count: count,
    positions: positions.map(({ participant_id, owner_group_index, liquidity_ceiling_minor }, index) => ({
      participant_id, owner_group_index, liquidity_ceiling_minor,
      gross_inflow_minor: asMinor(original.balances[index].incoming),
      gross_outflow_minor: asMinor(original.balances[index].outgoing),
      net_position_minor: asMinor(original.nets[index]),
      net_inflow_minor: blocked ? null : asMinor(settled.balances[index].incoming),
      net_outflow_minor: blocked ? null : asMinor(settled.balances[index].outgoing),
    })),
    gross_flows: gross_flows.map(({ from_index, to_index, obligation_count, amount_minor }) => ({
      from_index, to_index, obligation_count, amount_minor,
    })),
    gross_volume_minor: asMinor(original.total),
    eliminated_cycles: blocked ? [] : cycles.cycles,
    cycle_cancelled_minor: blocked ? 0 : asMinor(cycles.removed),
    wash_flow_witness: cycles.witness,
    net_transfers: transfers.map(([from, to, amount]) => ({
      from_participant_id: positions[from].participant_id, to_participant_id: positions[to].participant_id,
      amount_minor: asMinor(amount),
    })),
    transfer_count: transfers.length,
    net_transfer_volume_minor: blocked ? null : asMinor(settled.total),
    liquidity_saved_minor: blocked ? null : asMinor(saved),
    liquidity_saved_bps: blocked ? null : Number(saved * 10_000n / original.total),
    liquidity: { pre_netting: pre, post_netting: post, resolved_participant_ids: resolved, gridlock_resolved: gridlock },
    finding_codes: [blocked, pre.length > 0, Boolean(post?.length), gridlock].flatMap((found, index) =>
      found ? [FINDINGS[index]] : []),
    verdict: blocked ? VERDICTS[0] : post.length ? VERDICTS[1] : settled.total === 0n ? VERDICTS[2] : VERDICTS[3],
    payment_initiated: false,
    funds_custodied: false,
    honesty_boundary: HONESTY,
  };
}
