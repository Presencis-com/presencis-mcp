import { GRAPH_SCHEMA, PROJECTIONS } from './multi-agent-arbitrate-contract.mjs';

const bit = index => 1 << index;

function compareCycle(a, b) {
  if (b === null || a.length < b.length) return true;
  if (a.length > b.length) return false;
  const difference = a.findIndex((v, i) => v !== b[i]);
  return difference >= 0 && a[difference] < b[difference];
}

function componentCycles(neighbors, vertices) {
  const reachable = neighbors.map((row, i) => row | bit(i));
  for (const u of vertices) {
    for (const v of vertices) if (reachable[v] & bit(u)) reachable[v] |= reachable[u];
  }
  const incoming = vertices.map(u => vertices.filter(v => neighbors[v] & bit(u)));
  const result = [];
  let visited = 0;
  for (const start of vertices) {
    if (visited & bit(start)) continue;
    const members = vertices.filter(u => (reachable[start] & bit(u)) && (reachable[u] & bit(start)));
    for (const u of members) visited |= bit(u);
    if (members.length < 2) continue;
    let best = null;
    for (const root of members) {
      const distance = vertices.map(() => -1);
      distance[root] = 0;
      const pending = [root];
      const eligible = new Set(members.filter(u => u >= root));
      for (const to of pending) {
        for (const from of incoming[to]) {
          if (!eligible.has(from) || distance[from] >= 0) continue;
          distance[from] = distance[to] + 1;
          pending.push(from);
        }
      }
      const candidates = members.filter(u => (neighbors[root] & bit(u)) && distance[u] > 0);
      const first = candidates.reduce((bestNeighbor, candidate) =>
        bestNeighbor < 0 || distance[candidate] < distance[bestNeighbor] ? candidate : bestNeighbor, -1);
      if (first < 0) continue;
      const order = [root];
      let next = first;
      while (next !== root) {
        order.push(next);
        next = members.find(u => (neighbors[next] & bit(u)) && distance[u] === distance[next] - 1);
      }
      if (compareCycle(order, best)) best = order;
    }
    result.push({ members, cycle: best });
  }
  return result;
}

export function reconstructGraph(actions, model_sha256) {
  const vertices = actions.map((_, i) => i);
  const info = actions.map(item => {
    const read = new Set(item.reads), write = new Set(item.writes);
    const exclusive = new Set(item.held_locks.concat(item.locks));
    const access = new Set([...read, ...write, ...exclusive]);
    return { read, write, exclusive, access };
  });
  const resource_keys = [...new Set(info.flatMap(row => [...row.access]))].sort();
  const action_ids = actions.map(action => action.action_id);
  const pairs = [], waits = [], cycles = [], exclusion_pairs = [];
  const empty = () => new Uint8Array(actions.length);
  const conflicts = empty(), exclusions = empty(), causal = empty(), owned = empty(), phaseWaits = empty();

  let interferenceCount = 0;
  for (const left of vertices) {
    const a = info[left];
    for (let right = left + 1; right < actions.length; right++) {
      const b = info[right];
      const write_write = [], write_read = [], read_write = [], exclusive = [];
      for (let key = 0; key < resource_keys.length; key++) {
        const name = resource_keys[key];
        if (a.write.has(name) && b.write.has(name)) write_write.push(key);
        if (a.write.has(name) && b.read.has(name)) write_read.push(key);
        if (a.read.has(name) && b.write.has(name)) read_write.push(key);
        if ((a.exclusive.has(name) && b.access.has(name)) ||
            (b.exclusive.has(name) && a.access.has(name))) exclusive.push(key);
      }
      const same_agent = actions[left].agent_id === actions[right].agent_id;
      const excluded = actions[left].excludes.includes(action_ids[right]) || actions[right].excludes.includes(action_ids[left]);
      if (same_agent || write_write.length || write_read.length || read_write.length || exclusive.length) {
        conflicts[left] |= bit(right);
        conflicts[right] |= bit(left);
        interferenceCount++;
      }
      if (excluded) {
        exclusions[left] |= bit(right);
        exclusions[right] |= bit(left);
        exclusion_pairs.push([left, right]);
      }
      pairs.push({ left, right, write_write, write_read, read_write, exclusive, same_agent, excluded });
    }
  }

  let waitCount = 0;
  for (const waiter of vertices) {
    for (const blocker of vertices) {
      if (waiter === blocker) continue;
      const prerequisite = actions[waiter].requires.includes(action_ids[blocker]);
      const held_keys = actions[blocker].held_locks
        .filter(key => info[waiter].access.has(key)).map(key => resource_keys.indexOf(key));
      const phase = !actions[waiter].compensable && actions[blocker].compensable;
      if (prerequisite) causal[waiter] |= bit(blocker);
      if (held_keys.length) owned[waiter] |= bit(blocker);
      if (phase) phaseWaits[waiter] |= bit(blocker);
      if (prerequisite || held_keys.length) waitCount++;
      if (prerequisite || held_keys.length || phase) waits.push({ waiter, blocker, prerequisite, held_keys, phase });
    }
  }

  const combined = causal.map((entry, i) => entry | owned[i]);
  const execution = combined.map((entry, i) => entry | phaseWaits[i]);
  let minimalCycle = null;
  for (const [i, edges] of [causal, owned, combined, execution].entries()) {
    const projection = PROJECTIONS[i];
    for (const witness of componentCycles(edges, vertices)) {
      cycles.push({ projection, ...witness });
      if (projection === 'combined' && compareCycle(witness.cycle, minimalCycle)) minimalCycle = witness.cycle;
    }
  }
  const graph = {
    schema: GRAPH_SCHEMA, model_sha256, action_ids, resource_keys, pairs, waits, cycles,
    exclusion_pairs, minimal_conflict: null,
  };
  return { graph, conflicts, exclusions, causal, owned, minimalCycle, interferenceCount, waitCount };
}
