import { PLAN_SCHEMA, RECOVERY_REASONS, UNKNOWN_EFFECT_POLICY } from './multi-agent-arbitrate-contract.mjs';

const actionBit = action => 1 << action;
const maskOf = members => members.reduce((mask, action) => mask | actionBit(action), 0);

function replayRecovery(actions, graph, waves) {
  const positions = new Map();
  for (const wave of waves) for (const action of wave.actions) positions.set(action, wave.index);
  const irreversible = actions.flatMap((action, i) => !action.compensable && positions.has(i) ? [i] : []);
  const forward_edges = [];
  const reverse = actions.map(() => 0);
  for (const pair of graph.pairs) {
    const leftWave = positions.get(pair.left), rightWave = positions.get(pair.right);
    if (leftWave === undefined || rightWave === undefined || leftWave === rightWave) continue;
    const flip = leftWave > rightWave;
    const from = flip ? pair.right : pair.left, to = flip ? pair.left : pair.right;
    const applies = [
      actions[to].requires.includes(actions[from].action_id), pair.write_write.length > 0,
      (flip ? pair.read_write : pair.write_read).length > 0, (flip ? pair.write_read : pair.read_write).length > 0,
      pair.exclusive.length > 0, pair.same_agent,
    ];
    const reasons = RECOVERY_REASONS.filter((_, i) => applies[i]);
    if (!reasons.length) continue;
    forward_edges.push({ from, to, reasons });
    reverse[to] |= actionBit(from);
  }

  const byEndpoints = (a, b) => a.from - b.from || a.to - b.to;
  forward_edges.sort(byEndpoints);
  const undo_edges = forward_edges.map(edge => ({ ...edge, from: edge.to, to: edge.from })).sort(byEndpoints);
  const order = [...positions.keys()].sort((a, b) => positions.get(b) - positions.get(a) || a - b);
  const irreversibleMask = maskOf(irreversible);
  const outcomes = [];
  let completed = 0;
  for (const wave of waves) {
    const current = maskOf(wave.actions);
    for (let possible = 0; possible <= current; possible++) {
      if (possible & ~current) continue;
      const committed = completed | possible;
      let protectedMask = committed & irreversibleMask;
      // Later effects appear before their predecessors in this pass, so each
      // newly protected predecessor can propagate protection to its own inputs.
      for (const action of order) if (protectedMask & actionBit(action)) protectedMask |= reverse[action] & committed;
      const removable = committed & ~protectedMask;
      outcomes.push({
        wave_index: wave.index, committed_mask: possible, retained_mask: protectedMask,
        undo: order.filter(action => removable & actionBit(action)),
      });
    }
    completed |= current;
  }
  return { forward_edges, undo_edges, irreversible, outcomes, unknown_effect_policy: UNKNOWN_EFFECT_POLICY };
}

export function reconstructPlan(model, graph, graph_sha256, optimum) {
  const { verdict, groups = [], retained = [], deferred = [], objective = null } = optimum;
  const { actions } = model;
  let tick = 0;
  const waves = groups.map((members, index) => {
    const start_tick = tick;
    tick += members.reduce((maximum, action) => Math.max(maximum, actions[action].duration_ticks), 0);
    return { index, start_tick, end_tick: tick, actions: members };
  });
  const preemptions = [];
  for (const index of deferred) {
    if (actions[index].disposition === 'preemptible') {
      preemptions.push({ action: index, release_keys: actions[index].held_locks.map(key => graph.resource_keys.indexOf(key)) });
    }
  }
  return {
    schema: PLAN_SCHEMA, model_sha256: graph.model_sha256, graph_sha256, action_ids: graph.action_ids,
    verdict, retained, deferred, preemptions, waves, objective,
    recovery: verdict === 'blocked' ? null : replayRecovery(actions, graph, waves),
  };
}
