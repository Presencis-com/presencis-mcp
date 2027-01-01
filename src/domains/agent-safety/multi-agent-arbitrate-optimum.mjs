function lex(left, right) {
  const length = Math.min(left.length, right.length);
  for (let offset = 0; offset < length; offset++) {
    if (left[offset] !== right[offset]) return left[offset] - right[offset];
  }
  return left.length - right.length;
}

function earlier(left, right) {
  return !right || (left.end - right.end || left.weight - right.weight || lex(left.masks, right.masks)) < 0;
}

export function computeOptimum(model, relation) {
  const { actions } = model;
  const { conflicts, exclusions, causal, owned } = relation;
  const count = actions.length;
  const full = (1 << count) - 1;
  const ids = actions.map((_, index) => index);
  const required = ids.reduce((acc, i) => actions[i].disposition === 'required' ? acc | (1 << i) : acc, 0);
  const irreversible = ids.reduce((acc, i) => actions[i].compensable ? acc : acc | (1 << i), 0);

  const subsets = Array.from({ length: full + 1 }, (_, mask) => {
    const actionsIn = ids.filter(i => mask & (1 << i));
    const result = {
      actionsIn, duration: 0, latest: model.deadline_ticks, steps: 0, cost: 0, priority: 0,
      impossible: false, collision: false, predecessors: 0, ownership: 0,
    };
    for (const index of actionsIn) {
      const action = actions[index];
      result.duration = Math.max(result.duration, action.duration_ticks);
      result.latest = Math.min(result.latest, action.deadline_ticks);
      result.steps += action.steps;
      result.cost += action.deferral_cost;
      result.priority += action.priority;
      result.impossible ||= Boolean(exclusions[index] & mask);
      result.collision ||= Boolean(conflicts[index] & mask);
      result.predecessors |= causal[index];
      result.ownership |= owned[index];
    }
    result.impossible ||= result.steps > model.step_budget;
    result.canGroup = !result.collision && actionsIn.length <= model.parallel_limit &&
      (!(mask & irreversible) || actionsIn.length === 1);
    return result;
  });

  // Each cell is the best sequence with exactly this retained mask and group count.
  // A shorter prefix permits every continuation permitted by a longer prefix.
  const cells = subsets.map(subset => new Array(subset.actionsIn.length + 1));
  const feasible = new Uint8Array(full + 1);
  cells[0][0] = { end: 0, weight: 0, masks: [] };
  feasible[0] = 1;
  for (let mask = 1; mask <= full; mask++) {
    if (subsets[mask].impossible) continue;
    for (let final = mask; final !== 0; final = (final - 1) & mask) {
      const prefix = mask ^ final;
      const group = subsets[final], preceding = subsets[prefix];
      if (!feasible[prefix] || !group.canGroup ||
          (group.predecessors & ~prefix) || (group.ownership & final) ||
          (preceding.ownership & final) || ((prefix & irreversible) && (final & ~irreversible))) continue;
      for (let groups = 0; groups < cells[prefix].length; groups++) {
        const previous = cells[prefix][groups];
        if (!previous) continue;
        const end = previous.end + group.duration;
        if (end > group.latest) continue;
        const weight = previous.weight + group.priority * end;
        const current = cells[mask][groups + 1];
        if (current && (end > current.end || (end === current.end && weight > current.weight))) continue;
        const candidate = { end, weight, masks: [...previous.masks, final] };
        if (earlier(candidate, current)) {
          cells[mask][groups + 1] = candidate;
          feasible[mask] = 1;
        }
      }
    }
  }

  let preferred = null;
  for (let mask = 0; mask <= full; mask++) {
    if (!feasible[mask] || (mask & required) !== required) continue;
    const omitted = subsets[full ^ mask];
    for (const schedule of cells[mask]) {
      if (!schedule) continue;
      const score = [omitted.cost, omitted.actionsIn.length, omitted.priority, schedule.end, schedule.weight,
        ...omitted.actionsIn, ...schedule.masks];
      if (!preferred || lex(score, preferred.score) < 0) preferred = { mask, schedule, score };
    }
  }

  let minimalConflict = null;
  if (!feasible[full]) {
    // Propagate feasibility to every subset of each reachable batch.
    const include = feasible.slice();
    for (const i of ids) for (let mask = 0; mask <= full; mask++) {
      if (!(mask & (1 << i)) && include[mask | (1 << i)]) include[mask] = 1;
    }
    for (let mask = 1; mask <= full; mask++) {
      if (include[mask] || (!preferred && (mask & ~required))) continue;
      const list = subsets[mask].actionsIn;
      if (!minimalConflict || list.length < minimalConflict.length ||
          (list.length === minimalConflict.length && lex(list, minimalConflict) < 0)) minimalConflict = list;
    }
  }
  if (!preferred) return { verdict: 'blocked', minimalConflict };
  const { mask, schedule, score } = preferred;
  return {
    verdict: mask === full ? 'scheduled' : mask === 0 ? 'defer_all' : 'partial', minimalConflict,
    retained: subsets[mask].actionsIn,
    deferred: subsets[full ^ mask].actionsIn,
    groups: schedule.masks.map(group => subsets[group].actionsIn),
    objective: {
      deferral_cost: score[0], deferred_count: score[1], lost_priority: score[2], makespan_ticks: score[3],
      weighted_completion: score[4], scheduled_steps: subsets[mask].steps,
    },
  };
}
