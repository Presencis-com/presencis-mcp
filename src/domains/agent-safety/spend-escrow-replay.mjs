import { AUDIT, LIMIT, PLAN_SCHEMA, compare, requireSpend, size } from './spend-escrow-contract.mjs';
import { admit, normalize } from './spend-escrow-input.mjs';
import { actionReason, freezeReason, nodeReason } from './spend-escrow-schema.mjs';

const byId = (a, b) => compare(a.node_id, b.node_id);
const amountOf = row => BigInt(row.amount_minor);
const total = (rows, read) => rows.reduce((value, row) => value + read(row), 0n);
const ordered = (schema, reasons) => schema.enum.filter(code => reasons.has(code));

function resolve(nodes) {
  const owners = new Map(nodes.map(node => [node.node_id, node]));
  return proposal => {
    const agent = owners.get(proposal.agent_id);
    if (agent?.scope !== 'agent') return null;
    const team = owners.get(agent.parent_id);
    const ancestors = [agent, team, owners.get(team.parent_id)];
    return nodes.filter(node => ancestors.includes(node) ||
      (ancestors.includes(owners.get(node.parent_id)) &&
        (node.scope === 'vendor' && node.subject_id === proposal.vendor_id ||
         node.scope === 'category' && node.subject_id === proposal.category_id))).sort(byId);
  };
}

const restrictions = (node, action) => [
  ['vendor', action.vendor_id, node.vendors],
  ['mcc', action.mcc, node.merchant_codes],
  ['currency', action.currency, node.currencies],
];

function accountsFor(doc, route, proposals) {
  const asOf = BigInt(doc.as_of_s);
  const usage = doc.history.map(row => ({ row, nodes: route(row) }));
  const accounts = new Map();
  for (const node of [...doc.nodes].sort(byId)) {
    const currencies = new Map();
    accounts.set(node.node_id, currencies);
    for (const rule of [...node.budgets].sort((a, b) => compare(a.currency, b.currency))) {
      const history = usage.filter(entry => entry.row.currency === rule.currency && entry.nodes.includes(node))
        .map(entry => entry.row);
      const cutoff = asOf - BigInt(rule.window_s);
      const rolling = history.filter(row => row.at_s !== null && BigInt(row.at_s) > cutoff);
      const attempts = proposals.filter(entry => entry.action.currency === rule.currency && entry.nodes.includes(node));
      currencies.set(rule.currency, {
        rule, cumulative: total(history, amountOf), rolling: total(rolling, amountOf), count: BigInt(rolling.length),
        attempted: total(attempts, entry => entry.requested), attempts: BigInt(attempts.length), charges: [],
      });
    }
  }
  return accounts;
}

function freezePlan(nodes, proposals, accounts) {
  const recommendations = [];
  const frozen = new Set();
  const emit = (node, currency, reasons) => {
    if (reasons.size) {
      recommendations.push({ node_id: node.node_id, currency, triggers: ordered(freezeReason, reasons) });
      frozen.add(node);
    }
  };
  for (const node of [...nodes].sort(byId)) {
    const common = new Set();
    if (node.locked) common.add('manual_lock');
    if (node.freeze_on_deny && proposals.some(({ nodes, action }) => nodes.includes(node) &&
        restrictions(node, action).some(([, value, rule]) => rule.deny.includes(value)))) common.add('deny_trigger');
    emit(node, null, common);
    for (const [currency, account] of accounts.get(node.node_id)) {
      const { cumulative, rolling, count, attempted, attempts, rule } = account;
      const reasons = new Set();
      if (cumulative > BigInt(rule.cumulative_cap_minor)) reasons.add('historical_cumulative_breach');
      if (rolling > BigInt(rule.rolling_cap_minor)) reasons.add('historical_rolling_breach');
      if (count > BigInt(rule.velocity_cap)) reasons.add('historical_velocity_breach');
      if (rule.freeze_from_minor !== null && rolling + attempted >= BigInt(rule.freeze_from_minor)) reasons.add('attempt_amount_trigger');
      if (rule.freeze_from_count !== null && count + attempts >= BigInt(rule.freeze_from_count)) reasons.add('attempt_count_trigger');
      emit(node, currency, reasons);
    }
  }
  return { recommendations, frozen };
}

function inspect(proposal, accounts, frozen) {
  const { action, nodes, requested } = proposal;
  if (!nodes.some(node => node.scope === 'vendor')) proposal.reasons.add('vendor_unbudgeted');
  if (!nodes.some(node => node.scope === 'category')) proposal.reasons.add('category_unbudgeted');
  proposal.checks = nodes.map(node => {
    const account = accounts.get(node.node_id).get(action.currency);
    const reasons = new Set();
    for (const [name, value, rule] of restrictions(node, action)) {
      if (rule.deny.includes(value)) reasons.add(name + '_denied');
      if (rule.allow !== null && !rule.allow.includes(value)) reasons.add(name + '_not_allowed');
    }
    if (frozen.has(node)) reasons.add('frozen_node');
    if (!account) reasons.add('currency_unfunded');
    else if (requested > BigInt(account.rule.action_cap_minor)) reasons.add('action_cap_exceeded');
    return { node, account, reasons };
  });
}

const rejected = proposal => proposal.reasons.size > 0 || proposal.checks.some(check => check.reasons.size > 0);
const cumulativeRoom = account => BigInt(account.rule.cumulative_cap_minor) - account.cumulative;
const rollingRoom = account => BigInt(account.rule.rolling_cap_minor) - account.rolling;
const countRoom = account => BigInt(account.rule.velocity_cap) - account.count;
const allocated = proposal => proposal.allocated;
const charge = (proposal, quantity) => {
  proposal.allocated = quantity;
  for (const check of proposal.checks) check.account.charges.push(proposal);
};

function allocate(proposals, mode, accounts) {
  if (mode === 'atomic') {
    const failures = new Map();
    for (const currencies of accounts.values()) for (const account of currencies.values()) {
      const reasons = [];
      if (account.attempted > cumulativeRoom(account)) reasons.push('cumulative_cap_exceeded');
      if (account.attempted > rollingRoom(account)) reasons.push('rolling_cap_exceeded');
      if (account.attempts > countRoom(account)) reasons.push('velocity_cap_exceeded');
      if (reasons.length) failures.set(account, reasons);
    }
    for (const proposal of proposals) for (const { account, reasons } of proposal.checks) {
      for (const reason of failures.get(account) ?? []) reasons.add(reason);
    }
    if (failures.size > 0 || proposals.some(rejected)) {
      for (const proposal of proposals) if (!rejected(proposal)) proposal.reasons.add('atomic_failure');
    } else for (const proposal of proposals) charge(proposal, proposal.requested);
    return;
  }

  for (const proposal of proposals) {
    if (rejected(proposal)) continue;
    const bounds = [];
    for (const { account, reasons } of proposal.checks) {
      if (countRoom(account) <= BigInt(account.charges.length)) reasons.add('velocity_cap_exceeded');
      const previouslyAllocated = total(account.charges, allocated);
      bounds.push(
        { cap: cumulativeRoom(account) - previouslyAllocated, reason: 'cumulative_cap_exceeded', reasons },
        { cap: rollingRoom(account) - previouslyAllocated, reason: 'rolling_cap_exceeded', reasons },
      );
    }
    if (rejected(proposal)) continue;
    const ceiling = bounds.map(bound => bound.cap).reduce((min, cap) => cap < min ? cap : min, proposal.requested);
    if (ceiling < proposal.requested) {
      for (const { cap, reason, reasons } of bounds) if (cap === ceiling) reasons.add(reason);
    }
    if (ceiling < BigInt(proposal.action.minimum_minor)) proposal.reasons.add('below_minimum');
    else {
      if (ceiling < proposal.requested) proposal.reasons.add('partial_allocation');
      charge(proposal, ceiling);
    }
  }
}

function approve(proposals, mode) {
  const tickets = [];
  for (const proposal of proposals) {
    if (!proposal.allocated) continue;
    for (const { node, account, reasons } of proposal.checks) {
      const { approval, currency } = account.rule;
      if (approval === null) continue;
      const after = total(account.charges, allocated);
      const { basis, from_minor, quorum, eligible_ids } = approval;
      const measured = { action: proposal.requested, cumulative: account.cumulative + after, rolling: account.rolling + after };
      if (measured[basis] < BigInt(from_minor)) continue;
      tickets.push({
        action_id: proposal.action.action_id, node_id: node.node_id, currency, basis, from_minor, quorum,
        assessed_minor: String(measured[basis]), eligible_ids: [...eligible_ids].sort(),
      });
      proposal.held = true;
      reasons.add('approval_required');
    }
  }
  if (mode === 'atomic' && tickets.length) for (const proposal of proposals) {
    if (!proposal.held) proposal.reasons.add('atomic_approval');
    proposal.held = true;
  }
  return tickets;
}

function spendInstruction(proposal, milestones) {
  let rate = 0n;
  for (const { node, reasons } of proposal.checks) {
    const bps = BigInt(node.hold_bps);
    if (bps !== 0n) reasons.add('escrow_required');
    if (bps > rate) rate = bps;
  }
  const hold = (proposal.allocated * rate + 9999n) / 10000n;
  const initial = proposal.allocated - hold;
  let undistributed = hold;
  let shareLeft = 10000n;
  const releases = hold === 0n ? [] : milestones.map(({ share_bps, ...milestone }) => {
    shareLeft -= BigInt(share_bps);
    const remainder = (hold * shareLeft + 9999n) / 10000n;
    const payment = undistributed - remainder;
    undistributed = remainder;
    return { ...milestone, amount_minor: String(payment) };
  });
  requireSpend(undistributed === 0n && initial >= 0n &&
    total(releases, amountOf) === hold, AUDIT);
  return {
    operation: proposal.held ? 'await_approval' : 'split', hold_bps: String(rate),
    pay_now_minor: String(proposal.held ? 0n : initial), pay_after_approval_minor: String(proposal.held ? initial : 0n),
    hold_minor: String(hold), releases,
  };
}

function allocationsOf(proposals, milestones) {
  return proposals.map(proposal => {
    const { allocated, requested, held, checks, reasons } = proposal;
    const { minimum_minor, amount_minor, ...identity } = proposal.action;
    const status = allocated > 0n ? (held ? 'held' : 'ready') :
      checks.some(check => check.reasons.has('frozen_node')) ? 'frozen' : reasons.has('atomic_failure') ? 'atomic_blocked' : 'denied';
    const instruction = allocated > 0n ? spendInstruction(proposal, milestones) : null;
    requireSpend(allocated <= requested && (allocated === 0n || allocated >= BigInt(minimum_minor)), AUDIT);
    return {
      ...identity, requested_minor: amount_minor, allocated_minor: String(allocated), unallocated_minor: String(requested - allocated),
      status, reasons: ordered(actionReason, reasons), checks: checks.map(check => ({
        node_id: check.node.node_id, reasons: ordered(nodeReason, check.reasons),
      })), instruction,
    };
  });
}

function headroomOf(doc, accounts, frozenNodes) {
  return [...doc.nodes].sort(byId).flatMap(node => [...accounts.get(node.node_id)].map(([currency, account]) => {
    const planned = total(account.charges, allocated);
    const pending = total(account.charges.filter(proposal => proposal.held), allocated);
    const transactions = BigInt(account.charges.length);
    const frozen = frozenNodes.has(node);
    const cumulative = cumulativeRoom(account) - planned;
    const rolling = rollingRoom(account) - planned;
    const count = countRoom(account) - transactions;
    requireSpend(!planned || (!frozen && cumulative >= 0n && rolling >= 0n && count >= 0n), AUDIT);
    return {
      node_id: node.node_id, currency, cumulative_before_minor: String(account.cumulative), rolling_before_minor: String(account.rolling),
      velocity_before: String(account.count), attempted_minor: String(account.attempted), attempted_count: String(account.attempts),
      allocated_minor: String(planned), allocated_count: String(transactions), pending_approval_minor: String(pending),
      cumulative_left_minor: String(cumulative), rolling_left_minor: String(rolling), velocity_left: String(count), frozen,
    };
  }));
}

function totalsOf(allocations) {
  const fields = ['requested_minor', 'allocated_minor', 'unallocated_minor', 'pending_approval_minor',
    'pay_now_minor', 'pay_after_approval_minor', 'hold_minor'];
  const currencies = new Map();
  for (const entry of allocations) {
    if (!currencies.has(entry.currency)) currencies.set(entry.currency, fields.map(() => 0n));
    const amounts = currencies.get(entry.currency);
    const inputs = [entry.requested_minor, entry.allocated_minor, entry.unallocated_minor,
      entry.status === 'held' ? entry.allocated_minor : '0',
      entry.instruction?.pay_now_minor ?? '0', entry.instruction?.pay_after_approval_minor ?? '0', entry.instruction?.hold_minor ?? '0'];
    inputs.forEach((value, index) => { amounts[index] += BigInt(value); });
  }
  return [...currencies.keys()].sort().map(currency => {
    const amounts = currencies.get(currency);
    const [requested, allocated, unallocated, , now, later, hold] = amounts;
    requireSpend(requested === allocated + unallocated && allocated === now + later + hold, AUDIT);
    return { currency, ...Object.fromEntries(fields.map((key, index) => [key, String(amounts[index])])) };
  });
}

export function replaySpendEscrow(doc, { canonicalize, sha256Hex }) {
  const route = admit(doc, canonicalize, resolve);
  const normalized = normalize(doc);
  const proposals = normalized.actions.map(action => ({
    action, nodes: route(action), requested: amountOf(action), reasons: new Set(), allocated: 0n, held: false,
  }));
  const accounts = accountsFor(doc, route, proposals);
  const { recommendations, frozen } = freezePlan(doc.nodes, proposals, accounts);
  for (const proposal of proposals) inspect(proposal, accounts, frozen);
  allocate(proposals, doc.mode, accounts);
  const tickets = approve(proposals, doc.mode);
  const allocations = allocationsOf(proposals, doc.milestones);
  const verdict = proposals.every(proposal => proposal.allocated === 0n) ? 'blocked' :
    proposals.some(proposal => proposal.allocated !== proposal.requested) ? 'mixed' :
      proposals.some(proposal => proposal.held) ? 'approval_required' : 'approved';
  const { batch_id, as_of_s, valid_until_s, mode } = doc;
  const plan = {
    schema: PLAN_SCHEMA, batch_id, as_of_s, valid_until_s, mode,
    snapshot_sha256: sha256Hex(canonicalize(normalized)), verdict, allocations, approval_tickets: tickets,
    headroom: headroomOf(doc, accounts, frozen), freeze_recommendations: recommendations, currency_totals: totalsOf(allocations),
  };
  const text = canonicalize(plan);
  requireSpend(size(text) <= LIMIT.plan, AUDIT);
  return { plan, text, digest: sha256Hex(text) };
}

export function validateSpendEscrow(doc, canonicalize) {
  admit(doc, canonicalize, resolve);
}
