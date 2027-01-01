import {
  APPROVAL, BOUNDS, HIERARCHY, HISTORY, LIMIT, RELEASE, compare, plain, requireSpend, size,
} from './spend-escrow-contract.mjs';
import { documentSchema, matchesSchema } from './spend-escrow-schema.mjs';

const { nodes, actions, history, milestones } = documentSchema.properties;
const nodeFields = nodes.items.properties;
const restrictionFields = ['vendors', 'merchant_codes', 'currencies'];
const leafScopes = ['vendor', 'category'];
const parentScopes = {
  team: ['org'], agent: ['team'], vendor: ['org', 'team', 'agent'], category: ['org', 'team', 'agent'],
};
const unique = values => values.length === new Set(values).size;
const by = key => (a, b) => compare(a[key], b[key]);
const over = (value, schema) => Array.isArray(value) && value.length > schema.maxItems;

function withinBounds(doc, canonicalize) {
  let body;
  try {
    body = canonicalize(doc);
  } catch {
    requireSpend(false);
  }
  requireSpend(size(body) <= LIMIT.request, BOUNDS);
  if (!plain(doc)) return;
  requireSpend(!over(doc.nodes, nodes) && !over(doc.actions, actions) &&
    !over(doc.history, history) && !over(doc.milestones, milestones), BOUNDS);
  if (!Array.isArray(doc.nodes)) return;
  let budgets = 0;
  for (const node of doc.nodes) {
    if (!plain(node)) continue;
    for (const name of restrictionFields) {
      const value = node[name];
      if (!plain(value)) continue;
      const fields = nodeFields[name].properties;
      requireSpend(!over(value.allow, fields.allow.anyOf[0]) && !over(value.deny, fields.deny), BOUNDS);
    }
    if (!Array.isArray(node.budgets)) continue;
    budgets += node.budgets.length;
    requireSpend(budgets <= LIMIT.budgets && !over(node.budgets, nodeFields.budgets), BOUNDS);
    const roster = nodeFields.budgets.items.properties.approval.anyOf[0].properties.eligible_ids;
    requireSpend(!node.budgets.some(budget => over(budget?.approval?.eligible_ids, roster)), BOUNDS);
  }
}

function hierarchy(doc) {
  const index = new Map(doc.nodes.map(node => [node.node_id, node]));
  requireSpend(index.size === doc.nodes.length && doc.nodes.filter(node => node.scope === 'org').length === 1, HIERARCHY);
  const scoped = new Set();
  for (const node of doc.nodes) {
    requireSpend(unique(node.budgets.map(budget => budget.currency)), HIERARCHY);
    if (node.scope === 'org') {
      requireSpend(node.parent_id === null && node.subject_id === null, HIERARCHY);
      continue;
    }
    // Every legal edge decreases scope depth, so all nodes reach the sole root.
    const parent = index.get(node.parent_id);
    requireSpend(parent && parentScopes[node.scope].includes(parent.scope), HIERARCHY);
    if (leafScopes.includes(node.scope)) {
      const key = [node.parent_id, node.scope, node.subject_id].join(':');
      requireSpend(node.subject_id !== null && !scoped.has(key), HIERARCHY);
      scoped.add(key);
    } else requireSpend(node.subject_id === null, HIERARCHY);
  }
  requireSpend(unique(doc.actions.map(action => action.action_id)) &&
    unique(doc.actions.map(action => action.intent_sha256)));
  const events = new Set(doc.history.map(row => row.event_id));
  requireSpend(events.size === doc.history.length && !doc.actions.some(action => events.has(action.action_id)), HISTORY);
  requireSpend(doc.actions.every(action => index.get(action.agent_id)?.scope === 'agent'), HIERARCHY);
}

function historyReferences(doc, route) {
  const openings = new Set();
  for (const row of doc.history) {
    const path = route(row);
    requireSpend(path && leafScopes.every(scope => path.some(node => node.scope === scope)) &&
      path.every(node => node.budgets.some(budget => budget.currency === row.currency)), HISTORY);
    if (row.at_s === null) {
      const key = [row.agent_id, row.vendor_id, row.category_id, row.currency].join(':');
      requireSpend(!openings.has(key), HISTORY);
      openings.add(key);
    }
  }
}

function configurations(doc) {
  const mustHold = doc.nodes.some(node => BigInt(node.hold_bps) > 0n);
  for (const node of doc.nodes) for (const { approval } of node.budgets) {
    if (approval) requireSpend(BigInt(approval.quorum) <= BigInt(approval.eligible_ids.length), APPROVAL);
  }
  requireSpend(mustHold === (doc.milestones.length > 0) &&
    unique(doc.milestones.map(item => item.milestone_id)) &&
    (!mustHold || doc.milestones.reduce((sum, item) => sum + BigInt(item.share_bps), 0n) === 10000n), RELEASE);
}

function temporal(doc) {
  const asOf = BigInt(doc.as_of_s);
  const validity = BigInt(doc.valid_until_s) - asOf;
  requireSpend(validity > 0n && validity <= 900n &&
    doc.actions.every(action => BigInt(action.minimum_minor) <= BigInt(action.amount_minor)));
  for (const { at_s: at } of doc.history) {
    if (at !== null) requireSpend(BigInt(at) <= asOf && BigInt(at) >= asOf - 2592000n, HISTORY);
  }
}

export function admit(document, canonicalize, makeRouter) {
  withinBounds(document, canonicalize);
  requireSpend(matchesSchema(document, documentSchema));
  hierarchy(document);
  const route = makeRouter(document.nodes);
  historyReferences(document, route);
  configurations(document);
  temporal(document);
  return route;
}

export const allocationOrder = (a, b) => compare(BigInt(b.priority), BigInt(a.priority)) || compare(a.action_id, b.action_id);
const sortRestriction = ({ allow, deny }) => ({ allow: allow === null ? null : [...allow].sort(), deny: [...deny].sort() });

export function normalize(document) {
  return {
    ...document,
    nodes: document.nodes.map(node => ({
      ...node,
      vendors: sortRestriction(node.vendors),
      merchant_codes: sortRestriction(node.merchant_codes),
      currencies: sortRestriction(node.currencies),
      budgets: node.budgets.map(budget => ({
        ...budget, approval: budget.approval && {
          ...budget.approval, eligible_ids: [...budget.approval.eligible_ids].sort(),
        },
      })).sort(by('currency')),
    })).sort(by('node_id')),
    actions: document.actions.map(row => ({ ...row })).sort(allocationOrder),
    history: document.history.map(row => ({ ...row })).sort(by('event_id')),
    milestones: document.milestones.map(row => ({ ...row })),
  };
}
