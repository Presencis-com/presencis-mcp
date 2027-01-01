import { compareId, isId, boundedArray, boundedInteger, isObject } from './obligation-netting-schema.mjs';
import { BPS, ROLE_CLASSES, INCOME_ROLES, CUSTODIAL_CLASSES, documentSchema, FINDINGS } from './split-settlement-schema.mjs';

const owns = Object.hasOwn;
export const comparePayee = (a, b) => compareId(a.payee_id, b.payee_id) || compareId(a.role, b.role);
export const payeeKey = ({ payee_id, role }) => role + '/' + payee_id;
export const streamKey = ({ rule_id, vat_rate_bps }) => rule_id + '/' + vat_rate_bps;

function demand(condition) {
  if (!condition) throw new TypeError('Invalid split settlement document.');
}

function dense(array) {
  for (let index = 0; index < array.length; index++) if (!owns(array, index)) return false;
  return Object.keys(array).length === array.length;
}

// Check the primitive and closed record shapes before resolving any rule references.
function checkShape(value, schema) {
  switch (schema.type) {
    case 'integer':
      return boundedInteger(value, schema.minimum, schema.maximum);
    case 'string':
      if (schema.enum) return schema.enum.includes(value);
      if (schema.minLength === 64) return typeof value === 'string' && value.length === 64 && /^[a-f0-9]{64}$/u.test(value);
      return isId(value) && value.length <= schema.maxLength;
    case 'boolean':
      return typeof value === 'boolean';
    case 'array':
      return boundedArray(value, schema.minItems, schema.maxItems) && dense(value) &&
        value.every(item => checkShape(item, schema.items));
    case 'object':
      return isObject(value) && schema.required.every(key => owns(value, key)) &&
        Object.entries(value).every(([key, member]) => owns(schema.properties, key) && checkShape(member, schema.properties[key]));
    default:
      return false;
  }
}

function normalizeRecipients(raw) {
  const group = raw.map(r => {
    const income = INCOME_ROLES.includes(r.role);
    demand((r.role === 'seller' || owns(r, 'share_bps')) && (income || !owns(r, 'withholding_bps')));
    return {
      payee_id: r.payee_id, role: r.role, share_bps: r.share_bps,
      withholding_bps: r.withholding_bps ?? 0, payee_class: r.payee_class ?? ROLE_CLASSES[r.role][0],
      custodial: r.custodial ?? false,
    };
  }).sort(comparePayee);
  demand(new Set(group.map(payeeKey)).size === group.length);
  let incomeShare = 0n;
  let taxShare = 0n;
  let withheldShare = 0n;
  let residual;
  for (const r of group) {
    if (r.share_bps === undefined) {
      demand(residual === undefined);
      residual = r;
    } else if (r.role === 'tax_remittance') taxShare += BigInt(r.share_bps);
    else if (r.role === 'withholding_tax') withheldShare += BigInt(r.share_bps);
    else incomeShare += BigInt(r.share_bps);
  }
  demand(group.some(r => r.role === 'seller') && incomeShare <= BPS && (residual || incomeShare === BPS));
  if (residual) residual.share_bps = Number(BPS - incomeShare);
  demand(!group.some(r => r.role === 'tax_remittance') || taxShare === BPS);
  demand(!group.some(r => r.role === 'withholding_tax' || r.withholding_bps > 0) || withheldShare === BPS);
  return group;
}

export function normalizeRequest(doc) {
  demand(checkShape(doc, documentSchema));
  const order = {
    order_id: doc.order_id,
    currency: doc.currency,
    tax_mode: doc.tax_mode,
    remainder_policy: doc.remainder_policy ?? 'largest_remainder',
  };
  const byRule = new Map();
  for (const { rule_id, recipients } of doc.recipient_rules) {
    demand(!byRule.has(rule_id));
    byRule.set(rule_id, { rule_id, recipients: normalizeRecipients(recipients) });
  }
  const recipient_rules = [...byRule.values()].sort((a, b) => compareId(a.rule_id, b.rule_id));
  demand(!owns(doc, 'default_rule_id') || byRule.has(doc.default_rule_id));
  const lineIds = new Set();
  const usedRules = new Set();
  const lines = doc.lines.map(line => {
    const rule_id = line.rule_id ?? doc.default_rule_id;
    const rule = byRule.get(rule_id);
    demand(!lineIds.has(line.line_id) && rule &&
      (line.vat_rate_bps === 0 || rule.recipients.some(r => r.role === 'tax_remittance')));
    lineIds.add(line.line_id);
    usedRules.add(rule_id);
    return { ...line, rule_id };
  }).sort((a, b) => compareId(a.line_id, b.line_id));
  demand(usedRules.size === byRule.size);

  const deny = doc.custodial_deny_list ?? [];
  demand(new Set(deny).size === deny.length);
  const knownPayees = new Set(recipient_rules.flatMap(rule => rule.recipients.map(r => r.payee_id)));
  const carry_remainders_in = doc.carry_remainders_in ?? [];
  demand(!owns(doc, 'carry_remainders_in') || order.remainder_policy === 'carry_remainder');
  demand(new Set(carry_remainders_in.map(streamKey)).size === carry_remainders_in.length);
  demand(owns(doc, 'prior_refunds_minor') === owns(doc, 'requested_refund_minor'));
  return {
    ...order, lines, recipient_rules, carry_remainders_in,
    denied_payee_ids: deny.filter(id => knownPayees.has(id)).sort(compareId),
    prior_refunds_minor: doc.prior_refunds_minor ?? null,
    requested_refund_minor: doc.requested_refund_minor ?? null,
  };
}

export function screen(order, refundExceeded) {
  const seen = new Map();
  const denied = new Set(order.denied_payee_ids);
  const findings = new Set();
  for (const { recipients } of order.recipient_rules) for (const r of recipients) {
    const custodialClass = CUSTODIAL_CLASSES.includes(r.payee_class);
    if (r.custodial || custodialClass) findings.add('custodial_payee');
    if (denied.has(r.payee_id)) findings.add('deny_list_match');
    if (!custodialClass && !ROLE_CLASSES[r.role].includes(r.payee_class)) findings.add('payee_class_mismatch');
    const identity = r.role + '/' + r.payee_class;
    if (seen.has(r.payee_id) && seen.get(r.payee_id) !== identity) findings.add('payee_role_conflict');
    seen.set(r.payee_id, identity);
  }
  if (refundExceeded) findings.add('refund_exceeds_order');
  return FINDINGS.filter(code => findings.has(code));
}
