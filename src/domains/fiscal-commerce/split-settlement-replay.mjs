import { CURRENCY_EXPONENTS, compareId } from './obligation-netting-schema.mjs';
import { BPS, HONESTY, INCOME_ROLES, MAX_TOTAL_MINOR, SCHEMA } from './split-settlement-schema.mjs';
import { comparePayee, payeeKey, screen, streamKey } from './split-settlement-input.mjs';

const maximum = BigInt(MAX_TOTAL_MINOR);
const totalOf = list => list.reduce((total, value) => total + value, 0n);
const arithmeticOrder = (a, b) => {
  if ((a.role === 'seller') === (b.role === 'seller')) return comparePayee(a, b);
  return a.role === 'seller' ? 1 : -1;
};

function ensure(holds) {
  if (!holds) throw new RangeError('Settlement arithmetic is inconsistent.');
}

function amountWire(value) {
  ensure(value >= 0n && value <= maximum);
  const result = Number(value);
  ensure(Number.isSafeInteger(result) && BigInt(result) === value);
  return result;
}

// Prefix sums give the weight of each interval. The cursor visits carry slots in preorder.
function balanced(weights, value, remainders) {
  const prefix = [0n];
  for (const weight of weights) prefix.push(prefix.at(-1) + weight);
  const parts = [];
  let slot = 0;
  function visit(begin, end, incoming) {
    if (end - begin === 1) {
      parts.push(incoming);
      return;
    }
    const index = slot++;
    const middle = begin + Math.floor((end - begin) / 2);
    const weight = prefix[end] - prefix[begin];
    const leftWeight = prefix[middle] - prefix[begin];
    const carry = remainders?.[index] ?? 0n;
    ensure(weight > 0n ? carry >= 0n && carry < weight : incoming === 0n && carry === 0n);
    const numerator = incoming * leftWeight + carry;
    const left = weight === 0n ? 0n : numerator / weight;
    if (remainders) remainders[index] = weight === 0n ? 0n : numerator % weight;
    ensure(left >= 0n && left <= incoming);
    visit(begin, middle, left);
    visit(middle, end, incoming - left);
  }
  if (weights.length) visit(0, weights.length, value);
  else ensure(value === 0n);
  return parts;
}

function largestParts(value, pool) {
  if (!pool.length) {
    ensure(value === 0n);
    return [];
  }
  const ranks = pool.map((r, index) => {
    const product = value * BigInt(r.share_bps);
    return { index, floor: product / BPS, fraction: product % BPS };
  });
  const parts = ranks.map(r => r.floor);
  const remaining = value - totalOf(parts);
  ranks.sort((a, b) => a.fraction === b.fraction ? a.index - b.index : a.fraction > b.fraction ? -1 : 1);
  for (const { index } of ranks.slice(0, Number(remaining))) parts[index]++;
  return parts;
}

function rounded(numerator, denominator, slots, index) {
  if (!slots) {
    const down = numerator / denominator;
    return down + (2n * (numerator % denominator) >= denominator ? 1n : 0n);
  }
  const carried = numerator + slots[index];
  slots[index] = carried % denominator;
  return carried / denominator;
}

function groupsFor(rules, carry) {
  return new Map(rules.map(({ rule_id, recipients }) => {
    const ordered = carry ? [...recipients].sort(arithmeticOrder) : recipients;
    return [rule_id, {
      recipients,
      income: ordered.filter(r => INCOME_ROLES.includes(r.role)),
      tax: ordered.filter(r => r.role === 'tax_remittance'),
      withholding: ordered.filter(r => r.role === 'withholding_tax'),
    }];
  }));
}

const treeSlots = pool => Math.max(0, pool.length - 1);
const weightsOf = pool => pool.map(r => BigInt(r.share_bps));
const vatDivisor = (mode, rate) => mode === 'tax_inclusive' ? BPS + BigInt(rate) : BPS;

function checkTreeSlots(pool, slots) {
  let index = 0;
  function visit(leaves) {
    if (leaves.length < 2) return;
    const weight = leaves.reduce((sum, r) => sum + r.share_bps, 0);
    const slot = slots[index++];
    ensure(weight === 0 ? slot === 0n : slot >= 0n && slot < BigInt(weight));
    const middle = Math.floor(leaves.length / 2);
    visit(leaves.slice(0, middle));
    visit(leaves.slice(middle));
  }
  visit(pool);
}

function carrySlots(given, group, divisor) {
  const rest = (name, size) => {
    if (!given) return Array(size).fill(0n);
    ensure(given[name].length === size);
    return given[name].map(BigInt);
  };
  const vat = BigInt(given?.vat_remainder ?? 0);
  ensure(vat >= 0n && vat < divisor);
  const state = {
    vat: [vat],
    income: rest('income_remainders', treeSlots(group.income)),
    deductions: rest('deduction_remainders', group.income.length),
    tax: rest('tax_remainders', treeSlots(group.tax)),
    withholding: rest('withholding_remainders', treeSlots(group.withholding)),
  };
  // Deduction slots have a fixed denominator of BPS.
  ensure(state.deductions.every(slot => slot >= 0n && slot < BPS));
  for (const name of ['income', 'tax', 'withholding']) checkTreeSlots(group[name], state[name]);
  return state;
}

export function carryBoundsHold(receipt) {
  const records = [...receipt.carry_remainders_in, ...receipt.carry_remainders_out];
  if (!records.length) return true;
  try {
    ensure(receipt.remainder_policy === 'carry_remainder' && ['tax_inclusive', 'tax_exclusive'].includes(receipt.tax_mode));
    const groups = groupsFor(receipt.recipient_rules, true);
    const active = new Set(receipt.lines.map(streamKey));
    for (const record of records) {
      ensure(active.has(streamKey(record)));
      carrySlots(record, groups.get(record.rule_id), vatDivisor(receipt.tax_mode, record.vat_rate_bps));
    }
    return true;
  } catch {
    return false;
  }
}

function openStream(order, line, group, given, divisor, { canonicalize, sha256Hex }) {
  const { rule_id, vat_rate_bps } = line;
  const { currency, tax_mode, remainder_policy } = order;
  const scope = {
    schema: SCHEMA, currency, tax_mode, remainder_policy, rule_id, vat_rate_bps,
    recipients: group.recipients.map(({ payee_id, role, share_bps, withholding_bps }) =>
      ({ payee_id, role, share_bps, withholding_bps })),
  };
  const scope_sha256 = sha256Hex(canonicalize(scope));
  ensure(!given || given.scope_sha256 === scope_sha256);
  return { rule_id, vat_rate_bps, scope_sha256, ...carrySlots(given, group, divisor) };
}

function carryEvidence(streams) {
  return [...streams.values()]
    .sort((a, b) => compareId(a.rule_id, b.rule_id) || a.vat_rate_bps - b.vat_rate_bps)
    .map(s => ({
      rule_id: s.rule_id, vat_rate_bps: s.vat_rate_bps, scope_sha256: s.scope_sha256,
      vat_remainder: amountWire(s.vat[0]),
      income_remainders: s.income.map(amountWire),
      deduction_remainders: s.deductions.map(amountWire),
      tax_remainders: s.tax.map(amountWire),
      withholding_remainders: s.withholding.map(amountWire),
    }));
}

function calculateLines(order, helpers) {
  const carry = order.remainder_policy === 'carry_remainder';
  const inclusive = order.tax_mode === 'tax_inclusive';
  const groups = groupsFor(order.recipient_rules, carry);
  const streams = new Map();
  const provided = new Map(order.carry_remainders_in.map(record => [streamKey(record), record]));
  const pending = order.lines.map(line => {
    const group = groups.get(line.rule_id);
    const key = streamKey(line);
    const rate = BigInt(line.vat_rate_bps);
    const divisor = vatDivisor(order.tax_mode, line.vat_rate_bps);
    if (carry && !streams.has(key)) streams.set(key, openStream(order, line, group, provided.get(key), divisor, helpers));
    return { line, group, state: streams.get(key), rate, divisor };
  });
  ensure([...provided.keys()].every(key => streams.has(key)));
  const incoming = carryEvidence(streams);
  const lines = pending.map(({ line, group, state, rate, divisor }) => {
    const amount = BigInt(line.amount_minor);
    const vat = rounded(amount * rate, divisor, state?.vat, 0);
    const net = inclusive ? amount - vat : amount;
    ensure(net >= 0n);
    return { line_id: line.line_id, net, vat, group, state };
  });
  return { lines, incoming, streams };
}

function paymentsFor({ line_id, net, vat, group, state }, payoutByPayee) {
  const split = (value, name) => state
    ? balanced(weightsOf(group[name]), value, state[name])
    : largestParts(value, group[name]);
  const entitlement = split(net, 'income');
  const deducted = group.income.map((r, i) => rounded(entitlement[i] * BigInt(r.withholding_bps), BPS, state?.deductions, i));
  const withheld = totalOf(deducted);
  const vatParts = split(vat, 'tax');
  const withheldParts = split(withheld, 'withholding');
  const payments = entitlement.map((value, i) => value - deducted[i]);
  ensure(totalOf(payments) + withheld === net && totalOf(vatParts) === vat && totalOf(withheldParts) === withheld);
  const lineAllocations = [
    ...group.income.map((r, i) => [r, payments[i], deducted[i]]),
    ...group.tax.map((r, i) => [r, vatParts[i], 0n]),
    ...group.withholding.map((r, i) => [r, withheldParts[i], 0n]),
  ].map(([r, amount, deduction]) => {
    const { payee_id, role } = r;
    if (amount > 0n) {
      const key = payeeKey(r);
      const previous = payoutByPayee.get(key)?.amount ?? 0n;
      payoutByPayee.set(key, { payee_id, role, amount: previous + amount });
    }
    return { payee_id, role, amount_minor: amountWire(amount), withheld_minor: amountWire(deduction) };
  });
  return {
    line_id, gross_minor: amountWire(net + vat), net_minor: amountWire(net), vat_minor: amountWire(vat),
    withholding_minor: amountWire(withheld), allocations: lineAllocations.sort(comparePayee),
  };
}

function refundLegs(payouts, prior, refund) {
  const basis = [...payouts].sort(arithmeticOrder);
  const weights = basis.map(r => r.amount);
  const before = balanced(weights, prior);
  const after = balanced(weights, prior + refund);
  return basis.map(({ payee_id, role, amount }, i) => ({
    payee_id, role, original_minor: amountWire(amount), prior_reversed_minor: amountWire(before[i]),
    amount_minor: amountWire(after[i] - before[i]), remaining_minor: amountWire(amount - after[i]),
  })).sort(comparePayee);
}

export function replayCalculation(order, helpers) {
  const { lines, incoming, streams } = calculateLines(order, helpers);
  const net = totalOf(lines.map(line => line.net));
  const vat = totalOf(lines.map(line => line.vat));
  const gross = net + vat;
  const prior = BigInt(order.prior_refunds_minor ?? 0);
  const refund = BigInt(order.requested_refund_minor ?? 0);
  const over = prior + refund > gross;
  const finding_codes = screen(order, over);
  const verdict = finding_codes.some(code => code !== 'refund_exceeds_order') ? 'custodial_payee_blocked' :
    over ? 'refund_exceeds_order' : 'split_calculated';
  const receipt = {
    ...order,
    minor_unit_exponent: CURRENCY_EXPONENTS[order.currency],
    line_count: lines.length,
    carry_remainders_in: incoming,
    carry_remainders_out: [],
    gross_total_minor: amountWire(gross),
    net_total_minor: amountWire(net),
    vat_total_minor: amountWire(vat),
    withholding_total_minor: null,
    payees_total_minor: null,
    line_results: [],
    payout_legs: [],
    payout_count: 0,
    reversal_legs: [],
    reversal_count: 0,
    reversed_total_minor: null,
    finding_codes,
    verdict,
    payment_initiated: false,
    funds_custodied: false,
    honesty_boundary: HONESTY,
  };
  if (verdict !== 'split_calculated') return receipt;

  const payoutByPayee = new Map();
  const line_results = lines.map(line => paymentsFor(line, payoutByPayee));
  const payouts = [...payoutByPayee.values()].sort(comparePayee);
  const withholding = totalOf(line_results.map(line => BigInt(line.withholding_minor)));
  ensure(totalOf(payouts.map(r => r.amount)) === gross);
  const payout_legs = payouts.map(({ payee_id, role, amount }) => ({ payee_id, role, amount_minor: amountWire(amount) }));
  const wantsRefund = order.requested_refund_minor !== null;
  const reversal_legs = wantsRefund ? refundLegs(payouts, prior, refund) : [];
  return {
    ...receipt, line_results, payout_legs, reversal_legs,
    carry_remainders_out: carryEvidence(streams),
    withholding_total_minor: amountWire(withholding),
    payees_total_minor: amountWire(net - withholding),
    payout_count: payouts.length,
    reversal_count: reversal_legs.length,
    reversed_total_minor: wantsRefund ? amountWire(refund) : null,
  };
}
