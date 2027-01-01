import { CREDIT_ORDER, INVOICE_AMOUNTS, INVOICE_FINDINGS, ordered, tuple } from './three-way-reconcile-schema.mjs';
import { face, halfEven, least, sum } from './three-way-reconcile-input.mjs';

const tolerance = (base, { bps, cap_minor }) => least(base * BigInt(bps) / 10_000n, BigInt(cap_minor));
const inclusive = (base, rule) => base + tolerance(base, rule);
const nonnegative = value => value > 0n ? value : 0n;

function consumeIntervals(purchase, start, end) {
  const matches = [];
  let index = purchase.cursor;
  while (start < end) {
    const interval = purchase.intervals[index];
    const stop = least(end, interval.end);
    matches.push({ receipt_id: interval.receipt_id, receipt_line_id: interval.receipt_line_id, quantity: stop - start });
    start = stop;
    if (start === interval.end) index++;
  }
  purchase.cursor = index;
  return matches;
}

function pricedLine(candidate, source, price, tolerances) {
  const maxPrice = inclusive(BigInt(source.unit_price_minor), tolerances.unit_price);
  const orderedQty = BigInt(source.quantity);
  const maxQty = orderedQty + least(orderedQty * BigInt(tolerances.quantity.bps) / 10_000n,
    BigInt(tolerances.quantity.cap_minor) / maxPrice);
  const start = source.used;
  const requested = price === 0n ? 0n : BigInt(candidate.quantity);
  const orderEnd = least(start + requested, maxQty);
  const end = least(orderEnd, source.delivered);
  const matched = end - start, late = orderEnd - end, excess = requested - (orderEnd - start);
  const goods = matched * least(price, maxPrice);
  const cumulativeTax = taxable => inclusive(halfEven(taxable * BigInt(source.tax_bps), 10_000n), tolerances.tax);
  const cumulativeFreight = qty => inclusive(qty * BigInt(source.freight_per_unit_minor), tolerances.freight);
  const taxLimit = cumulativeTax(source.taxable + goods) - cumulativeTax(source.taxable);
  const freightLimit = cumulativeFreight(end) - cumulativeFreight(start);
  const tax = least(taxLimit, BigInt(candidate.tax_minor)), freight = least(freightLimit, BigInt(candidate.freight_minor));
  const matches = consumeIntervals(source, start, end);
  source.taxable += goods;
  source.used = end;
  return {
    match_status: price === 0n ? 'charge_only' : 'matched',
    ordered_quantity: orderedQty, authorized_quantity: maxQty,
    po_unit_price_minor: source.unit_price_minor, authorized_unit_price_minor: maxPrice,
    matched_quantity: matched, unreceived_quantity: late, quantity_over: excess,
    receipt_matches: matches, tax_limit_minor: taxLimit, freight_limit_minor: freightLimit,
    approved_goods_minor: goods, approved_tax_minor: tax, approved_freight_minor: freight,
    approved_before_credit_minor: goods + tax + freight,
    disputes: new Map([
      ['price_variance', matched * nonnegative(price - maxPrice)], ['quantity_overbilled', excess * price],
      ['unreceived_goods', late * price], ['tax_variance', BigInt(candidate.tax_minor) - tax],
      ['unauthorized_charge', BigInt(candidate.freight_minor) + BigInt(candidate.fee_minor) - freight],
    ]),
  };
}

function excludedLine(status, total) {
  const reason = { duplicate: 'duplicate_invoice', number_conflict: 'invoice_number_conflict', missing_po: 'missing_po' };
  return {
    match_status: status, ordered_quantity: null, authorized_quantity: null,
    po_unit_price_minor: null, authorized_unit_price_minor: null,
    matched_quantity: 0n, unreceived_quantity: 0n, quantity_over: 0n, receipt_matches: [],
    tax_limit_minor: 0n, freight_limit_minor: 0n,
    approved_goods_minor: 0n, approved_tax_minor: 0n, approved_freight_minor: 0n, approved_before_credit_minor: 0n,
    disputes: new Map([[reason[status], total]]),
  };
}

function applyNotes(credits, byLine) {
  const applications = [];
  const byReason = new Map(), toPayable = new Map();
  for (const note of credits) for (const credit of ordered(note.lines, 'line_id')) {
    const key = tuple(note.applies_to_invoice_id, credit.invoice_line_id);
    const line = byLine.get(key);
    let available = BigInt(credit.amount_minor);
    let recovered = 0n;
    for (const [i, reason] of CREDIT_ORDER.entries()) {
      const bucket = tuple(key, reason);
      const already = byReason.get(bucket) ?? 0n;
      const applied = least(available, (line.disputes.get(reason) ?? 0n) - already);
      available -= applied;
      byReason.set(bucket, already + applied);
      if (i < 4) recovered += applied;
    }
    toPayable.set(key, (toPayable.get(key) ?? 0n) + available);
    applications.push({
      credit_note_id: note.invoice_id, credit_line_id: credit.line_id, invoice_id: note.applies_to_invoice_id,
      invoice_line_id: credit.invoice_line_id, amount_minor: credit.amount_minor,
      credit_to_dispute_minor: BigInt(credit.amount_minor) - available, credit_to_approved_minor: available,
      recovered_overbilling_minor: recovered,
    });
  }
  return { applications, byReason, toPayable };
}

function settleLine(key, line, byReason, toPayable) {
  const { disputes, ...data } = line;
  const issues = INVOICE_FINDINGS.filter(code => (disputes.get(code) ?? 0n) > 0n).map(code => {
    const initial = disputes.get(code), credited = byReason.get(tuple(key, code)) ?? 0n;
    return { code, initial_minor: initial, credited_minor: credited, disputed_minor: initial - credited };
  });
  const disputeCredit = sum(issues.map(issue => issue.credited_minor));
  const approvedCredit = toPayable.get(key) ?? 0n;
  return {
    ...data, issues, initial_disputed_minor: sum(issues.map(issue => issue.initial_minor)),
    credit_to_dispute_minor: disputeCredit, credit_to_approved_minor: approvedCredit,
    credit_applied_minor: disputeCredit + approvedCredit, approved_payable_minor: data.approved_before_credit_minor - approvedCredit,
    disputed_minor: sum(issues.map(issue => issue.disputed_minor)),
    recovered_overbilling_minor: sum(issues.filter(issue => CREDIT_ORDER.slice(0, 4).includes(issue.code)).map(issue => issue.credited_minor)),
  };
}

export function reconstructMatches({ invoices, statuses, credits, lines, doc }) {
  const byLine = new Map();
  for (const state of lines.values()) Object.assign(state, { used: 0n, taxable: 0n, cursor: 0 });
  for (const invoice of invoices) for (const line of ordered(invoice.lines, 'line_id')) {
    const purchase = lines.get(tuple(line.po_id, line.po_line_id));
    const { status } = statuses.get(invoice.invoice_id);
    const total = face(line);
    const match = status !== 'canonical' ? excludedLine(status, total)
      : purchase?.supplier === invoice.supplier_id ? pricedLine(line, purchase, BigInt(line.unit_price_minor), doc.tolerances)
        : excludedLine('missing_po', total);
    byLine.set(tuple(invoice.invoice_id, line.line_id), {
      invoice_id: invoice.invoice_id, line_id: line.line_id, po_id: line.po_id, po_line_id: line.po_line_id,
      quantity: line.quantity, unit_price_minor: line.unit_price_minor, invoiced_total_minor: total,
      invoiced_tax_minor: line.tax_minor, invoiced_freight_minor: line.freight_minor, invoiced_fee_minor: line.fee_minor, ...match,
    });
  }
  const { applications, byReason, toPayable } = applyNotes(credits, byLine);
  const lineResults = [...byLine].map(([key, line]) => settleLine(key, line, byReason, toPayable));
  const grouped = new Map(invoices.map(invoice => [invoice.invoice_id, []]));
  for (const line of lineResults) grouped.get(line.invoice_id).push(line);
  const invoiceResults = invoices.map(invoice => {
    const group = grouped.get(invoice.invoice_id);
    const findings = new Set(group.flatMap(row => row.issues.map(issue => issue.code)));
    return {
      invoice_id: invoice.invoice_id, supplier_id: invoice.supplier_id, number: invoice.number,
      ...statuses.get(invoice.invoice_id), finding_codes: INVOICE_FINDINGS.filter(code => findings.has(code)),
      ...Object.fromEntries(INVOICE_AMOUNTS.map(field => [field, sum(group.map(row => row[field]))])),
    };
  });
  return { lineResults, invoiceResults, applications };
}
