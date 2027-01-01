import { isObject, boundedInteger } from './obligation-netting-schema.mjs';
import {
  CASH_POOLS, compare, documentSchema, exactDate, matchesPattern, MAX_EVIDENCE, MAX_MINOR, ordered, tuple,
} from './three-way-reconcile-schema.mjs';

export const sum = values => values.reduce((total, value) => total + value, 0n);
export const least = (left, right) => left < right ? left : right;

export function halfEven(numerator, denominator) {
  const whole = numerator / denominator;
  const twice = 2n * (numerator % denominator);
  return twice > denominator || twice === denominator && whole % 2n === 1n ? whole + 1n : whole;
}

export function conforms(value, spec) {
  if (Object.hasOwn(spec, 'const') && JSON.stringify(value) !== JSON.stringify(spec.const)) return false;
  if (spec.enum && !spec.enum.includes(value)) return false;
  if (spec.anyOf && !spec.anyOf.some(member => conforms(value, member))) return false;
  if (spec.oneOf && spec.oneOf.filter(member => conforms(value, member)).length !== 1) return false;
  if (spec.allOf && !spec.allOf.every(member => conforms(value, member))) return false;
  if (spec.properties || spec.type === 'object') {
    if (!isObject(value)) return false;
    if (spec.required?.some(key => !Object.hasOwn(value, key))) return false;
    if (spec.additionalProperties === false && Object.keys(value).some(key => !Object.hasOwn(spec.properties, key))) return false;
    return Object.entries(spec.properties).every(([key, member]) =>
      !Object.hasOwn(value, key) || conforms(value[key], member));
  }
  switch (spec.type) {
    case 'integer': return boundedInteger(value, spec.minimum ?? Number.MIN_SAFE_INTEGER, spec.maximum ?? Number.MAX_SAFE_INTEGER);
    case 'null': return value === null;
    case 'boolean': return typeof value === 'boolean';
    case 'string': return typeof value === 'string' && (!spec.pattern || matchesPattern(value, spec)) &&
      (spec.format !== 'date' || exactDate(value));
    case 'array':
      if (!Array.isArray(value) || value.length < spec.minItems || value.length > spec.maxItems ||
          spec.uniqueItems && new Set(value).size !== value.length) return false;
      return Array.from(value, (item, i) => Object.hasOwn(value, i) && conforms(item, spec.items)).every(Boolean);
    default: return true;
  }
}

function requireValid(ok) {
  if (!ok) throw Error('Invalid reconciliation evidence');
}

function distinct(rows, key) {
  const byKey = new Map(rows.map(row => [key(row), row]));
  requireValid(byKey.size === rows.length);
  return byKey;
}

function linesBounded(rows, limit) {
  for (const row of rows) distinct(row.lines, line => line.line_id);
  requireValid(rows.reduce((n, row) => n + row.lines.length, 0) <= limit);
}

export const face = line => sum([
  BigInt(line.quantity) * BigInt(line.unit_price_minor), BigInt(line.tax_minor), BigInt(line.freight_minor), BigInt(line.fee_minor),
]);

function classify(invoices, canonicalize) {
  const groups = new Map();
  for (const invoice of invoices) {
    const key = tuple(invoice.supplier_id, invoice.number);
    const representation = canonicalize([invoice.total_minor, invoice.lines.map(({ line_id, ...terms }) =>
      canonicalize(terms)).sort()]);
    const group = groups.get(key) ?? { first: invoice.invoice_id, representation, conflict: false };
    if (group.representation !== representation) group.conflict = true;
    groups.set(key, group);
  }
  return new Map(invoices.map(({ invoice_id, supplier_id, number }) => {
    const group = groups.get(tuple(supplier_id, number));
    return [invoice_id, group.conflict ? { status: 'number_conflict', duplicate_of: null }
      : group.first === invoice_id ? { status: 'canonical', duplicate_of: null }
        : { status: 'duplicate', duplicate_of: group.first }];
  }));
}

function purchaseState(doc) {
  const orders = distinct(doc.purchase_orders, row => row.po_id);
  const lines = new Map();
  for (const order of orders.values()) for (const line of order.lines) {
    const key = tuple(order.po_id, line.line_id);
    requireValid(BigInt(line.quantity) * (BigInt(line.unit_price_minor) + BigInt(line.freight_per_unit_minor)) <= BigInt(MAX_MINOR));
    lines.set(key, { ...line, supplier: order.supplier_id, intervals: [], delivered: 0n });
  }
  distinct(doc.receipts, row => row.receipt_id);
  const deliveries = doc.receipts.flatMap(row => row.lines.map(line => ({
    ...line, receipt_id: row.receipt_id, delivered_on: row.received_on, order: row.po_id, supplier: row.supplier_id,
  })));
  for (const receipt of doc.receipts) distinct(receipt.lines, line => line.po_line_id);
  for (const row of ordered(deliveries, 'delivered_on', 'receipt_id', 'line_id')) {
    const line = lines.get(tuple(row.order, row.po_line_id));
    requireValid(line && line.supplier === row.supplier && row.delivered_on <= doc.as_of);
    const start = line.delivered, end = start + BigInt(row.accepted_quantity);
    line.intervals.push({ start, end, receipt_id: row.receipt_id, receipt_line_id: row.line_id });
    line.delivered = end;
  }
  return lines;
}

function checkCredits(credits, documents, status) {
  distinct(credits, row => tuple(row.supplier_id, row.number));
  const used = new Map();
  for (const credit of credits) {
    const positive = documents.get(credit.applies_to_invoice_id);
    requireValid(status.get(positive?.invoice_id)?.status === 'canonical' &&
      positive.supplier_id === credit.supplier_id && positive.issued_on <= credit.issued_on);
    requireValid(sum(credit.lines.map(line => BigInt(line.amount_minor))) === BigInt(credit.total_minor));
    distinct(credit.lines, row => row.invoice_line_id);
    const capacity = new Map(positive.lines.map(line => [line.line_id, face(line)]));
    for (const line of credit.lines) {
      const key = tuple(positive.invoice_id, line.invoice_line_id);
      const value = (used.get(key) ?? 0n) + BigInt(line.amount_minor);
      requireValid(capacity.has(line.invoice_line_id) && value <= capacity.get(line.invoice_line_id));
      used.set(key, value);
    }
  }
}

function exchange(settlement, doc) {
  const rate = BigInt(settlement.fx_numerator), divisor = BigInt(settlement.fx_denominator);
  if (settlement.cash_currency === doc.currency) {
    requireValid(rate === 1n && divisor === 1n && settlement.fx_deduction_minor === 0);
  } else {
    let larger = rate, remainder = divisor;
    while (remainder !== 0n) {
      const next = larger % remainder;
      larger = remainder;
      remainder = next;
    }
    requireValid(larger === 1n);
  }
  const product = BigInt(settlement.cash_minor) * rate;
  const cash = halfEven(product, divisor);
  const gross = CASH_POOLS.filter(key => key !== 'cash_minor').reduce((book, key) => book + BigInt(settlement[key]), cash);
  requireValid(cash >= 1n && gross <= BigInt(MAX_MINOR));
  return { settlement, cash, residual: product - cash * divisor };
}

export function readEvidence(doc, canonicalize) {
  requireValid(conforms(doc, documentSchema) && new TextEncoder().encode(JSON.stringify(doc)).length <= MAX_EVIDENCE);
  const accountCodes = Object.values(doc.accounts);
  requireValid(new Set(accountCodes).size === accountCodes.length);
  linesBounded(doc.purchase_orders, 64);
  linesBounded(doc.receipts, 96);
  linesBounded(doc.invoices, 64);
  const documents = distinct(doc.invoices, row => row.invoice_id);
  const timeline = ordered(doc.invoices, 'issued_on', 'invoice_id');
  const invoices = timeline.filter(row => row.document_type === 'invoice');
  const credits = timeline.filter(row => row.document_type === 'credit_note');
  requireValid(invoices.length > 0 && timeline.every(row => compare(row.issued_on, doc.as_of) <= 0));
  for (const invoice of invoices) {
    const amounts = invoice.lines.map(face);
    requireValid(invoice.issued_on <= invoice.due_on && amounts.every(amount => amount > 0n) &&
      sum(amounts) === BigInt(invoice.total_minor));
  }
  const statuses = classify(invoices, canonicalize);
  checkCredits(credits, documents, statuses);

  distinct(doc.settlements, row => row.settlement_id);
  distinct(doc.settlements, row => tuple(row.source, row.external_ref));
  requireValid(doc.settlements.every(row => row.settled_on <= doc.as_of) &&
    doc.settlements.reduce((n, row) => n + row.document_ids.length, 0) <= 128);
  const settlements = ordered(doc.settlements, 'settled_on', 'settlement_id').map(row => exchange(row, doc));
  return { doc, documents, invoices, credits, statuses, lines: purchaseState(doc), settlements };
}
