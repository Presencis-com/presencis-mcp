import { SUPPORTED_CURRENCIES } from './obligation-netting-schema.mjs';

export const sample = {
  batch_id: 'batch-1',
  entity_id: 'entity-1',
  as_of: '2026-12-28',
  currency: 'USD',
  accounts: {
    receipt_accrual: '2110', purchase_price_variance: '5110', input_tax: '1350', freight: '5120',
    accounts_payable: '2100', purchase_credit_clearing: '5130', unapplied_cash: '1360',
    withholding_payable: '2120', fee_clearing: '5140', fx_variance: '5150', fx_bridge: '1370',
    cash_clearing: '1100',
  },
  tolerances: {
    quantity: { bps: 0, cap_minor: 0 }, unit_price: { bps: 0, cap_minor: 0 },
    tax: { bps: 0, cap_minor: 0 }, freight: { bps: 0, cap_minor: 0 },
  },
  purchase_orders: [{
    po_id: 'po-1', supplier_id: 'supplier-1',
    lines: [{ line_id: 'p-1', quantity: 2, unit_price_minor: 100, tax_bps: 1000, freight_per_unit_minor: 2 }],
  }],
  receipts: [{
    receipt_id: 'gr-1', supplier_id: 'supplier-1', po_id: 'po-1', received_on: '2026-12-20',
    lines: [{ line_id: 'r-1', po_line_id: 'p-1', accepted_quantity: 2 }],
  }],
  invoices: [{
    document_type: 'invoice', invoice_id: 'inv-1', supplier_id: 'supplier-1', number: 'I-1',
    issued_on: '2026-12-21', due_on: '2027-01-21', total_minor: 224,
    lines: [{
      line_id: 'i-1', po_id: 'po-1', po_line_id: 'p-1', quantity: 2, unit_price_minor: 100,
      tax_minor: 20, freight_minor: 4, fee_minor: 0,
    }],
  }],
  settlements: [],
};

export const caughtSample = structuredClone(sample);
caughtSample.batch_id = 'batch-2';
caughtSample.purchase_orders[0].lines[0].quantity = 8;
caughtSample.receipts[0].lines[0].accepted_quantity = 6;
caughtSample.invoices[0].total_minor = 1215;
Object.assign(caughtSample.invoices[0].lines[0], {
  quantity: 10, unit_price_minor: 110, tax_minor: 90, freight_minor: 20, fee_minor: 5,
});
caughtSample.invoices.push({
  document_type: 'credit_note', invoice_id: 'credit-1', supplier_id: 'supplier-1', number: 'C-1',
  issued_on: '2026-12-22', applies_to_invoice_id: 'inv-1', total_minor: 100,
  lines: [{ line_id: 'c-1', invoice_line_id: 'i-1', amount_minor: 100 }],
});
caughtSample.settlements.push({
  settlement_id: 'cash-1', external_ref: 'transfer-1', supplier_id: 'supplier-1', source: 'bank',
  settled_on: '2026-12-23', cash_currency: 'USD', cash_minor: 600, fx_numerator: 1, fx_denominator: 1,
  withholding_minor: 20, fee_minor: 10, fx_deduction_minor: 0, document_ids: ['inv-1'],
});

export const API = 'three_way_reconcile';
export const PATH = '/v1/finance/three-way-reconcile';
export const SCHEMA = 'presencis-three-way-reconcile-v1';
export const INVALID = 'invalid_three_way_reconcile_request';
export const MAX_EVIDENCE = 131_072;
export const MAX_RESPONSE = 917_504;
export const MAX_MINOR = 10_000_000_000_000;
export const MAX_WIRE = 3_000_000_000_000_000n;

export const HONESTY =
  'This reconciliation uses only the orders, receipts, invoices, credits, ' +
  'settlements, exchange rates, account codes and tolerances supplied. ' +
  'It does not establish delivery, supplier identity, tax liability or ' +
  'payment history outside those records. Recovery means a supplied ' +
  'credit applied to a measured excess charge. Payment instructions, ' +
  'dispute notices and journal entries are proposals. No payment is ' +
  'initiated, funds held, notice sent or journal posted.';
export const HELP = 'Reconcile orders, receipts, invoices, credits and settlements. Calculate payment instructions, disputes and balanced journals.';
export const ACCOUNT_ROLES = [
  'receipt_accrual', 'purchase_price_variance', 'input_tax', 'freight', 'accounts_payable',
  'purchase_credit_clearing', 'unapplied_cash', 'withholding_payable', 'fee_clearing',
  'fx_variance', 'fx_bridge', 'cash_clearing',
];
export const INVOICE_FINDINGS = [
  'duplicate_invoice', 'invoice_number_conflict', 'missing_po', 'price_variance',
  'quantity_overbilled', 'unreceived_goods', 'tax_variance', 'unauthorized_charge',
];
export const SETTLEMENT_FINDINGS = ['settlement_short_pay', 'settlement_over_pay', 'unmatched_settlement'];
export const FINDINGS = [...INVOICE_FINDINGS, ...SETTLEMENT_FINDINGS];
export const CREDIT_ORDER = [
  'price_variance', 'quantity_overbilled', 'tax_variance', 'unauthorized_charge', 'unreceived_goods', 'missing_po',
];
export const CASH_POOLS = ['withholding_minor', 'fee_minor', 'fx_deduction_minor', 'cash_minor'];
export const INVOICE_AMOUNTS = [
  'invoiced_total_minor', 'approved_before_credit_minor', 'initial_disputed_minor', 'credit_to_dispute_minor',
  'credit_to_approved_minor', 'credit_applied_minor', 'approved_payable_minor', 'disputed_minor', 'recovered_overbilling_minor',
];
export const APPLIED_AMOUNTS = [
  'cash_applied_minor', 'withholding_applied_minor', 'fee_applied_minor', 'fx_deduction_applied_minor', 'settlement_applied_minor',
];
export const EXECUTION_FLAGS = { payment_initiated: false, funds_custodied: false, notices_sent: false, journal_posted: false };
export { gradeHolds } from './split-settlement-schema.mjs';

export const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
export const ordered = (values, ...keys) => [...values].sort((a, b) => {
  for (const key of keys) {
    const result = compare(a[key], b[key]);
    if (result) return result;
  }
  return 0;
});
export const tuple = (...values) => JSON.stringify(values);
export const select = (value, keys) => Object.fromEntries(keys.map(key => [key, value[key]]));
export const keyed = (keys, value) => Object.fromEntries(keys.map(key => [key, value]));

export const integer = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
export const array = (items, minItems, maxItems) => ({ type: 'array', items, minItems, maxItems });
export const record = properties => ({ type: 'object', properties, required: Object.keys(properties), additionalProperties: false });
export const nullable = spec => ({ anyOf: [spec, { type: 'null' }] });
export const choice = values => ({ type: 'string', enum: values });
export const fixed = value => ({ const: value });
export const pattern = (pattern, minLength, maxLength = minLength) => ({ type: 'string', pattern, minLength, maxLength });
export const id = pattern('^[A-Za-z0-9][A-Za-z0-9._:-]{0,31}$', 1, 32);
export const numberRef = pattern('^[A-Z0-9][A-Z0-9._/-]{0,31}$', 1, 32);
export const date = { ...pattern('^(?!0000)[0-9]{4}-[0-9]{2}-[0-9]{2}$', 10), format: 'date' };
export const exactDate = value => {
  const ms = Date.parse(value + 'T00:00:00.000Z');
  return Number.isFinite(ms) && new Date(ms).toISOString().slice(0, 10) === value;
};
export const digest = pattern('^[a-f0-9]{64}$', 64);
export const currency = choice(SUPPORTED_CURRENCIES);
export const money = integer(0, MAX_MINOR);
export const positiveMoney = integer(1, MAX_MINOR);
export const quantity = integer(1, 1_000_000);
export const unit = integer(0, 1_000_000_000);
const bps = integer(0, 10_000);
const ratio = integer(1, 1_000_000_000);

export const matchesPattern = (value, spec) => typeof value === 'string' &&
  new RegExp(spec.pattern, 'u').exec(value)?.[0] === value;

const tolerance = record({ bps, cap_minor: money });
const purchase = record({
  po_id: id, supplier_id: id,
  lines: array(record({
    line_id: id, quantity, unit_price_minor: { ...unit, minimum: 1 }, tax_bps: bps, freight_per_unit_minor: unit,
  }), 1, 16),
});
const goodsReceipt = record({
  receipt_id: id, supplier_id: id, po_id: id, received_on: date,
  lines: array(record({ line_id: id, po_line_id: id, accepted_quantity: quantity }), 1, 16),
});
const documentFields = { invoice_id: id, supplier_id: id, number: numberRef, issued_on: date, total_minor: positiveMoney };
const invoice = record({
  document_type: fixed('invoice'), ...documentFields, due_on: date,
  lines: array({
    ...record({
      line_id: id, po_id: nullable(id), po_line_id: nullable(id), quantity, unit_price_minor: unit,
      tax_minor: money, freight_minor: money, fee_minor: money,
    }),
    oneOf: [
      { properties: { po_id: { type: 'null' }, po_line_id: { type: 'null' } } },
      { properties: { po_id: id, po_line_id: id } },
    ],
  }, 1, 16),
});
const credit = record({
  document_type: fixed('credit_note'), ...documentFields, applies_to_invoice_id: id,
  lines: array(record({ line_id: id, invoice_line_id: id, amount_minor: positiveMoney }), 1, 16),
});
const settlement = record({
  settlement_id: id, external_ref: id, supplier_id: id, source: choice(['bank', 'psp']),
  settled_on: date, cash_currency: currency, cash_minor: positiveMoney, fx_numerator: ratio, fx_denominator: ratio,
  withholding_minor: money, fee_minor: money, fx_deduction_minor: money,
  document_ids: { ...array(id, 0, 8), uniqueItems: true },
});
export const input = {
  ...record({
    batch_id: id, entity_id: id, as_of: date, currency, accounts: record(keyed(ACCOUNT_ROLES, id)),
    tolerances: record(keyed(['quantity', 'unit_price', 'tax', 'freight'], tolerance)),
    purchase_orders: array(purchase, 0, 24), receipts: array(goodsReceipt, 0, 48),
    invoices: array({ oneOf: [invoice, credit] }, 1, 32), settlements: array(settlement, 0, 32),
  }),
  description: 'Use one accounting currency. For foreign cash, supply a reduced ratio of accounting minor units per cash minor unit.',
  examples: [sample, caughtSample],
};
export const evidenceFrom = body => select(body, input.required);

export const PARSE = { exactNumbers: true, exactIntCode: INVALID, responseExactNumbers: true };
export const documentSchema = input;

const derived = integer(0, Number(MAX_WIRE));
const derivedQty = integer(0, 96_000_000);
const zero = fixed(0);
const zeros = keys => keyed(keys, zero);
const nil = { type: 'null' };
const positive = { ...derived, minimum: 1 };
const codes = (values, minimum = 0) => ({ ...array(choice(values), minimum, values.length), uniqueItems: true });
const variant = (properties, alternatives) => ({ ...record(properties), oneOf: alternatives.map(properties => ({ properties })) });
const invoiceSettlementAmounts = [...APPLIED_AMOUNTS, 'outstanding_minor', 'unapplied_cash_minor',
  ...SETTLEMENT_FINDINGS.slice(0, 2).map(code => code + '_minor')];
const allocation = record({
  invoice_id: id, cash_minor: derived, withholding_minor: derived, fee_minor: derived, fx_deduction_minor: derived,
  applied_minor: derived,
});
const lineResult = record({
  invoice_id: id, line_id: id, po_id: nullable(id), po_line_id: nullable(id),
  match_status: choice(['matched', 'charge_only', 'missing_po', 'duplicate', 'number_conflict']),
  quantity, matched_quantity: derivedQty, unreceived_quantity: derivedQty, quantity_over: derivedQty,
  ordered_quantity: nullable(quantity), authorized_quantity: nullable(derivedQty),
  unit_price_minor: unit, po_unit_price_minor: nullable(unit), authorized_unit_price_minor: nullable(derived),
  invoiced_tax_minor: money, invoiced_freight_minor: money, invoiced_fee_minor: money,
  tax_limit_minor: derived, freight_limit_minor: derived,
  receipt_matches: array(record({ receipt_id: id, receipt_line_id: id, quantity }), 0, 96),
  ...keyed([...INVOICE_AMOUNTS, 'approved_goods_minor', 'approved_tax_minor', 'approved_freight_minor'], derived),
  issues: array(record({ code: choice(INVOICE_FINDINGS), initial_minor: derived, credited_minor: derived, disputed_minor: derived }), 0, 5),
});
const invoiceResult = {
  invoice_id: id, supplier_id: id, number: numberRef, finding_codes: codes(FINDINGS),
  ...keyed([...INVOICE_AMOUNTS, ...invoiceSettlementAmounts], derived),
};
const excluded = zeros([
  'approved_before_credit_minor', 'credit_to_dispute_minor', 'credit_to_approved_minor',
  'credit_applied_minor', 'approved_payable_minor', 'recovered_overbilling_minor', ...invoiceSettlementAmounts,
]);
const settlementResult = {
  settlement_id: id, supplier_id: id, finding_codes: codes(SETTLEMENT_FINDINGS),
  cash_currency: currency, cash_minor: positiveMoney, book_cash_minor: derived,
  rounding_residual_numerator: integer(-500_000_000, 500_000_000), allocations: array(allocation, 0, 8),
  ...keyed(['settlement_applied_minor', ...SETTLEMENT_FINDINGS.map(code => code + '_minor'),
    ...CASH_POOLS.map(key => 'unapplied_' + key)], derived),
  excess_invoice_id: nullable(id),
};
const payment = {
  instruction_id: digest, supplier_id: id, invoice_id: id, currency, release_on: date, reason_codes: codes(FINDINGS),
  ...keyed(['approved_payable_minor', 'settlement_applied_minor', 'release_minor', 'held_approved_minor', 'disputed_minor'], derived),
};
const journalLine = { account: id, invoice_id: nullable(id) };
const baselineCashTotals = ['book_cash_minor', ...APPLIED_AMOUNTS, ...SETTLEMENT_FINDINGS.map(code => code + '_minor'),
  'unapplied_cash_minor', 'unassigned_cash_minor', 'unapplied_deductions_minor'];

export const receiptProperties = {
  ...input.properties,
  minor_unit_exponent: integer(0, 3), verdict: choice(['reconciled', 'exceptions_found']), finding_codes: codes(FINDINGS),
  invoice_count: integer(1, 32), credit_note_count: integer(0, 31), invoice_line_count: integer(1, 64),
  settlement_count: integer(0, 32), line_results: array(lineResult, 1, 64),
  invoice_results: array(variant({
    ...invoiceResult, status: {}, duplicate_of: {},
  }, [
    { status: fixed('canonical'), duplicate_of: nil },
    { ...excluded, status: fixed('duplicate'), duplicate_of: id, finding_codes: fixed(['duplicate_invoice']) },
    { ...excluded, status: fixed('number_conflict'), duplicate_of: nil, finding_codes: fixed(['invoice_number_conflict']) },
  ]), 1, 32),
  credit_applications: array(record({
    credit_note_id: id, credit_line_id: id, invoice_id: id, invoice_line_id: id, amount_minor: positiveMoney,
    ...keyed(['credit_to_dispute_minor', 'credit_to_approved_minor', 'recovered_overbilling_minor'], derived),
  }), 0, 63),
  settlement_results: array(variant({ ...settlementResult, status: {} }, [
    { status: fixed('allocated'), unmatched_settlement_minor: zero },
    { status: fixed('unmatched'), allocations: array(allocation, 0, 0), excess_invoice_id: nil,
      ...zeros(['settlement_applied_minor', 'settlement_short_pay_minor', 'settlement_over_pay_minor']),
      finding_codes: fixed(['unmatched_settlement']) },
  ]), 0, 32),
  totals: record(keyed([
    ...INVOICE_AMOUNTS, ...baselineCashTotals, 'outstanding_minor', 'release_minor', 'held_approved_minor',
  ], derived)),
  payment_instructions: array(variant({
    ...payment, action: {},
  }, [
    { action: fixed('approve'), ...zeros(['disputed_minor', 'held_approved_minor']) },
    { action: fixed('partial_approve_dispute_delta'), approved_payable_minor: positive, disputed_minor: positive,
      held_approved_minor: zero },
    { action: fixed('hold_dispute'), release_minor: zero },
    { action: fixed('reject_duplicate'), ...zeros(['release_minor', 'approved_payable_minor', 'settlement_applied_minor', 'held_approved_minor']) },
  ]), 1, 32),
  dispute_notices: array(record({
    notice_id: digest, entity_id: id, supplier_id: id, invoice_id: id, invoice_number: numberRef,
    line_id: id, currency, as_of: date, disputed_minor: derived, reason_codes: codes(INVOICE_FINDINGS, 1), calculation: lineResult,
  }), 0, 64),
  journal_entries: array(record({
    entry_id: digest, source_type: choice(['invoice', 'credit_note', 'settlement', 'settlement_fx']),
    source_id: id, supplier_id: id, posting_date: date, currency,
    lines: array(variant({ ...journalLine, debit_minor: derived, credit_minor: derived }, [
      { debit_minor: positive, credit_minor: zero },
      { debit_minor: zero, credit_minor: positive },
    ]), 2, 13),
    debit_total_minor: derived, credit_total_minor: derived,
  }), 0, 96),
  journal_totals: array(record({ currency, debit_minor: derived, credit_minor: derived }), 0, 33),
  ...Object.fromEntries(Object.entries(EXECUTION_FLAGS).map(([key, value]) => [key, fixed(value)])),
  honesty_boundary: fixed(HONESTY),
};
