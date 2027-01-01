import { ACCOUNT_ROLES, API, ordered, tuple } from './three-way-reconcile-schema.mjs';
import { sum } from './three-way-reconcile-input.mjs';

const TYPES = ['invoice', 'credit_note', 'settlement', 'settlement_fx'];

export function reconstructJournals({ doc, documents, settlements }, matches, cash, hash) {
  const postings = new Map();
  function post(type, source, role, invoice, change, currency = doc.currency) {
    if (!change) return;
    const id = source.invoice_id ?? source.settlement_id;
    const entryKey = tuple(type, id, currency);
    const entry = postings.get(entryKey) ?? {
      key: [API, 'journal', doc.entity_id, doc.batch_id, type, id, currency],
      source_type: type, source_id: id, supplier_id: source.supplier_id,
      posting_date: source.issued_on ?? source.settled_on, currency, postings: new Map(),
    };
    const lineKey = tuple(role, invoice);
    const previous = entry.postings.get(lineKey);
    entry.postings.set(lineKey, { role, invoice_id: invoice, net: (previous?.net ?? 0n) + change });
    postings.set(entryKey, entry);
  }

  for (const row of matches.lineResults) {
    if (row.approved_before_credit_minor === 0n) continue;
    const id = row.invoice_id, source = documents.get(id);
    const accrual = row.matched_quantity * BigInt(row.po_unit_price_minor);
    post('invoice', source, 'receipt_accrual', id, accrual);
    post('invoice', source, 'purchase_price_variance', id, row.approved_goods_minor - accrual);
    post('invoice', source, 'input_tax', id, row.approved_tax_minor);
    post('invoice', source, 'freight', id, row.approved_freight_minor);
    post('invoice', source, 'accounts_payable', id, -row.approved_before_credit_minor);
  }
  for (const application of matches.applications) {
    const note = documents.get(application.credit_note_id);
    post('credit_note', note, 'accounts_payable', application.invoice_id, application.credit_to_approved_minor);
    post('credit_note', note, 'purchase_credit_clearing', application.invoice_id, -application.credit_to_approved_minor);
  }
  for (const [i, row] of cash.settlements.entries()) {
    const source = settlements[i].settlement, foreign = source.cash_currency !== doc.currency;
    for (const line of row.allocations) {
      post('settlement', source, 'accounts_payable', line.invoice_id, line.applied_minor);
      post('settlement', source, 'withholding_payable', null, -line.withholding_minor);
      post('settlement', source, 'fee_clearing', null, -line.fee_minor);
      post('settlement', source, 'fx_variance', null, -line.fx_deduction_minor);
    }
    post('settlement', source, 'unapplied_cash', null, row.unapplied_cash_minor);
    post('settlement', source, foreign ? 'fx_bridge' : 'cash_clearing', null, -row.book_cash_minor);
    if (foreign) {
      post('settlement_fx', source, 'fx_bridge', null, BigInt(source.cash_minor), source.cash_currency);
      post('settlement_fx', source, 'cash_clearing', null, -BigInt(source.cash_minor), source.cash_currency);
    }
  }

  const journal_entries = TYPES.flatMap(type => ordered([...postings.values()].filter(row => row.source_type === type),
    'posting_date', 'source_id').map(({ postings, key, ...row }) => {
    const orderedLines = ordered([...postings.values()].map(line => ({ ...line, rank: ACCOUNT_ROLES.indexOf(line.role) })),
      'rank', 'invoice_id');
    const lines = orderedLines.filter(line => line.net !== 0n).map(line => ({
      account: doc.accounts[line.role], invoice_id: line.invoice_id,
      debit_minor: line.net > 0n ? line.net : 0n, credit_minor: line.net < 0n ? -line.net : 0n,
    }));
    return {
      ...row, entry_id: hash(key), lines,
      debit_total_minor: sum(lines.map(line => line.debit_minor)), credit_total_minor: sum(lines.map(line => line.credit_minor)),
    };
  }));
  const balances = new Map();
  for (const row of journal_entries) {
    const currency = row.currency;
    const balance = balances.get(currency) ?? { currency, debit_minor: 0n, credit_minor: 0n };
    balance.debit_minor += row.debit_total_minor;
    balance.credit_minor += row.credit_total_minor;
    balances.set(currency, balance);
  }
  if (journal_entries.length > 96 || journal_entries.reduce((n, row) => n + row.lines.length, 0) > 512 ||
      journal_entries.some(row => row.lines.length < 2 || row.lines.length > 13 || row.debit_total_minor !== row.credit_total_minor) ||
      [...balances.values()].some(row => row.debit_minor !== row.credit_minor)) throw Error('Invalid journal reconstruction');
  return { journal_entries, journal_totals: ordered(balances.values(), 'currency') };
}
