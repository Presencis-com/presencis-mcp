import { CURRENCY_EXPONENTS } from './obligation-netting-schema.mjs';
import { API, EXECUTION_FLAGS, FINDINGS, HONESTY, MAX_WIRE, ordered, receiptProperties } from './three-way-reconcile-schema.mjs';
import { readEvidence, sum } from './three-way-reconcile-input.mjs';
import { reconstructMatches } from './three-way-reconcile-match.mjs';
import { reconstructCash } from './three-way-reconcile-cash.mjs';
import { reconstructJournals } from './three-way-reconcile-journal.mjs';

function wire(value) {
  if (typeof value === 'bigint') {
    if (value > MAX_WIRE || value < -MAX_WIRE) throw Error('Unrepresentable reconciliation result');
    return Number(value);
  }
  if (Array.isArray(value)) return value.map(wire);
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, wire(item)]));
  }
  return value;
}

function actions(prepared, matches, cash, hash) {
  const { doc, documents } = prepared;
  const instructions = cash.results.map(row => {
    const invoice = documents.get(row.invoice_id);
    const codes = cash.holds.get(row.supplier_id) ?? new Set();
    const action = row.status === 'duplicate' ? 'reject_duplicate'
      : row.status === 'number_conflict' || codes.size > 0 || row.disputed_minor > 0n && row.approved_payable_minor === 0n
        ? 'hold_dispute' : row.disputed_minor > 0n ? 'partial_approve_dispute_delta' : 'approve';
    const release = ['hold_dispute', 'reject_duplicate'].includes(action) ? 0n : row.outstanding_minor;
    return {
      instruction_id: hash([API, 'payment', doc.entity_id, doc.batch_id, row.invoice_id]),
      supplier_id: row.supplier_id, invoice_id: row.invoice_id, currency: doc.currency,
      release_on: [doc.as_of, invoice.due_on].sort().at(-1), action,
      approved_payable_minor: row.approved_payable_minor, settlement_applied_minor: row.settlement_applied_minor,
      release_minor: release, held_approved_minor: row.outstanding_minor - release, disputed_minor: row.disputed_minor,
      reason_codes: FINDINGS.filter(code => row.finding_codes.includes(code) || codes.has(code)),
    };
  });
  const notices = matches.lineResults.filter(line => line.disputed_minor > 0n).map(calculation => {
    const { invoice_id, line_id, disputed_minor, issues } = calculation;
    const invoice = documents.get(invoice_id);
    return {
      notice_id: hash([API, 'dispute', doc.entity_id, doc.batch_id, invoice_id, line_id]), entity_id: doc.entity_id,
      supplier_id: invoice.supplier_id, invoice_id, invoice_number: invoice.number, line_id,
      currency: doc.currency, as_of: doc.as_of, disputed_minor, calculation,
      reason_codes: issues.flatMap(issue => issue.disputed_minor > 0n ? [issue.code] : []),
    };
  });
  return {
    payment_instructions: ordered(instructions, 'release_on', 'supplier_id', 'invoice_id'),
    dispute_notices: ordered(notices, 'supplier_id', 'invoice_id', 'line_id'),
  };
}

function reconstructTotals(cash, instructions) {
  const fromCash = ['book_cash_minor', 'unmatched_settlement_minor', 'unapplied_cash_minor'];
  const fromPayments = ['release_minor', 'held_approved_minor'];
  const totals = {};
  for (const key of Object.keys(receiptProperties.totals.properties)) {
    if (key === 'unassigned_cash_minor') totals[key] = cash.unassigned;
    else if (key === 'unapplied_deductions_minor') totals[key] = sum(cash.settlements.map(row =>
      row.unapplied_withholding_minor + row.unapplied_fee_minor + row.unapplied_fx_deduction_minor));
    else {
      const source = fromCash.includes(key) ? cash.settlements : fromPayments.includes(key) ? instructions : cash.results;
      totals[key] = sum(source.map(row => row[key]));
    }
  }
  return totals;
}

export function replayRequest(doc, { canonicalize, sha256Hex }) {
  const prepared = readEvidence(doc, canonicalize);
  const match = reconstructMatches(prepared);
  const cash = reconstructCash(prepared, match.invoiceResults);
  const hash = value => sha256Hex(canonicalize(value));
  const action = actions(prepared, match, cash, hash);
  const journal = reconstructJournals(prepared, match, cash, hash);
  const findings = new Set([...cash.results, ...cash.settlements].flatMap(row => row.finding_codes));
  return {
    ...doc,
    ...wire({
      minor_unit_exponent: CURRENCY_EXPONENTS[doc.currency],
      verdict: findings.size ? 'exceptions_found' : 'reconciled',
      finding_codes: FINDINGS.filter(code => findings.has(code)),
      invoice_count: cash.results.length, credit_note_count: prepared.credits.length, invoice_line_count: match.lineResults.length,
      settlement_count: cash.settlements.length,
      line_results: match.lineResults, invoice_results: cash.results, credit_applications: match.applications,
      settlement_results: cash.settlements, totals: reconstructTotals(cash, action.payment_instructions),
      ...action, ...journal, ...EXECUTION_FLAGS, honesty_boundary: HONESTY,
    }),
  };
}
