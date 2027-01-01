import { CASH_POOLS, FINDINGS, ordered } from './three-way-reconcile-schema.mjs';
import { least, sum } from './three-way-reconcile-input.mjs';

function eligible(settlement, documents, statuses) {
  const ids = new Set(settlement.document_ids);
  const rows = settlement.document_ids.map(id => documents.get(id));
  const allValid = rows.every(row => row && row.supplier_id === settlement.supplier_id && row.issued_on <= settlement.settled_on &&
    (row.document_type === 'credit_note' ? ids.has(row.applies_to_invoice_id) : statuses.get(row.invoice_id)?.status === 'canonical'));
  return allValid ? ordered(rows.filter(row => row.document_type === 'invoice'), 'due_on', 'issued_on', 'invoice_id') : [];
}

export function reconstructCash({ documents, statuses, settlements }, invoices) {
  const payable = new Map(invoices.map(row => [row.invoice_id, row.approved_payable_minor]));
  const history = new Map(invoices.map(row => [row.invoice_id, []]));
  const lastTargets = new Map();
  const attributed = new Map(invoices.map(row => [row.invoice_id, { cash: 0n, excess: 0n }]));
  const holds = new Map();
  let unassigned = 0n;
  const rows = settlements.map(({ settlement: source, cash, residual }) => {
    const targets = eligible(source, documents, statuses);
    const left = new Map(CASH_POOLS.map(pool => [pool, pool === 'cash_minor' ? cash : BigInt(source[pool])]));
    const allocations = [];
    for (const { invoice_id } of targets) {
      const open = payable.get(invoice_id);
      let covered = 0n;
      const shares = {};
      for (const [pool, initial] of left) {
        const applied = least(open - covered, initial);
        shares[pool] = applied;
        left.set(pool, initial - applied);
        covered += applied;
      }
      lastTargets.set(invoice_id, source.settlement_id);
      payable.set(invoice_id, open - covered);
      if (covered > 0n) {
        const allocation = { invoice_id, ...shares, applied_minor: covered };
        allocations.push(allocation);
        history.get(invoice_id).push(allocation);
      }
    }
    const excess = sum([...left.values()]);
    const lastId = targets.at(-1)?.invoice_id;
    if (lastId === undefined) unassigned += cash;
    else {
      const target = attributed.get(lastId);
      target.cash += left.get('cash_minor');
      target.excess += excess;
    }
    const code = lastId === undefined ? 'unmatched_settlement' : excess > 0n ? 'settlement_over_pay' : null;
    if (code) {
      const codes = holds.get(source.supplier_id) ?? new Set();
      codes.add(code);
      holds.set(source.supplier_id, codes);
    }
    return {
      settlement_id: source.settlement_id, supplier_id: source.supplier_id,
      status: lastId === undefined ? 'unmatched' : 'allocated',
      finding_codes: code ? [code] : [], allocations,
      cash_currency: source.cash_currency, cash_minor: source.cash_minor, book_cash_minor: cash,
      rounding_residual_numerator: residual,
      settlement_applied_minor: sum(allocations.map(item => item.applied_minor)),
      settlement_short_pay_minor: 0n, settlement_over_pay_minor: lastId === undefined ? 0n : excess,
      unmatched_settlement_minor: lastId === undefined ? excess : 0n,
      ...Object.fromEntries([...left].map(([pool, amount]) => ['unapplied_' + pool, amount])),
      excess_invoice_id: excess > 0n ? lastId ?? null : null,
    };
  });

  const bySettlement = new Map(rows.map(row => [row.settlement_id, row]));
  const results = invoices.map(invoice => {
    const id = invoice.invoice_id, last = lastTargets.get(id);
    const outstanding = payable.get(id), short = last === undefined ? 0n : outstanding;
    const { cash, excess } = attributed.get(id);
    if (short > 0n) bySettlement.get(last).settlement_short_pay_minor += short;
    const historyRows = history.get(id);
    const applied = key => sum(historyRows.map(row => row[key]));
    const finding_codes = FINDINGS.filter(code =>
      invoice.finding_codes.includes(code) || code === 'settlement_over_pay' && excess > 0n ||
      code === 'settlement_short_pay' && short > 0n);
    return {
      ...invoice, finding_codes, cash_applied_minor: applied('cash_minor'), withholding_applied_minor: applied('withholding_minor'),
      fee_applied_minor: applied('fee_minor'), fx_deduction_applied_minor: applied('fx_deduction_minor'),
      settlement_applied_minor: applied('applied_minor'), settlement_short_pay_minor: short, settlement_over_pay_minor: excess,
      unapplied_cash_minor: cash, outstanding_minor: outstanding,
    };
  });
  for (const row of rows) {
    if (row.settlement_short_pay_minor > 0n) row.finding_codes.unshift('settlement_short_pay');
  }
  return { results, settlements: rows, holds, unassigned };
}
