import {
  API, SCHEMA, REPORT, SCHEDULE, CASE_VERDICTS, CURRENCY_EXPONENTS, FINDINGS, FLAGS, HONESTY, INTEGRITY,
  JOINT, LOCAL, MAX_CASE, MAX_REPORT, MAX_RESPONSE, MAX_SCHEDULE, SIGNING_RESERVE,
} from './margin-tariff-simulate-schema.mjs';
import { bytes, order, readQuote, requireValid } from './margin-tariff-simulate-input.mjs';
import { replayCosts, SCALE, total } from './margin-tariff-simulate-cost.mjs';
import { commercialReplay } from './margin-tariff-simulate-waterfall.mjs';
import { admitCases, proveJoint, proveLocals, scopeFeasible, terminalWidth } from './margin-tariff-simulate-price.mjs';

const amounts = [
  'revenue_minor', 'landed_cost_minor', 'duty_minor', 'processing_fee_minor', 'channel_fee_minor', 'variable_cost_minor',
];
const commercialCodes = ['discount_limit_exceeded', 'declared_total_mismatch'];
const codesInOrder = codes => FINDINGS.filter(code => codes.includes(code));

function buildBook(context, scenario) {
  const { quote, orderedLines, orderedBundles } = context;
  const costs = replayCosts(context, scenario);
  const portfolio = { floor: quote.portfolio_floor, positions: orderedLines.map((_, index) => index) };
  const bundles = orderedBundles.map(bundle => ({
    id: bundle.bundle_id, floor: bundle.floor,
    positions: portfolio.positions.filter(index => orderedLines[index].bundle_id === bundle.bundle_id),
  }));
  const lines = orderedLines.map(line => {
    const bundle = context.bundleIndex.get(line.bundle_id);
    const sale = commercialReplay(line, bundle, costs.fx);
    const strongest = Math.max(line.floor.contribution_bps, portfolio.floor.contribution_bps, bundle?.floor.contribution_bps ?? 0);
    const parts = costs.rows.filter(row => row.sku === line.sku);
    return {
      line, sale, strongest, width: terminalWidth(sale.fees, strongest), menus: new Map(),
      landed: total(parts.map(row => row.landed_cost_minor)), duty: total(parts.map(row => row.percentage_duty_minor + row.specific_duty_minor)),
      variable: BigInt(line.variable_cost_minor), cap: BigInt(line.price_cap_minor), submitted: BigInt(line.unit_list_minor),
    };
  });
  const operating = BigInt(quote.fixed_opex_minor);
  requireValid(total(lines.map(row => row.sale.revenue(row.cap))) <= MAX_CASE);
  requireValid(total(lines.map(row => row.landed + row.variable)) + operating <= MAX_CASE);
  const own = lines.map(({ line }, index) => ({ floor: line.floor, positions: [index] }));
  return { costs, lines, scenario: scenario.id, operating, portfolio, bundles, scopes: [...own, ...bundles, portfolio] };
}

function basisPoints(profit, revenue) {
  if (!revenue) return null;
  const numerator = profit * SCALE;
  const quotient = numerator / revenue;
  return numerator % revenue < 0n ? quotient - 1n : quotient;
}

function income(totals, floor) {
  const revenue = totals.revenue_minor;
  const gross = revenue - totals.landed_cost_minor;
  const contribution = gross - totals.variable_cost_minor - totals.processing_fee_minor - totals.channel_fee_minor;
  const grossSlack = gross * SCALE - BigInt(floor.gross_bps) * revenue;
  const contributionSlack = contribution * SCALE - BigInt(floor.contribution_bps) * revenue;
  const grossHeld = revenue !== 0n && grossSlack >= 0n;
  const contributionHeld = revenue !== 0n && contributionSlack >= 0n;
  return {
    ...totals, gross_profit_minor: gross, contribution_minor: contribution,
    gross_margin_bps: basisPoints(gross, revenue), contribution_margin_bps: basisPoints(contribution, revenue),
    gross_floor_bps: floor.gross_bps, contribution_floor_bps: floor.contribution_bps,
    gross_slack: grossSlack, contribution_slack: contributionSlack, gross_floor_held: grossHeld,
    contribution_floor_held: contributionHeld, floor_held: grossHeld && contributionHeld,
  };
}

function flag(row, earlier, capped, commercial = []) {
  const tests = [
    row.revenue_minor === 0n, row.gross_profit_minor < 0n, row.contribution_minor < 0n,
    !row.gross_floor_held, !row.contribution_floor_held,
    commercial[0], commercial[1],
    earlier !== undefined && earlier.contribution_minor >= 0n && row.contribution_minor < 0n,
    capped && !row.floor_held,
  ];
  return { ...row, finding_codes: FINDINGS.filter((_, index) => tests[index]) };
}

function evaluate(book, prices, baseline, local, cap) {
  const submitted = book.lines.map((model, position) => {
    const price = prices[position];
    const { fields, revenue, processing, channel } = model.sale.evaluate(price);
    const monetary = {
      revenue_minor: revenue, landed_cost_minor: model.landed, duty_minor: model.duty,
      processing_fee_minor: processing, channel_fee_minor: channel, variable_cost_minor: model.variable,
    };
    const commercial = [fields.discount_limit_exceeded, price === model.submitted &&
      fields.declared_total_difference_minor !== null && fields.declared_total_difference_minor !== 0n];
    const before = baseline?.line_results.find(row => row.sku === model.line.sku);
    return { ...fields, ...flag(income(monetary, model.line.floor), before, local?.[position][1] === null, commercial) };
  });
  function group(scope, earlier) {
    const { floor, positions } = scope;
    const sums = Object.fromEntries(amounts.map(key => [key, total(positions.map(index => submitted[index][key]))]));
    const row = income(sums, floor);
    return flag(row, earlier, cap && !row.floor_held && !scopeFeasible(book, scope));
  }
  const bundles = book.bundles.map(bundle => ({
    bundle_id: bundle.id, skus: bundle.positions.map(index => submitted[index].sku).sort(),
    ...group(bundle, baseline?.bundle_results.find(row => row.bundle_id === bundle.id)),
  }));
  const economics = group(book.portfolio, baseline?.portfolio);
  const operatingProfit = economics.contribution_minor - book.operating;
  return {
    line_results: order(submitted, 'sku'), bundle_results: bundles,
    portfolio: { ...economics, fixed_opex_minor: book.operating, modeled_ebitda_minor: operatingProfit,
      ebitda_delta_minor: baseline ? operatingProfit - baseline.portfolio.modeled_ebitda_minor : 0n },
  };
}

function scenarioDelta(current, baseline) {
  if (baseline === undefined) return null;
  const now = current.portfolio;
  const then = baseline.portfolio;
  const changes = {};
  for (const key of ['revenue_minor', 'landed_cost_minor', 'duty_minor', 'gross_profit_minor', 'contribution_minor',
    'gross_margin_bps', 'contribution_margin_bps', 'modeled_ebitda_minor']) {
    changes[key] = now[key] === null || then[key] === null ? null : now[key] - then[key];
  }
  for (const [name, key, rows] of [['skus', 'sku', 'line_results'], ['bundles', 'bundle_id', 'bundle_results']]) {
    changes['newly_breached_' + name] = current[rows].flatMap((row, index) =>
      !row.floor_held && baseline[rows][index].floor_held ? [row[key]] : []);
    changes['newly_underwater_' + name] = current[rows].flatMap(row => row.finding_codes.includes('newly_underwater') ? [row[key]] : []);
  }
  changes.portfolio_newly_breached = !now.floor_held && then.floor_held;
  changes.portfolio_newly_underwater = now.finding_codes.includes('newly_underwater');
  return changes;
}

function reconstructCase(book, baseline) {
  const { lines, costs, scenario } = book;
  const minima = lines.map(proveLocals);
  const prices = proveJoint(book);
  const current = evaluate(book, lines.map(row => row.submitted), baseline, minima, prices === null);
  const { line_results: lineResults, bundle_results: bundleResults, portfolio } = current;
  const scopes = [...lineResults, ...bundleResults, portfolio];
  const allCodes = scopes.flatMap(row => row.finding_codes);
  const repaired = prices && evaluate(book, prices, baseline ?? current);
  if (prices === null) allCodes.push('price_cap_exceeded');
  if (repaired) allCodes.push(...repaired.line_results.flatMap(row => row.finding_codes));
  const integrity = commercialCodes.some(code => allCodes.includes(code)) ? INTEGRITY[1] : INTEGRITY[0];
  const status = prices === null ? 2 : scopes.every(row => row.floor_held) ? 0 : 1;
  const scheduleStatus = JOINT[status];
  const localResults = order(lines.map(({ line, submitted, cap }, position) => {
    const [minimum, nonDecreasing] = minima[position];
    return { sku: line.sku, currency: line.currency, submitted_unit_list_minor: submitted, price_cap_minor: cap,
      minimum_safe_unit_list_minor: minimum, minimum_non_decreasing_unit_list_minor: nonDecreasing,
      status: minimum === null ? LOCAL[1] : LOCAL[0] };
  }), 'sku');
  const proposals = prices?.map((price, index) => {
    const { line, submitted } = lines[index];
    return { sku: line.sku, currency: line.currency, price_priority: line.price_priority,
      submitted_unit_list_minor: submitted, proposed_unit_list_minor: price, increase_minor: price - submitted };
  }) ?? [];
  const proofs = prices?.map((price, index) => {
    const model = lines[index];
    return {
      sku: model.line.sku, price_priority: model.line.price_priority, fee_rate_bps: model.sale.fees,
      strongest_contribution_floor_bps: model.strongest, terminal_width: model.width, lower_bound_minor: model.submitted,
      price_cap_minor: model.cap, selected_price_minor: price, selected_price_feasible: true, cheaper_completion_exists: false,
    };
  }) ?? [];
  const joint = {
    schedule_status: scheduleStatus, proposed_prices: proposals,
    repaired_line_results: repaired?.line_results ?? [], repaired_bundle_results: repaired?.bundle_results ?? [],
    repaired_portfolio: repaired?.portfolio ?? null,
  };
  const changes = scenarioDelta(current, baseline);
  const finding_codes = codesInOrder(allCodes);
  const report = {
    scenario_id: scenario, effective_fx_rates: costs.fx.rows, effective_tariffs: costs.tariffs,
    logistics_pools: costs.pools, component_results: costs.rows, ...current, changes_from_baseline: changes, finding_codes,
  };
  const shared = { scenario_id: scenario, commercial_integrity: integrity,
    local_price_results: localResults, minimum_price_proofs: proofs };
  const summary = {
    scenario_id: scenario, verdict: CASE_VERDICTS[status],
    commercial_integrity: integrity,
    ...Object.fromEntries(['revenue_minor', 'landed_cost_minor', 'gross_profit_minor', 'gross_margin_bps',
      'contribution_minor', 'contribution_margin_bps', 'modeled_ebitda_minor', 'ebitda_delta_minor'].map(key => [key, portfolio[key]])),
    breached_skus: lineResults.filter(row => !row.floor_held).map(row => row.sku),
    breached_bundles: bundleResults.filter(row => !row.floor_held).map(row => row.bundle_id),
    newly_underwater_skus: changes?.newly_underwater_skus ?? [], portfolio_floor_held: portfolio.floor_held,
    schedule_status: scheduleStatus, price_vector: prices === null ? null : proposals, finding_codes,
  };
  return { report, schedule: { ...shared, ...joint }, summary, calculation: { ...shared, economics: report, joint_schedule: joint } };
}

function forJson(value) {
  return JSON.parse(JSON.stringify(value, (_, item) => {
    if (typeof item !== 'bigint') return item;
    const number = Number(item);
    requireValid(Number.isSafeInteger(number) && BigInt(number) === item);
    return number;
  }));
}

export function replayRequest(quote, { canonicalize, sha256Hex }) {
  const context = readQuote(quote, canonicalize);
  const books = context.scenarios.map(scenario => buildBook(context, scenario));
  admitCases(books);
  const baseline = reconstructCase(books[0]);
  const cases = forJson([baseline, ...books.slice(1).map(book => reconstructCase(book, baseline.report))]);
  const summaries = cases.map(row => row.summary);
  const commercial = summaries.some(row => row.commercial_integrity === INTEGRITY[1]);
  const verdict = commercial ? INTEGRITY[1] : summaries[0].verdict !== CASE_VERDICTS[0] ? summaries[0].verdict
    : summaries.some(row => row.verdict !== CASE_VERDICTS[0]) ? 'stress_exposure' : CASE_VERDICTS[0];
  const docDigest = sha256Hex(context.text);
  const base = quote.base_currency;
  const hash = value => sha256Hex(canonicalize(value));
  const calculationDigest = hash({ version: 1, doc_sha256: docDigest, base_currency: base, cases: cases.map(row => row.calculation) });
  const commitments = { margin_tariff_calculation_sha256: calculationDigest, honesty_boundary: HONESTY };
  const identity = { quote_id: quote.quote_id, doc_sha256: docDigest, base_currency: base };
  const unitsAndDate = { base_minor_unit_exponent: CURRENCY_EXPONENTS[base], as_of: quote.as_of };
  const report = { schema: REPORT, ...identity, ...unitsAndDate, customs_basis: quote.customs_basis,
    cases: cases.map(row => row.report), ...commitments };
  const schedule = { schema: SCHEDULE, ...identity, priority_order: context.orderedLines.map(row => row.sku),
    cases: cases.map(row => row.schedule), prices_changed: false, quote_issued: false, ...commitments };
  const fields = {
    ...identity, ...unitsAndDate, quote_input: forJson(quote), line_count: quote.lines.length, bundle_count: quote.bundles.length,
    component_count: context.parts.length, scenario_count: quote.scenarios.length, case_summaries: summaries,
    verdict, commercial_integrity: INTEGRITY[Number(commercial)], finding_codes: codesInOrder(summaries.flatMap(row => row.finding_codes)),
    ...commitments, margin_tariff_report_sha256: hash(report), repricing_schedule_sha256: hash(schedule), ...FLAGS,
  };
  requireValid(bytes(canonicalize(report)) <= MAX_REPORT && bytes(canonicalize(schedule)) <= MAX_SCHEDULE);
  const unsigned = { ...fields, kind: API, schema: SCHEMA, observed_at: '2000-01-01T00:00:00.000Z',
    attestation_tier: 'test_billing_sandbox', production_audit_eligible: false, tenant_id: 'A'.repeat(128) };
  requireValid(bytes(JSON.stringify({
    receipt: unsigned, margin_tariff_report: report, repricing_schedule: schedule,
  })) + SIGNING_RESERVE <= MAX_RESPONSE);
  return { fields, report, schedule };
}
