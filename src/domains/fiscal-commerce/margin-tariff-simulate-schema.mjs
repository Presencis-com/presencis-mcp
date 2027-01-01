import { array, choice, fixed, integer, keyed, nullable, record } from './three-way-reconcile-schema.mjs';

export { fixed, nullable, record };

export const CURRENCY_EXPONENTS = Object.freeze({
  AED: 2, AUD: 2, BHD: 3, BRL: 2, CAD: 2, CHF: 2, CLP: 0, CZK: 2, DKK: 2, EUR: 2, GBP: 2, HKD: 2, HUF: 2, ILS: 2, INR: 2,
  ISK: 0, JPY: 0, KRW: 0, KWD: 3, MXN: 2, MYR: 2, NOK: 2, NZD: 2, OMR: 3, PLN: 2, RON: 2, SAR: 2, SEK: 2, SGD: 2, TRY: 2,
  USD: 2, VND: 0, ZAR: 2,
});
export const SUPPORTED_CURRENCIES = Object.freeze(Object.keys(CURRENCY_EXPONENTS));

export const sample = {
  quote_id: 'TRADE-STRESS', as_of: '2026-12-28', base_currency: 'USD', customs_basis: 'goods_only',
  fx_rates: [{ currency: 'EUR', numerator: 5, denominator: 4 }],
  tariffs: [{ hs_code: '847130', origin: 'CN', destination: 'US', ad_valorem_bps: 500, corridor_bps: 0, specific_minor: 100 }],
  freight: { currency: 'USD', amount_minor: 500 },
  insurance: { currency: 'USD', amount_minor: 0 },
  handling: { currency: 'USD', amount_minor: 0 },
  fixed_opex_minor: 500, portfolio_floor: { gross_bps: 2500, contribution_bps: 2000 },
  bundles: [],
  lines: [{
    sku: 'DEVICE-1', price_priority: 1, destination: 'US', quantity: 1, currency: 'EUR',
    unit_list_minor: 10000, price_cap_minor: 20000, bundle_id: null,
    bom: [{ component_id: 'BOARD-1', hs_code: '847130', origin: 'CN', units_per_sku: 1,
      currency: 'USD', unit_cost_minor: 8000, allocation_weight: 1 }],
    volume_tiers: [], contract: null, promo: null, rebate: null,
    processing_fee_bps: 150, channel_fee_bps: 250, variable_cost_minor: 250,
    tax_mode: 'tax_exclusive', tax_bps: 0, max_discount_bps: 1000, declared_total_minor: null,
    floor: { gross_bps: 2500, contribution_bps: 2000 },
  }],
  scenarios: [],
};

export const caughtSample = {
  ...sample,
  scenarios: [{
    scenario_id: 'TRADE-STRESS',
    fx_moves: [{ currency: 'EUR', change_bps: -800 }],
    tariff_moves: [{ origin: 'CN', destination: 'US', add_bps: 2500 }],
    cost_moves: [], freight_change_bps: 1200, insurance_change_bps: 0, handling_change_bps: 0,
  }],
};

export const API = 'margin_tariff_simulate';
export const SCHEMA = 'presencis-margin-tariff-simulate-v1';
export const REPORT = 'presencis-margin-tariff-report-v1';
export const SCHEDULE = 'presencis-repricing-schedule-v1';
export const INVALID = 'invalid_margin_tariff_simulate_request';
export const HELP = 'Simulate landed costs, ordered commercial deductions, margin floors and exact repricing under supplied shocks.';
export const HONESTY = 'This simulation uses the quantities, prices, exchange rates, costs, duties, tax rates and commercial terms supplied. It does not establish customs classification, tax liability, future exchange rates or demand. Profit changes assume unchanged sales volumes and the supplied operating expenses. Proposed prices apply only to the stated constraints. No quote is issued, price changed, payment initiated or funds held. This is not tax, legal or accounting advice.';

export const MAX_EVIDENCE = 16_384;
export const MAX_REPORT = 98_304;
export const MAX_SCHEDULE = 49_152;
export const MAX_RESPONSE = 196_608;
export const SIGNING_RESERVE = 8192;
export const MAX_EXTENDED = 1_000_000_000_000_000n;
export const MAX_CASE = 400_000_000_000n;
export const MAX_WORK = 512;
export const POOLS = ['freight', 'insurance', 'handling'];
export const STAGES = ['volume', 'contract', 'promo', 'bundle', 'rebate'];
export const FINDINGS = [
  'zero_revenue', 'negative_gross_margin', 'negative_contribution_margin', 'gross_floor_breach',
  'contribution_floor_breach', 'discount_limit_exceeded', 'declared_total_mismatch', 'newly_underwater', 'price_cap_exceeded',
];
export const CASE_VERDICTS = ['margin_safe', 'repricing_required', 'no_feasible_repricing'];
export const VERDICTS = ['commercial_review_required', 'no_feasible_repricing', 'repricing_required', 'stress_exposure', 'margin_safe'];
export const INTEGRITY = ['commercial_terms_consistent', 'commercial_review_required'];
export const LOCAL = ['minimum_found', 'no_safe_price_within_cap'];
export const JOINT = ['unchanged', 'repricing_found', 'no_feasible_schedule'];
export const FLAGS = {
  payment_initiated: false, funds_custodied: false, prices_changed: false, quote_issued: false, external_rates_fetched: false,
};

export const pattern = (prefix, minLength, maxLength = minLength) => ({
  type: 'string', minLength, maxLength, pattern: prefix + '(?![\\s\\S])',
});
export const id = pattern('^[A-Za-z0-9][A-Za-z0-9._:-]{0,31}', 1, 32);
export const date = { ...pattern('^(?!0000)[0-9]{4}-[0-9]{2}-[0-9]{2}', 10), format: 'date' };
export const country = pattern('^[A-Z]{2}', 2);
export const hs = pattern('^[0-9]{6}(?:[0-9]{2}){0,2}', 6, 10);
export const digest = pattern('^[0-9a-f]{64}', 64);
export const currency = choice(SUPPORTED_CURRENCIES);
export const amount = integer(0, 10_000_000_000);
export const price = integer(1, amount.maximum);
export const bps = integer(0, 10_000);
export const fee = integer(0, 3000);
export const duty = integer(0, 30_000);
export const dutyMove = integer(-30_000, 30_000);
export const customs = choice(['goods_only', 'goods_freight_insurance']);
export const taxMode = choice(['tax_inclusive', 'tax_exclusive']);
export const mode = choice(['stack', 'replace_prior']);
export const ratio = integer(1, 100_000_000);

const quantity = integer(1, 100_000);
const change = integer(-9000, 10_000);
const corridor = { origin: country, destination: country };
const pool = record({ currency, amount_minor: amount });
const floor = record({ gross_bps: integer(0, 9500), contribution_bps: integer(0, 9000) });
const rule = { rule_id: id, discount_bps: bps };
const deduction = nullable(record(rule));
const adjustment = nullable(record({ ...rule, mode }));

export const input = {
  ...record({
    quote_id: id, as_of: date, base_currency: currency, customs_basis: customs,
    fx_rates: array(record({ currency, numerator: ratio, denominator: ratio }), 0, 8),
    tariffs: array(record({ hs_code: hs, ...corridor, ad_valorem_bps: duty, corridor_bps: duty,
      specific_minor: integer(0, 100_000_000) }), 1, 24),
    ...keyed(POOLS, pool),
    fixed_opex_minor: amount, portfolio_floor: floor,
    bundles: array(record({ bundle_id: id, adjustment, floor }), 0, 4),
    lines: array(record({
      sku: id, price_priority: integer(1, 8), destination: country, quantity, currency,
      unit_list_minor: price, price_cap_minor: price, bundle_id: nullable(id),
      bom: array(record({
        component_id: id, hs_code: hs, origin: country, units_per_sku: integer(1, 1000), currency,
        unit_cost_minor: amount, allocation_weight: integer(1, 1_000_000),
      }), 1, 6),
      volume_tiers: array(record({ ...rule, min_quantity: quantity }), 0, 4),
      contract: deduction, promo: adjustment, rebate: deduction,
      processing_fee_bps: fee, channel_fee_bps: fee, variable_cost_minor: amount,
      tax_mode: taxMode, tax_bps: integer(0, 5000), max_discount_bps: bps, declared_total_minor: nullable(amount), floor,
    }), 1, 8),
    scenarios: array(record({
      scenario_id: id,
      fx_moves: array(record({ currency, change_bps: change }), 0, 8),
      tariff_moves: array(record({ ...corridor, add_bps: dutyMove }), 0, 8),
      cost_moves: array(record({ sku: id, component_id: id, change_bps: change }), 0, 12),
      freight_change_bps: change, insurance_change_bps: change, handling_change_bps: change,
    }), 0, 3),
  }),
  description: HELP + ' ' + HONESTY,
  examples: [sample, caughtSample],
};

export const documentSchema = input;
export const PATH = '/v1/finance/margin-tariff-simulate';
export const PARSE = { exactNumbers: true, exactIntCode: INVALID, responseExactNumbers: true };

const signed = integer(-Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER);
const natural = integer(0, Number.MAX_SAFE_INTEGER);
const extended = integer(0, Number(MAX_EXTENDED));
const bool = { type: 'boolean' };
const exponent = { ...integer(0, 3), enum: [0, 2, 3] };
const codes = { ...array(choice(FINDINGS), 0, FINDINGS.length), uniqueItems: true };
const ids = (min, max) => ({ ...array(id, min, max), uniqueItems: true });
const scenario = nullable(id);
const priority = integer(1, 8);
const minorMargin = nullable(signed);
const commitment = { margin_tariff_calculation_sha256: digest, honesty_boundary: fixed(HONESTY) };
const common = { quote_id: id, doc_sha256: digest, base_currency: currency, ...commitment };
const amounts = [
  'revenue_minor', 'landed_cost_minor', 'duty_minor', 'processing_fee_minor', 'channel_fee_minor', 'variable_cost_minor',
];
const profits = ['gross_profit_minor', 'contribution_minor'];
const margins = ['gross_margin_bps', 'contribution_margin_bps'];
const economic = {
  ...keyed(amounts, natural), ...keyed(profits, signed), ...keyed(margins, minorMargin),
  gross_floor_bps: integer(0, 9500), contribution_floor_bps: integer(0, 9000),
  ...keyed(['gross_slack', 'contribution_slack'], signed),
  ...keyed(['gross_floor_held', 'contribution_floor_held', 'floor_held'], bool), finding_codes: codes,
};
const stage = record({
  stage: choice(STAGES), rule_id: nullable(id), mode: nullable(mode), rate_bps: bps,
  ...keyed(['input_minor', 'basis_minor', 'deduction_minor', 'output_minor', 'superseded_minor'], extended),
});
const line = record({
  sku: id, bundle_id: nullable(id), quantity: integer(1, 100_000), currency, unit_list_minor: price,
  extended_list_minor: extended, waterfall: array(stage, 5, 5),
  commercial_total_minor: extended, net_minor: extended, tax_mode: taxMode, tax_bps: integer(0, 5000),
  tax_minor: extended, customer_total_minor: natural, combined_fee_minor: natural, processing_fee_bps: fee, channel_fee_bps: fee,
  declared_total_minor: nullable(amount), declared_total_difference_minor: nullable(signed), discount_limit_exceeded: bool, ...economic,
});
const bundle = record({ bundle_id: id, skus: ids(2, 8), ...economic });
const portfolio = record({ ...economic, fixed_opex_minor: amount, modeled_ebitda_minor: signed, ebitda_delta_minor: signed });
const changes = record({
  ...keyed(['revenue_minor', 'landed_cost_minor', 'duty_minor', ...profits, 'modeled_ebitda_minor'], signed),
  ...keyed(margins, minorMargin),
  newly_breached_skus: ids(0, 8), newly_breached_bundles: ids(0, 4),
  newly_underwater_skus: ids(0, 8), newly_underwater_bundles: ids(0, 4),
  portfolio_newly_breached: bool, portfolio_newly_underwater: bool,
});
const part = record({
  sku: id, component_id: id, hs_code: hs, origin: country, destination: country,
  physical_quantity: integer(1, 100_000_000), source_currency: currency, extended_cost_minor: extended,
  ...keyed(['converted_goods_minor', 'allocated_freight_minor', 'allocated_insurance_minor', 'allocated_handling_minor',
    'customs_value_minor', 'percentage_duty_minor', 'specific_duty_minor', 'landed_cost_minor'], natural),
  ad_valorem_bps: duty, corridor_bps: duty, tariff_shock_bps: dutyMove,
});
const relativeChange = integer(-9000, 10_000);
const effectiveRatio = integer(1, 2_000_000_000_000);
const fx = record({ currency, numerator: ratio, denominator: ratio, change_bps: relativeChange,
  effective_numerator: effectiveRatio, effective_denominator: effectiveRatio });
const tariff = record({
  hs_code: hs, origin: country, destination: country, ad_valorem_bps: duty, corridor_bps: duty,
  specific_minor: integer(0, 100_000_000), tariff_shock_bps: dutyMove, effective_bps: integer(0, 50_000),
});
const convertedPool = record({ currency, amount_minor: amount, change_bps: relativeChange, converted_minor: natural });
const reportCase = record({
  scenario_id: scenario, effective_fx_rates: array(fx, 0, 8), effective_tariffs: array(tariff, 1, 24),
  logistics_pools: record(keyed(POOLS, convertedPool)), component_results: array(part, 1, 24),
  line_results: array(line, 1, 8), bundle_results: array(bundle, 0, 4), portfolio,
  changes_from_baseline: nullable(changes), finding_codes: codes,
});
export const reportSchema = record({
  schema: fixed(REPORT), ...common, base_minor_unit_exponent: exponent, as_of: date, customs_basis: customs,
  cases: array(reportCase, 1, 4),
});

const skuPrice = { sku: id, currency };
const local = record({
  ...skuPrice, submitted_unit_list_minor: price, price_cap_minor: price,
  minimum_safe_unit_list_minor: nullable(price), minimum_non_decreasing_unit_list_minor: nullable(price),
  status: choice(LOCAL),
});
const proposal = record({
  ...skuPrice, price_priority: priority, submitted_unit_list_minor: price, proposed_unit_list_minor: price,
  increase_minor: amount,
});
const proof = record({
  sku: id, price_priority: priority, fee_rate_bps: fee, strongest_contribution_floor_bps: integer(0, 9000),
  terminal_width: integer(1, 10), lower_bound_minor: price, price_cap_minor: price, selected_price_minor: price,
  selected_price_feasible: fixed(true), cheaper_completion_exists: fixed(false),
});
const empty = { maxItems: 0 };
const repairRows = ['proposed_prices', 'repaired_line_results', 'repaired_bundle_results', 'minimum_price_proofs'];
const scheduleCase = {
  ...record({
    scenario_id: scenario, schedule_status: choice(JOINT), commercial_integrity: choice(INTEGRITY),
    local_price_results: array(local, 1, 8), proposed_prices: array(proposal, 0, 8),
    repaired_line_results: array(line, 0, 8), repaired_bundle_results: array(bundle, 0, 4),
    repaired_portfolio: nullable(portfolio), minimum_price_proofs: array(proof, 0, 8),
  }),
  oneOf: [
    { properties: { schedule_status: fixed(JOINT[2]), ...keyed(repairRows, empty), repaired_portfolio: { type: 'null' } } },
    { properties: { schedule_status: choice(JOINT.slice(0, 2)),
      ...keyed(repairRows.filter(field => field !== 'repaired_bundle_results'), { minItems: 1 }),
      repaired_portfolio: { type: 'object' } } },
  ],
};
export const scheduleSchema = record({
  schema: fixed(SCHEDULE), ...common, priority_order: ids(1, 8), cases: array(scheduleCase, 1, 4),
  prices_changed: fixed(false), quote_issued: fixed(false),
});

const summary = {
  ...record({
    scenario_id: scenario, verdict: choice(CASE_VERDICTS), commercial_integrity: choice(INTEGRITY),
    revenue_minor: natural, landed_cost_minor: natural, ...keyed(profits, signed), ...keyed(margins, minorMargin),
    modeled_ebitda_minor: signed, ebitda_delta_minor: signed, breached_skus: ids(0, 8), breached_bundles: ids(0, 4),
    newly_underwater_skus: ids(0, 8), portfolio_floor_held: bool, schedule_status: choice(JOINT),
    price_vector: nullable(array(proposal, 1, 8)), finding_codes: codes,
  }),
  oneOf: JOINT.map((status, index) => ({ properties: {
    schedule_status: fixed(status), price_vector: { type: index === 2 ? 'null' : 'array' }, verdict: fixed(CASE_VERDICTS[index]),
    ...(index === 0 && { breached_skus: empty, breached_bundles: empty, portfolio_floor_held: fixed(true) }),
  } })).reverse(),
};
export const receiptProperties = {
  quote_id: id, base_currency: currency, as_of: date, base_minor_unit_exponent: exponent, quote_input: record(input.properties),
  line_count: integer(1, 8), bundle_count: integer(0, 4), component_count: integer(1, 24), scenario_count: integer(0, 3),
  case_summaries: array(summary, 1, 4), verdict: choice(VERDICTS), commercial_integrity: choice(INTEGRITY), finding_codes: codes,
  ...commitment, margin_tariff_report_sha256: digest, repricing_schedule_sha256: digest,
  ...keyed(Object.keys(FLAGS), fixed(false)),
};

const when = (key, test, properties) => ({ if: { properties: { [key]: test } }, then: { properties } });
const consistent = { commercial_integrity: fixed(INTEGRITY[0]) };
const safe = { verdict: fixed(CASE_VERDICTS[0]) };
const caseItems = properties => ({ type: 'array', items: { properties } });
export const verdictRules = [
  { if: { properties: { case_summaries: caseItems(consistent) } },
    then: { properties: { verdict: choice(VERDICTS.slice(1)), ...consistent } },
    else: { properties: { verdict: fixed(INTEGRITY[1]), commercial_integrity: fixed(INTEGRITY[1]) } } },
  when('case_summaries', caseItems({ ...safe, ...consistent }), safe),
  when('verdict', safe.verdict, { case_summaries: caseItems({ ...safe, finding_codes: empty }), finding_codes: empty }),
];

export const unavailableSchema = record({ error: choice(['margin_tariff_simulate_receipt_unavailable', 'signing_unavailable',
  'rate_limiter_unavailable', 'authorization_unavailable', 'registry_corrupt']) });
