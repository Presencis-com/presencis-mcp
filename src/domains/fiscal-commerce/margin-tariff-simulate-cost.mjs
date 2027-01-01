import { CURRENCY_EXPONENTS, POOLS } from './margin-tariff-simulate-schema.mjs';
import { corridorId, dutyId, dutyRate, gcd, order, partId } from './margin-tariff-simulate-input.mjs';

export const SCALE = 10_000n;
const magnitude = currency => 10n ** BigInt(CURRENCY_EXPONENTS[currency]);
export const total = values => values.reduce((sum, value) => sum + value, 0n);

// Every posting in the replay has a nonnegative numerator.
export const post = (numerator, denominator) => (2n * numerator + denominator) / (2n * denominator);

function rational(top, bottom) {
  const divisor = gcd(top, bottom);
  return { top: top / divisor, bottom: bottom / divisor };
}

export function distribute(value, weights) {
  const divisor = total(weights);
  if (divisor === 0n) return weights.map(() => 0n);
  const shares = weights.map((weight, index) => {
    const product = value * weight;
    return { index, share: product / divisor, residue: product % divisor };
  });
  const missing = Number(value - total(shares.map(row => row.share)));
  const winners = [...shares].sort((left, right) => left.residue === right.residue
    ? left.index - right.index : left.residue > right.residue ? -1 : 1).slice(0, missing);
  for (const row of winners) row.share++;
  return shares.map(row => row.share);
}

function exchange(quote, scenario, rates) {
  const fractions = new Map([[quote.base_currency, { top: 1n, bottom: 1n }]]);
  const rows = order(rates.values(), 'currency').map(rate => {
    const change = scenario.fx.get(rate.currency)?.change_bps ?? 0;
    const adjusted = rational(BigInt(rate.numerator) * (SCALE + BigInt(change)), BigInt(rate.denominator) * SCALE);
    fractions.set(rate.currency, rational(adjusted.top * magnitude(quote.base_currency), adjusted.bottom * magnitude(rate.currency)));
    return { ...rate, change_bps: change, effective_numerator: adjusted.top, effective_denominator: adjusted.bottom };
  });
  return {
    rows,
    convert(amount, currency, shock = 0) {
      const fraction = fractions.get(currency);
      if (shock === 0) return post(amount * fraction.top, fraction.bottom);
      const adjusted = rational(fraction.top * (SCALE + BigInt(shock)), fraction.bottom * SCALE);
      return post(amount * adjusted.top, adjusted.bottom);
    },
  };
}

export function replayCosts(context, scenario) {
  const { quote, parts } = context;
  const fx = exchange(quote, scenario, context.fx);
  const poolRows = POOLS.map((key, index) => {
    const source = quote[key];
    const shock = scenario.pools[index];
    return { ...source, change_bps: shock, converted_minor: fx.convert(BigInt(source.amount_minor), source.currency, shock) };
  });
  const weights = parts.map(part => part.physical * BigInt(part.allocation_weight));
  const [freight, insurance, handling] = poolRows.map(row => distribute(row.converted_minor, weights));
  const tariffs = order(context.duties.values(), 'origin', 'destination', 'hs_code').map(row => {
    const shock = scenario.duties.get(corridorId(row))?.add_bps ?? 0;
    return { ...row, tariff_shock_bps: shock, effective_bps: dutyRate(row, shock) };
  });
  const indexTariffs = new Map(tariffs.map(row => [dutyId(row), row]));
  const rows = parts.map((part, index) => {
    const { physical, origin, destination, hs_code, sku, component_id, currency } = part;
    const extended = physical * BigInt(part.unit_cost_minor);
    const goods = fx.convert(extended, currency, scenario.costs.get(partId(part))?.change_bps);
    const tariff = indexTariffs.get(dutyId(part));
    const customs = goods + (quote.customs_basis === 'goods_freight_insurance' ? freight[index] + insurance[index] : 0n);
    const percentage = post(customs * tariff.effective_bps, SCALE);
    const specific = physical * BigInt(tariff.specific_minor);
    return {
      sku, component_id, hs_code, origin, destination, physical_quantity: physical, source_currency: currency,
      extended_cost_minor: extended, converted_goods_minor: goods, allocated_freight_minor: freight[index],
      allocated_insurance_minor: insurance[index], allocated_handling_minor: handling[index], customs_value_minor: customs,
      ad_valorem_bps: tariff.ad_valorem_bps, corridor_bps: tariff.corridor_bps, tariff_shock_bps: tariff.tariff_shock_bps,
      percentage_duty_minor: percentage, specific_duty_minor: specific,
      landed_cost_minor: goods + freight[index] + insurance[index] + handling[index] + percentage + specific,
    };
  });
  return { fx, tariffs, rows, pools: Object.fromEntries(POOLS.map((key, index) => [key, poolRows[index]])) };
}
