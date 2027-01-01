import { STAGES } from './margin-tariff-simulate-schema.mjs';
import { distribute, post, SCALE } from './margin-tariff-simulate-cost.mjs';

export function commercialReplay(line, bundle, fx) {
  let volume = null;
  for (const tier of line.volume_tiers) if (line.quantity >= tier.min_quantity) volume = tier;
  const rules = [volume, line.contract, line.promo, bundle?.adjustment ?? null, line.rebate];
  const units = BigInt(line.quantity);
  const tax = BigInt(line.tax_bps);
  const processing = BigInt(line.processing_fee_bps);
  const channel = BigInt(line.channel_fee_bps);
  const fees = processing + channel;
  const inclusive = line.tax_mode === 'tax_inclusive';

  function amounts(price, entries) {
    const list = units * price;
    let current = list;
    for (const [index, rule] of rules.entries()) {
      const override = rule?.mode === 'replace_prior';
      const basis = override ? list : current;
      const rate = rule?.discount_bps ?? 0;
      const retained = rate ? post(basis * (SCALE - BigInt(rate)), SCALE) : basis;
      if (entries) entries.push({
        stage: STAGES[index], rule_id: rule?.rule_id ?? null, mode: rule ? rule.mode ?? 'stack' : null,
        rate_bps: rate, input_minor: current, basis_minor: basis, deduction_minor: basis - retained,
        output_minor: retained, superseded_minor: override ? list - current : 0n,
      });
      current = retained;
    }
    const net = inclusive ? post(current * SCALE, SCALE + tax) : current;
    return { list, current, net };
  }

  const revenueMemo = new Map();
  function revenue(price) {
    if (!revenueMemo.has(price)) {
      revenueMemo.set(price, fx.convert(amounts(price).net, line.currency));
    }
    return revenueMemo.get(price);
  }

  const postedFee = revenue => post(revenue * fees, SCALE);
  function evaluate(price) {
    const waterfall = [];
    const { list, current, net } = amounts(price, waterfall);
    const taxMinor = inclusive ? current - net : post(net * tax, SCALE);
    const recognized = revenue(price);
    const fee = postedFee(recognized);
    const split = distribute(fee, [processing, channel]);
    const declared = line.declared_total_minor === null ? null : BigInt(line.declared_total_minor);
    return {
      fields: {
        sku: line.sku, bundle_id: line.bundle_id, quantity: line.quantity, currency: line.currency, unit_list_minor: price,
        extended_list_minor: list, waterfall, commercial_total_minor: current, net_minor: net,
        tax_mode: line.tax_mode, tax_bps: line.tax_bps, tax_minor: taxMinor, customer_total_minor: net + taxMinor,
        combined_fee_minor: fee, processing_fee_bps: line.processing_fee_bps, channel_fee_bps: line.channel_fee_bps,
        declared_total_minor: declared, declared_total_difference_minor: declared === null ? null : current - declared,
        discount_limit_exceeded: (list - current) * SCALE > list * BigInt(line.max_discount_bps),
      },
      revenue: recognized, processing: split[0], channel: split[1],
    };
  }
  return { fees, revenue, postedFee, evaluate };
}
