import { documentSchema, MAX_EVIDENCE, MAX_EXTENDED, POOLS } from './margin-tariff-simulate-schema.mjs';
import { conforms as conformsScalar } from './three-way-reconcile-input.mjs';
import { ordered as order } from './three-way-reconcile-schema.mjs';

export const object = value => value !== null && typeof value === 'object' &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
const own = (value, key) => Object.hasOwn(value, key);
export const bytes = text => new TextEncoder().encode(text).length;

export function conforms(value, rule) {
  if (own(rule, 'const') && value !== rule.const) return false;
  if (rule.enum && !rule.enum.includes(value)) return false;
  if (rule.if && !conforms(value, (conforms(value, rule.if) ? rule.then : rule.else) ?? {})) return false;
  if (rule.oneOf && rule.oneOf.filter(branch => conforms(value, branch)).length !== 1) return false;
  if (rule.anyOf && !rule.anyOf.some(branch => conforms(value, branch))) return false;
  const { type, items, minItems, maxItems } = rule;
  if (type === 'array' || minItems !== undefined || maxItems !== undefined) {
    return Array.isArray(value) && value.length >= (minItems ?? 0) && value.length <= (maxItems ?? Infinity) &&
      (!items || Array.from(value).every(item => conforms(item, items))) &&
      (!rule.uniqueItems || new Set(value).size === value.length);
  }
  if (type === 'object' || rule.properties) {
    if (!object(value) || rule.required?.some(key => !own(value, key))) return false;
    if (rule.additionalProperties === false && Object.keys(value).some(key => !own(rule.properties, key))) return false;
    return Object.entries(rule.properties ?? {}).every(([key, property]) => !own(value, key) || conforms(value[key], property));
  }
  if (rule.pattern && (typeof value !== 'string' || value.length < rule.minLength || value.length > rule.maxLength)) return false;
  return !type || conformsScalar(value, rule);
}

export function requireValid(condition) {
  if (!condition) throw new RangeError('Invalid margin simulation evidence.');
}

export function gcd(left, right) {
  return right === 0n ? left : gcd(right, left % right);
}

export const corridorId = ({ origin, destination }) => origin + ':' + destination;
export const dutyRate = (row, shock = 0) => BigInt(row.ad_valorem_bps) + BigInt(row.corridor_bps) + BigInt(shock);
export const dutyId = row => corridorId(row) + ':' + row.hs_code;
// IDs can contain colons, so component references use a delimiter outside their grammar.
export const partId = ({ sku, component_id }) => sku + '/' + component_id;

export { order };

function uniqueIndex(rows, identity) {
  const entries = Array.from(rows, row => [identity(row), row]);
  const result = new Map(entries);
  requireValid(result.size === entries.length);
  return result;
}

function readScenario(row, quote, knownParts, knownFx, knownCorridors) {
  const fx = uniqueIndex(row.fx_moves, move => move.currency);
  const duties = uniqueIndex(row.tariff_moves, corridorId);
  const costs = uniqueIndex(row.cost_moves, partId);
  requireValid(fx.size + duties.size + costs.size <= 16);
  requireValid([...fx.keys()].every(key => knownFx.has(key)) && [...costs.keys()].every(key => knownParts.has(key)));
  requireValid([...duties.keys()].every(key => knownCorridors.has(key)));
  for (const tariff of quote.tariffs) {
    const added = duties.get(corridorId(tariff))?.add_bps ?? 0;
    const total = dutyRate(tariff, added);
    requireValid(total >= 0n && total <= 50_000n && (tariff.origin !== tariff.destination || added === 0));
  }
  const pools = POOLS.map(key => row[key + '_change_bps']);
  const changes = [
    ...[...fx.values()].filter(move => move.change_bps).map(move => ['fx', move.currency, move.change_bps]),
    ...[...duties.values()].filter(move => move.add_bps).map(move => ['duty', corridorId(move), move.add_bps]),
    ...[...costs.values()].filter(move => move.change_bps && knownParts.get(partId(move)).unit_cost_minor)
      .map(move => ['cost', partId(move), move.change_bps]),
    ...POOLS.flatMap((key, index) => pools[index] && quote[key].amount_minor ? [[key, pools[index]]] : []),
  ];
  requireValid(changes.length > 0);
  return { id: row.scenario_id, fx, duties, costs, pools, fingerprint: JSON.stringify(changes.map(change => JSON.stringify(change)).sort()) };
}

export function readQuote(quote, canonicalize) {
  requireValid(conforms(quote, documentSchema));
  const text = canonicalize(quote);
  requireValid(bytes(text) <= MAX_EVIDENCE);
  const skus = uniqueIndex(quote.lines, row => row.sku);
  const bundleIndex = uniqueIndex(quote.bundles, row => row.bundle_id);
  const fx = uniqueIndex(quote.fx_rates, row => row.currency);
  const duties = uniqueIndex(quote.tariffs, dutyId);
  const corridors = new Map();
  for (const tariff of duties.values()) {
    const { origin, destination, ad_valorem_bps: percentage, corridor_bps: corridor, specific_minor: specific } = tariff;
    const key = corridorId(tariff);
    requireValid((corridors.get(key) ?? corridor) === corridor && dutyRate(tariff) <= 50_000n);
    requireValid(origin !== destination || !(percentage || corridor || specific));
    corridors.set(key, corridor);
  }

  const orderedLines = order(skus.values(), 'price_priority');
  const orderedBundles = order(bundleIndex.values(), 'bundle_id');
  const allParts = orderedLines.flatMap(line => line.bom.map(part => ({
    ...part, sku: line.sku, destination: line.destination, physical: BigInt(line.quantity) * BigInt(part.units_per_sku),
  })));
  const parts = uniqueIndex(allParts, partId);
  const tiers = orderedLines.reduce((total, line) => total + line.volume_tiers.length, 0);
  const cases = quote.scenarios.length + 1;
  requireValid(parts.size <= 24 && tiers <= 24 && parts.size * cases <= 64 && skus.size * cases <= 24);
  const needed = new Set([...parts.values()].map(dutyId));
  requireValid(needed.size === duties.size && [...needed].every(id => duties.has(id)));
  const currencies = new Set([...parts.values(), ...orderedLines, ...POOLS.map(key => quote[key])].map(row => row.currency));
  currencies.delete(quote.base_currency);
  requireValid(currencies.size === fx.size && [...fx.values()].every(row =>
    currencies.has(row.currency) && gcd(BigInt(row.numerator), BigInt(row.denominator)) === 1n));
  requireValid(allParts.every(part => part.physical * BigInt(part.unit_cost_minor) <= MAX_EXTENDED));
  const floorValid = row => row.contribution_bps <= row.gross_bps;
  requireValid(floorValid(quote.portfolio_floor) && orderedBundles.every(bundle =>
    floorValid(bundle.floor) && orderedLines.filter(line => line.bundle_id === bundle.bundle_id).length >= 2));

  for (const [position, line] of orderedLines.entries()) {
    const bundle = bundleIndex.get(line.bundle_id);
    requireValid(line.bundle_id === null || bundle !== undefined);
    requireValid(line.price_priority === position + 1 && line.unit_list_minor <= line.price_cap_minor && floorValid(line.floor));
    requireValid(BigInt(line.quantity) * BigInt(line.price_cap_minor) <= MAX_EXTENDED);
    const fees = BigInt(line.processing_fee_bps) + BigInt(line.channel_fee_bps);
    const contribution = [line.floor, quote.portfolio_floor, bundle?.floor].filter(Boolean);
    requireValid(fees <= 3000n && contribution.every(floor => BigInt(floor.contribution_bps) + fees <= 9000n));
    const deductions = [line.contract, bundle?.adjustment, line.promo, line.rebate, ...line.volume_tiers].filter(Boolean);
    uniqueIndex(deductions, rule => rule.rule_id);
    requireValid(line.volume_tiers.every((tier, index, rows) => index === 0 ||
      (tier.min_quantity > rows[index - 1].min_quantity && tier.discount_bps >= rows[index - 1].discount_bps)));
  }

  const scenarios = uniqueIndex(quote.scenarios, row => row.scenario_id);
  const altered = order(scenarios.values(), 'scenario_id').map(row => readScenario(row, quote, parts, fx, corridors));
  uniqueIndex(altered, row => row.fingerprint);
  return { quote, text, orderedLines, orderedBundles, bundleIndex, fx, duties, parts: order(parts.values(), 'sku', 'component_id'),
    scenarios: [{ id: null, fx: new Map(), duties: new Map(), costs: new Map(), pools: [0, 0, 0] }, ...altered] };
}
