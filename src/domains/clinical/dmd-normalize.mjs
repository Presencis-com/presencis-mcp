const KIND = 'dmd_normalize';
const SCHEMA = 'presencis-dmd-normalize-v1';
const INVALID_REQUEST = 'invalid_dmd_normalize_request';
const SNAPSHOT_SCHEMA = 'dmd-snapshot-v1';
const SNAPSHOT_DOMAIN = 'presencis-dmd-snapshot-v1\n';
const MAX_INPUT_NUM = 1_000_000_000_000n;
const MAX_INPUT_DEN = 1_000_000_000n;
const MAX_COMPOUND_PROD = MAX_INPUT_NUM * MAX_INPUT_DEN;
const HALF_PROD = (MAX_INPUT_NUM / 2n) * (MAX_INPUT_DEN / 2n);
const DMD_LIMITS = {
  queries: 32, vtms: 256, ingredients: 256, vmps: 512, amps: 512, ampps: 512,
  entities: 1024, links_per_vmp: 16, links: 2048, numerator: Number(MAX_INPUT_NUM), denominator: Number(MAX_INPUT_DEN), licence_ref: 128,
};
const IDENTIFIER_PATTERN = '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$';
const SCTID_PATTERN = '^[1-9][0-9]{5,17}$';
const DATE_PATTERN = '^[0-9]{8}$';
const SHA256_PATTERN = '^[a-f0-9]{64}$';
const NO_CONTROL_PATTERN = '^[^\\u0000-\\u001f\\u007f]+$';

export const HONESTY_BOUNDARY = 'NHS clinical-safety-aligned design (DCB0129/0160); decision-support evidence — does not replace licensed clinical judgement or constitute a CSO-approved clinical safety case. Stateless Bring-Your-Own-Snapshot (BYOS) NHS dm+d medication hierarchy and exact-rational unit normalization over the submitted slice only. Resolves AMPP, AMP, VMP, VTM, and active ingredient SCTIDs and normalizes allowlisted UCUM strengths without floating-point rounding. Never computes clinical doses, checks allergies or interactions, recommends drug substitution, or silently remaps invalid or predecessor codes. Presencis bundles, retains and redistributes no dm+d or SNOMED CT release or descriptions. No PII or PHI permitted. Only the SHA-256 digest of the licence reference is returned. Tier A interoperability verification only. No medical-device or SaMD use, diagnosis or treatment recommendation.';

const units = {
  kg: ['ng', 10n ** 12n], g: ['ng', 10n ** 9n], mg: ['ng', 10n ** 6n], ug: ['ng', 1000n], ng: ['ng', 1n],
  L: ['uL', 10n ** 6n], mL: ['uL', 1000n], uL: ['uL', 1n],
  mol: ['umol', 10n ** 6n], mmol: ['umol', 1000n], umol: ['umol', 1n],
  d: ['min', 1440n], h: ['min', 60n], min: ['min', 1n], IU: ['IU', 1n], U: ['U', 1n], '1': ['1', 1n],
};
const unitNames = Object.keys(units);
const dimensions = new Map([
  ['ng', 'mass'], ['uL', 'volume'], ['umol', 'amount'], ['min', 'time'], ['IU', 'iu'], ['U', 'unit'], ['1', 'count'],
]);
const BASE_FACTORS = Object.freeze(Object.fromEntries([...dimensions.keys()].map(base => {
  const factors = Object.values(units).filter(([unitBase]) => unitBase === base).map(([, factor]) => factor);
  return [base, Object.freeze(factors)];
})));
const tables = [
  ['vtms', 'vtm', 'vtm_id'], ['ingredients', 'ingredient', 'isid'], ['vmps', 'vmp', 'vpid'],
  ['amps', 'amp', 'apid'], ['ampps', 'ampp', 'appid'],
];
const STAGE2_FINDINGS = [
  'ambiguous_entity_code', 'dangling_vtm_reference', 'dangling_ingredient_reference', 'duplicate_vmp_ingredient',
  'dangling_vmp_reference', 'dangling_amp_reference', 'ampp_vmp_mismatch', 'vpidprev_self_reference', 'vpidprev_cycle',
];
const STAGE3_FINDINGS = [
  'code_not_in_snapshot', 'invalid_code_in_chain', 'unit_incommensurable', 'strength_mismatch',
  'multi_ingredient_strength_ambiguous', 'vmp_missing_ingredients_for_strength', 'discontinued_product_in_chain',
  'no_vtm_assigned', 'vpidprev_redirect_present',
];
const DIGEST_MISMATCH = 'snapshot_digest_mismatch';
const INVALID_HIERARCHY = 'refuse_invalid_hierarchy';
const REFUSAL_STATUS = new Map([
  ['code_not_in_snapshot', 'unmapped_code'],
  ['invalid_code_in_chain', 'refuse_invalid_concept'],
  ['unit_incommensurable', 'refuse_unit_incommensurable'],
  ['vmp_missing_ingredients_for_strength', 'refuse_unit_incommensurable'],
  ['multi_ingredient_strength_ambiguous', 'refuse_unit_incommensurable'],
  ['strength_mismatch', 'refuse_strength_mismatch'],
]);

const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const sorted = values => [...values].sort(compare);
const minBigInt = (a, b) => a < b ? a : b;
const unique = values => new Set(values).size === values.length;
const isList = (value, min, max) => Array.isArray(value) && value.length >= min && value.length <= max;
const isInteger = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
const sameList = (value, expected) => Array.isArray(value) && value.length === expected.length &&
  expected.every((entry, index) => value[index] === entry);
const ordered = values => values.every((value, index) => index === 0 || values[index - 1] < value);
const matches = (value, pattern) => typeof value === 'string' && pattern.exec(value)?.[0] === value;
const identifierPattern = new RegExp(IDENTIFIER_PATTERN, 'u');
const sctidPattern = new RegExp(SCTID_PATTERN, 'u');
const datePattern = new RegExp(DATE_PATTERN, 'u');
const licencePattern = new RegExp(NO_CONTROL_PATTERN, 'u');
const isIdentifier = value => matches(value, identifierPattern);

const VERHOEFF_D = [
  '0123456789', '1234067895', '2340178956', '3401289567', '4012395678',
  '5987604321', '6598710432', '7659821043', '8765932104', '9876543210',
];
const VERHOEFF_P = [
  '0123456789', '1576283094', '5803796142', '8916043527',
  '9453126870', '4286573901', '2793806415', '7046913258',
];

function isSctid(value) {
  if (!matches(value, sctidPattern) || !['00', '10'].includes(value.slice(-3, -1))) return false;
  let check = 0;
  for (let offset = 0; offset < value.length; offset++) {
    const digit = value[value.length - 1 - offset];
    check = VERHOEFF_D[check][VERHOEFF_P[offset % 8][digit]];
  }
  return check === '0';
}

function isDate(value) {
  if (!matches(value, datePattern)) return false;
  const year = Number(value.slice(0, 4)), month = Number(value.slice(4, 6)), day = Number(value.slice(6));
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  return year > 0 && date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
}

function hasFields(value, required, allowed, { isPlainObject }) {
  return isPlainObject(value) && required.every(key => Object.hasOwn(value, key)) &&
    Object.keys(value).every(key => allowed.includes(key));
}

const closedShape = (value, fields, helpers) => hasFields(value, fields, fields, helpers);

function gcd(a, b) {
  while (b !== 0n) [a, b] = [b, a % b];
  return a;
}

function sortRawLinks(links, canonicalize) {
  return links.sort(([a, left], [b, right]) => compare(a, b) || compare(canonicalize(left), canonicalize(right)));
}

function ratio(num, den) {
  const divisor = gcd(num, den);
  return { num: String(num / divisor), den: String(den / divisor) };
}

function normalize([num, den, unit, divisor = null, divisorDen, divisorUnit]) {
  const [base, factor] = units[unit];
  const normalizedNum = BigInt(num) * factor;
  if (divisor === null) {
    return { ...ratio(normalizedNum, BigInt(den)), canonical_unit: base, dimension: dimensions.get(base) };
  }
  const [divisorBase, divisorFactor] = units[divisorUnit];
  return {
    ...ratio(normalizedNum * BigInt(divisorDen), BigInt(den) * BigInt(divisor) * divisorFactor),
    canonical_unit: base + '/' + divisorBase,
    dimension: dimensions.get(base) + '/' + dimensions.get(divisorBase),
  };
}

function compareStrength({ submitted_strength: submitted, entity_type, invalid_codes, vpid, ingredients }) {
  if (submitted === null) return ['not_submitted', null];
  if (entity_type === null || invalid_codes.length) return ['not_evaluated', null];
  if (vpid === null) return ['unit_incommensurable', null];
  if (ingredients.length === 0) return ['vmp_missing_ingredients_for_strength', null];
  if (ingredients.length > 1) return ['multi_ingredient_strength_ambiguous', null];
  const { strength } = ingredients[0];
  if (submitted.dimension !== strength.dimension) return ['unit_incommensurable', null];
  const num = BigInt(submitted.num) * BigInt(strength.den);
  const den = BigInt(submitted.den) * BigInt(strength.num);
  return num === den ? ['match', null] : ['strength_mismatch', ratio(num, den)];
}

function itemDecision(item) {
  const [strength_comparison, submitted_to_vmp_ratio] = compareStrength(item);
  const blocking = item.entity_type === null ? 'code_not_in_snapshot'
    : item.invalid_codes.length ? 'invalid_code_in_chain' : strength_comparison;
  const status = REFUSAL_STATUS.get(blocking);
  const finding_codes = status ? [blocking] : [];
  if (item.discontinued_codes.length) finding_codes.push('discontinued_product_in_chain');
  if (item.vpid !== null && item.vtm_id === null) finding_codes.push('no_vtm_assigned');
  if (item.vpidprev_successor_vpids.length) finding_codes.push('vpidprev_redirect_present');
  return { strength_comparison, submitted_to_vmp_ratio, finding_codes,
    resolution_status: status ?? (finding_codes.length ? 'resolved_with_caution' : 'resolved') };
}

function summarize(items) {
  let resolved_count = 0, resolved_with_caution_count = 0, refused_count = 0;
  const ingredients = new Set(), refusals = new Set(), findings = new Set();
  for (const item of items) {
    for (const code of item.finding_codes) findings.add(code);
    if (item.resolution_status === 'resolved') resolved_count++;
    else if (item.resolution_status === 'resolved_with_caution') resolved_with_caution_count++;
    else {
      refused_count++;
      refusals.add(item.resolution_status);
      continue;
    }
    if (item.isid !== null) ingredients.add(item.isid);
    for (const { isid } of item.ingredients) ingredients.add(isid);
  }
  let verdict = 'resolved';
  if (refused_count === items.length) {
    const [status] = refusals;
    verdict = refusals.size > 1 ? 'refuse_normalization_failed' : status === 'unmapped_code' ? 'refuse_unmapped_code' : status;
  } else if (refused_count > 0) verdict = 'partial_resolution';
  return { verdict, resolved_count, resolved_with_caution_count, refused_count,
    canonical_ingredient_isids: sorted(ingredients), finding_codes: STAGE3_FINDINGS.filter(code => findings.has(code)) };
}

// Each node has a single predecessor. A walk joins a finished path, exits the map, or closes a cycle.
function hasCycle(predecessors) {
  const finished = new Set();
  for (const start of predecessors.keys()) {
    const visiting = new Set();
    let id = start;
    while (predecessors.has(id) && !finished.has(id)) {
      if (visiting.has(id)) return true;
      visiting.add(id);
      id = predecessors.get(id);
    }
    for (const id of visiting) finished.add(id);
  }
  return false;
}

const closed = (properties, optionalKeys = []) => ({
  type: 'object', properties, required: Object.keys(properties).filter(key => !optionalKeys.includes(key)), additionalProperties: false,
});
const array = (items, minItems, maxItems) => ({ type: 'array', items, minItems, maxItems });
const integer = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const enumeration = values => ({ type: 'string', enum: values });
const stringPattern = pattern => ({ type: 'string', pattern });
const flag = { type: 'boolean' };
const defaultFlag = { ...flag, default: false };
const identifier = { ...stringPattern(IDENTIFIER_PATTERN), maxLength: 128 };
const conceptId = {
  ...stringPattern(SCTID_PATTERN), allOf: [{ pattern: '(?:00|10)[0-9]$' }],
  description: 'Concept SCTID with a valid Verhoeff check digit.',
};
const date = { ...stringPattern(DATE_PATTERN), description: 'Gregorian YYYYMMDD date in years 0001 through 9999.' };
const digest = stringPattern(SHA256_PATTERN);
const allowedUnit = enumeration(unitNames);
const numerator = integer(1, DMD_LIMITS.numerator);
const denominator = { ...integer(1, DMD_LIMITS.denominator), default: 1 };
const denominatorKeys = ['denominator_num', 'denominator_den', 'denominator_unit'];
const strengthInput = {
  ...closed({
    numerator_num: numerator, numerator_den: denominator, numerator_unit: allowedUnit,
    denominator_num: numerator, denominator_den: denominator, denominator_unit: allowedUnit,
  }, ['numerator_den', ...denominatorKeys]),
  anyOf: [
    { required: ['denominator_num', 'denominator_unit'] },
    { not: { anyOf: denominatorKeys.map(key => ({ required: [key] })) } },
  ],
};
const packInput = closed({ num: numerator, den: denominator, unit: allowedUnit }, ['den']);
const queryInput = closed({ item_id: identifier, code: conceptId, submitted_strength: strengthInput }, ['submitted_strength']);
const linkInput = closed({ isid: conceptId, strength: strengthInput });
const snapshotInput = closed({
  effective_time: date,
  vtms: array(closed({ vtm_id: conceptId, invalid: defaultFlag }, ['invalid']), 0, DMD_LIMITS.vtms),
  ingredients: array(closed({ isid: conceptId, invalid: defaultFlag }, ['invalid']), 0, DMD_LIMITS.ingredients),
  vmps: array(closed({
    vpid: conceptId, vtm_id: conceptId, vpidprev: conceptId, invalid: defaultFlag,
    ingredients: array(linkInput, 0, DMD_LIMITS.links_per_vmp),
  }, ['vtm_id', 'vpidprev', 'invalid', 'ingredients']), 1, DMD_LIMITS.vmps),
  amps: array(closed({ apid: conceptId, vpid: conceptId, invalid: defaultFlag, discontinued: defaultFlag },
    ['invalid', 'discontinued']), 0, DMD_LIMITS.amps),
  ampps: array(closed({
    appid: conceptId, apid: conceptId, vpid: conceptId, pack_size: packInput, invalid: defaultFlag, discontinued: defaultFlag,
  }, ['pack_size', 'invalid', 'discontinued']), 0, DMD_LIMITS.ampps),
}, ['effective_time', 'vtms', 'ingredients', 'amps', 'ampps']);

function freezeTree(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) freezeTree(child);
    Object.freeze(value);
  }
  return value;
}

const inputSchema = closed({
  query_id: identifier, edition_id: identifier, queries: array(queryInput, 1, DMD_LIMITS.queries), dmd_snapshot: snapshotInput,
  expected_snapshot_sha256: digest, licence_ref: {
    ...stringPattern('^(?=[\\s\\S]*\\S)' + NO_CONTROL_PATTERN.slice(1)), minLength: 1, maxLength: DMD_LIMITS.licence_ref,
    description: 'Non-personal single-line reference.',
  },
}, ['expected_snapshot_sha256', 'licence_ref']);

const syntheticVtm = '987654321001007', syntheticIngredient = '987654321002102', syntheticVmp = '987654321003005';
const syntheticAmp = '987654321004101', syntheticAmpp = '987654321005003';
const referenceStrength = { numerator_num: 500, numerator_unit: 'mg' };
const matchedStrength = { numerator_num: 1, numerator_den: 2, numerator_unit: 'g' };
const G1_SNAPSHOT = freezeTree({
  effective_time: '20240229',
  vtms: [{ vtm_id: syntheticVtm }], ingredients: [{ isid: syntheticIngredient }],
  vmps: [{ vpid: syntheticVmp, vtm_id: syntheticVtm, ingredients: [{ isid: syntheticIngredient, strength: referenceStrength }] }],
  amps: [{ apid: syntheticAmp, vpid: syntheticVmp }],
  ampps: [{ appid: syntheticAmpp, apid: syntheticAmp, vpid: syntheticVmp, pack_size: { num: 28, unit: '1' } }],
});
export const G1_SAMPLE = freezeTree({
  query_id: 'synthetic-query', edition_id: 'synthetic', dmd_snapshot: G1_SNAPSHOT,
  queries: [{ item_id: 'synthetic-item', code: syntheticAmpp, submitted_strength: matchedStrength }],
});
export const G1_CAUGHT_SAMPLE = freezeTree({
  ...G1_SAMPLE, queries: [{ ...G1_SAMPLE.queries[0], submitted_strength: { numerator_num: 500, numerator_unit: 'ug' } }],
});

const INVALID_BINDING = 'Signed dm+d receipt cannot bind to an invalid request.';
const BINDING_MISMATCH = 'Signed dm+d receipt disagrees with the submitted request.';

function demand(condition) {
  if (!condition) throw new TypeError(INVALID_BINDING);
}

function readInput(document, helpers) {
  function record(value, schema) {
    demand(hasFields(value, schema.required, Object.keys(schema.properties), helpers));
  }
  function number(value, max) {
    demand(isInteger(value, 1, max));
    return value;
  }
  function unit(value) {
    demand(typeof value === 'string' && Object.hasOwn(units, value));
    return value;
  }
  function concept(value) {
    demand(isSctid(value));
    return value;
  }
  const optional = (row, field, read, fallback = null) => Object.hasOwn(row, field) ? read(row[field]) : fallback;

  function strength(value) {
    record(value, strengthInput);
    const [num, den, code] = [
      number(value.numerator_num, DMD_LIMITS.numerator),
      optional(value, 'numerator_den', den => number(den, DMD_LIMITS.denominator), 1),
      unit(value.numerator_unit),
    ];
    const divisor = Object.hasOwn(value, 'denominator_num');
    demand(divisor === Object.hasOwn(value, 'denominator_unit') && (divisor || !Object.hasOwn(value, 'denominator_den')));
    return divisor ? [
      num, den, code, number(value.denominator_num, DMD_LIMITS.numerator),
      optional(value, 'denominator_den', den => number(den, DMD_LIMITS.denominator), 1), unit(value.denominator_unit),
    ] : [num, den, code, null, null, null];
  }

  function pack(value) {
    record(value, packInput);
    return [number(value.num, DMD_LIMITS.numerator),
      optional(value, 'den', den => number(den, DMD_LIMITS.denominator), 1), unit(value.unit)];
  }

  function links(value) {
    demand(isList(value, 0, DMD_LIMITS.links_per_vmp));
    const rawLinks = value.map(link => {
      record(link, linkInput);
      return [concept(link.isid), strength(link.strength)];
    });
    return sortRawLinks(rawLinks, helpers.canonicalize);
  }

  function readTable(snapshot, name, type, idField) {
    const rows = Object.hasOwn(snapshot, name) ? snapshot[name] : [];
    const { minItems, maxItems, items } = snapshotInput.properties[name];
    demand(isList(rows, minItems, maxItems));
    const entries = rows.map(row => {
      record(row, items);
      const id = concept(row[idField]);
      const { invalid = false, discontinued = false } = row;
      demand(typeof invalid === 'boolean' && typeof discontinued === 'boolean');
      if (type === 'vmp') return [id, optional(row, 'vtm_id', concept), optional(row, 'vpidprev', concept),
        invalid, optional(row, 'ingredients', links, [])];
      if (type === 'amp') return [id, concept(row.vpid), invalid, discontinued];
      if (type === 'ampp') return [id, concept(row.apid), concept(row.vpid), optional(row, 'pack_size', pack), invalid, discontinued];
      return [id, invalid];
    });
    demand(unique(entries.map(([id]) => id)));
    return entries.sort(([left], [right]) => compare(left, right));
  }

  record(document, inputSchema);
  const { query_id, edition_id, queries, dmd_snapshot, expected_snapshot_sha256 = null, licence_ref = null } = document;
  demand(isIdentifier(query_id) && isIdentifier(edition_id) && isList(queries, 1, DMD_LIMITS.queries));
  const parsedQueries = queries.map(query => {
    record(query, queryInput);
    demand(isIdentifier(query.item_id));
    return { item_id: query.item_id, code: concept(query.code), strength: optional(query, 'submitted_strength', strength) };
  });
  demand(unique(parsedQueries.map(query => query.item_id)));
  record(dmd_snapshot, snapshotInput);
  const effective_time = dmd_snapshot.effective_time ?? null;
  demand(!Object.hasOwn(dmd_snapshot, 'effective_time') || isDate(effective_time));
  demand(!Object.hasOwn(document, 'expected_snapshot_sha256') || helpers.isLowerHex(expected_snapshot_sha256, 64));
  demand(!Object.hasOwn(document, 'licence_ref') ||
    (matches(licence_ref, licencePattern) && [...licence_ref].length <= DMD_LIMITS.licence_ref && licence_ref.trim() !== ''));

  const rows = Object.fromEntries(tables.map(([name, type, id]) => [name, readTable(dmd_snapshot, name, type, id)]));
  const vmp_ingredient_count = rows.vmps.reduce((total, [, , , , links]) => total + links.length, 0);
  demand(Object.values(rows).reduce((total, entries) => total + entries.length, 0) <= DMD_LIMITS.entities &&
    vmp_ingredient_count <= DMD_LIMITS.links);
  return { query_id, edition_id, effective_time, expected_snapshot_sha256, licence_ref,
    queries: parsedQueries, rows, vmp_ingredient_count };
}

function inspectHierarchy(rows) {
  const types = new Map(), findings = new Set(), predecessors = new Map(), successors = new Map();
  const index = Object.fromEntries(tables.map(([name, type]) => {
    const byId = new Map();
    for (const [id, ...fields] of rows[name]) {
      if (types.has(id)) findings.add('ambiguous_entity_code');
      types.set(id, type);
      byId.set(id, fields);
    }
    return [type, byId];
  }));
  for (const [vpid, [vtmId, previous, , links]] of index.vmp) {
    if (vtmId !== null && !index.vtm.has(vtmId)) findings.add('dangling_vtm_reference');
    const ids = links.map(([isid]) => isid);
    if (ids.some(isid => !index.ingredient.has(isid))) findings.add('dangling_ingredient_reference');
    if (!unique(ids)) findings.add('duplicate_vmp_ingredient');
    if (previous === vpid) findings.add('vpidprev_self_reference');
    else if (previous !== null) {
      predecessors.set(vpid, previous);
      if (!successors.has(previous)) successors.set(previous, []);
      successors.get(previous).push(vpid);
    }
  }
  for (const [vpid] of index.amp.values()) {
    if (!index.vmp.has(vpid)) findings.add('dangling_vmp_reference');
  }
  for (const [apid, vpid] of index.ampp.values()) {
    if (!index.vmp.has(vpid)) findings.add('dangling_vmp_reference');
    const amp = index.amp.get(apid);
    if (amp === undefined) findings.add('dangling_amp_reference');
    else if (amp[0] !== vpid) findings.add('ampp_vmp_mismatch');
  }
  if (hasCycle(predecessors)) findings.add('vpidprev_cycle');
  return { types, index, successors, findings: STAGE2_FINDINGS.filter(code => findings.has(code)) };
}

function resolve({ item_id, code, strength }, { types, index, successors }) {
  const entity_type = types.get(code) ?? null;
  const appid = entity_type === 'ampp' ? code : null;
  const [ampRef = null, , pack = null, amppInvalid, amppDiscontinued] = index.ampp.get(appid) ?? [];
  const apid = entity_type === 'amp' ? code : ampRef;
  const [vmpRef = null, ampInvalid, ampDiscontinued] = index.amp.get(apid) ?? [];
  const vpid = entity_type === 'vmp' ? code : vmpRef;
  const [vtmRef = null, vpidprev = null, vmpInvalid, links = []] = index.vmp.get(vpid) ?? [];
  const vtm_id = entity_type === 'vtm' ? code : vtmRef;
  const isid = entity_type === 'ingredient' ? code : null;
  const invalid = [
    [appid, amppInvalid], [apid, ampInvalid], [vpid, vmpInvalid], [vtm_id, index.vtm.get(vtm_id)?.[0]],
    ...[isid, ...links.map(([id]) => id)].map(id => [id, index.ingredient.get(id)?.[0]]),
  ];
  const discontinued = [[appid, amppDiscontinued], [apid, ampDiscontinued]];
  const hintKey = entity_type === null ? code : vpid;
  const item = {
    item_id, code, entity_type, appid, apid, vpid, vtm_id, isid, vpidprev,
    ingredients: links.map(([isid, raw]) => ({ isid, strength: normalize(raw) })),
    pack_size: pack === null ? null : normalize(pack),
    submitted_strength: strength === null ? null : normalize(strength),
    invalid_codes: sorted(invalid.filter(([, flag]) => flag).map(([id]) => id)),
    discontinued_codes: sorted(discontinued.filter(([, flag]) => flag).map(([id]) => id)),
    vpidprev_successor_vpids: successors.get(hintKey) ?? [],
  };
  return { ...item, ...itemDecision(item) };
}

function refuseSnapshot(verdict, findingCodes, queryCount) {
  return { verdict, finding_codes: findingCodes, items: [], canonical_ingredient_isids: [],
    resolved_count: 0, resolved_with_caution_count: 0, refused_count: queryCount };
}

function snapshotHash(edition_id, effective_time, rows, { canonicalize, sha256Hex }) {
  return sha256Hex(SNAPSHOT_DOMAIN + canonicalize({ schema: SNAPSHOT_SCHEMA, edition_id, effective_time, ...rows }));
}

function replay(document, canonicalBody, helpers) {
  const { sha256Hex } = helpers;
  const { query_id, edition_id, effective_time, queries, rows, vmp_ingredient_count, expected_snapshot_sha256, licence_ref } =
    readInput(document, helpers);
  const snapshot_sha256 = snapshotHash(edition_id, effective_time, rows, helpers);
  const snapshot_digest_matched = expected_snapshot_sha256 === null ? null : expected_snapshot_sha256 === snapshot_sha256;
  const base = {
    kind: KIND, schema: SCHEMA, doc_sha256: sha256Hex(canonicalBody), snapshot_sha256,
    query_id, edition_id, effective_time, expected_snapshot_sha256, snapshot_digest_matched,
    licence_attestation_sha256: licence_ref === null ? null : sha256Hex(licence_ref),
    query_count: queries.length, vmp_ingredient_count,
    ...Object.fromEntries(tables.map(([name, type]) => [type + '_count', rows[name].length])),
    honesty_boundary: HONESTY_BOUNDARY,
  };
  if (snapshot_digest_matched === false) {
    return { ...base, ...refuseSnapshot('refuse_snapshot_digest_mismatch', [DIGEST_MISMATCH], queries.length) };
  }
  const hierarchy = inspectHierarchy(rows);
  if (hierarchy.findings.length) {
    return { ...base, ...refuseSnapshot(INVALID_HIERARCHY, hierarchy.findings, queries.length) };
  }
  const items = queries.map(query => resolve(query, hierarchy));
  return { ...base, items, ...summarize(items) };
}

const COUNT_RANGES = {
  query_count: [1, DMD_LIMITS.queries],
  ...Object.fromEntries(tables.map(([name, type]) => [type + '_count', [type === 'vmp' ? 1 : 0, DMD_LIMITS[name]]])),
  vmp_ingredient_count: [0, DMD_LIMITS.links],
  resolved_count: [0, DMD_LIMITS.queries],
  resolved_with_caution_count: [0, DMD_LIMITS.queries],
  refused_count: [0, DMD_LIMITS.queries],
};
const ENTITY_COUNTS = tables.map(([, type]) => type + '_count');
const DETERMINISTIC_FIELDS = [
  'kind', 'schema', 'doc_sha256', 'snapshot_sha256', 'query_id', 'edition_id', 'effective_time',
  'licence_attestation_sha256', 'expected_snapshot_sha256', 'snapshot_digest_matched',
  ...Object.keys(COUNT_RANGES), 'items', 'canonical_ingredient_isids', 'finding_codes', 'verdict', 'honesty_boundary',
];
const SIGNATURE_FIELDS = ['ed25519', 'ml_dsa_65'];
const RECEIPT_FIELDS = [...DETERMINISTIC_FIELDS, 'observed_at', 'attestation_tier', 'production_audit_eligible',
  'key_id', 'receipt_sha256', 'signatures'];
const ALLOWED_RECEIPT_FIELDS = [...RECEIPT_FIELDS, 'tenant_id'];
const ITEM_FIELDS = [
  'item_id', 'code', 'entity_type', 'appid', 'apid', 'vpid', 'vtm_id', 'isid', 'vpidprev', 'ingredients', 'pack_size',
  'submitted_strength', 'strength_comparison', 'submitted_to_vmp_ratio', 'invalid_codes', 'discontinued_codes',
  'vpidprev_successor_vpids', 'finding_codes', 'resolution_status',
];
const PRIMARY_FIELDS = new Map(tables.map(([, type, id]) => [type, id]));
const POSITIVE_DECIMAL = /^[1-9][0-9]{0,66}$/u;
const decimalLimit = power => '1' + '0'.repeat(power);
const PACK_NUM_LIMIT = decimalLimit(24);
const PACK_DEN_LIMIT = decimalLimit(9);
const QUANTITY_LIMIT = decimalLimit(33);
const RATIO_LIMIT = decimalLimit(66);
const QUANTITY_FIELDS = ['num', 'den', 'canonical_unit', 'dimension'];
const RATIO_FIELDS = ['num', 'den'];
const TENANT_ID = /^(?!pub_)[A-Za-z0-9_.-]{1,128}$/u;
const UTC_TIME = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]+)?Z$/u;

const validReceiptShape = (receipt, helpers) => hasFields(receipt, RECEIPT_FIELDS, ALLOWED_RECEIPT_FIELDS, helpers);

function bind(document, canonicalBody, helpers) {
  const { canonicalize, parseJsonStrict, maxBodyBytes } = helpers;
  let expected;
  try {
    demand(typeof canonicalBody === 'string' && Buffer.byteLength(canonicalBody, 'utf8') <= maxBodyBytes &&
      canonicalize(document) === canonicalBody);
    expected = canonicalize(replay(parseJsonStrict(canonicalBody, { exactNumbers: true }), canonicalBody, helpers));
  } catch {
    return () => INVALID_BINDING;
  }
  return receipt => {
    try {
      if (validReceiptShape(receipt, helpers)) {
        const actual = Object.fromEntries(DETERMINISTIC_FIELDS.map(key => [key, receipt[key]]));
        if (canonicalize(actual) === expected) return null;
      }
    } catch {
      // A malformed receipt cannot answer the request.
    }
    return BINDING_MISMATCH;
  };
}

function receiptHeader(receipt, helpers) {
  if (!validReceiptShape(receipt, helpers)) return false;
  const { isLowerHex } = helpers;
  const { attestation_tier: tier, signatures, observed_at, expected_snapshot_sha256: pin } = receipt;
  const instant = typeof observed_at === 'string' ? UTC_TIME.exec(observed_at) : null;
  const keyed = ['sandbox_key', 'test_billing_sandbox', 'licensed_tier1'].includes(tier);
  const tenantMatches = keyed ? matches(receipt.tenant_id, TENANT_ID) : !Object.hasOwn(receipt, 'tenant_id');
  const nullableDigest = value => value === null || isLowerHex(value, 64);
  return receipt.kind === KIND && receipt.schema === SCHEMA && receipt.honesty_boundary === HONESTY_BOUNDARY &&
    isIdentifier(receipt.query_id) && isIdentifier(receipt.edition_id) &&
    (receipt.effective_time === null || isDate(receipt.effective_time)) &&
    [receipt.doc_sha256, receipt.snapshot_sha256, receipt.key_id, receipt.receipt_sha256].every(value => isLowerHex(value, 64)) &&
    nullableDigest(receipt.licence_attestation_sha256) && nullableDigest(pin) &&
    receipt.snapshot_digest_matched === (pin === null ? null : pin === receipt.snapshot_sha256) &&
    (keyed || tier === 'public_sandbox') && tenantMatches &&
    receipt.production_audit_eligible === (tier === 'licensed_tier1') &&
    instant !== null && instant[0] === observed_at && isDate(instant.slice(1, 4).join('')) &&
    closedShape(signatures, SIGNATURE_FIELDS, helpers) &&
    isLowerHex(signatures.ed25519, 128) && isLowerHex(signatures.ml_dsa_65, 6618);
}

function boundedDecimal(value, max) {
  return matches(value, POSITIVE_DECIMAL) && (value.length < max.length || (value.length === max.length && value <= max));
}

function reduced(value, maxNum, maxDen) {
  return boundedDecimal(value.num, maxNum) && boundedDecimal(value.den, maxDen) &&
    gcd(BigInt(value.num), BigInt(value.den)) === 1n;
}

const PRIME_WITNESSES = [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n];

function modularPower(base, exponent, modulus) {
  let result = 1n;
  while (exponent > 0n) {
    if ((exponent & 1n) === 1n) result = result * base % modulus;
    base = base * base % modulus;
    exponent >>= 1n;
  }
  return result;
}

// These Miller–Rabin witnesses are deterministic through MAX_COMPOUND_PROD.
function isPrime(value) {
  if (value < 2n) return false;
  for (const witness of PRIME_WITNESSES) {
    if (value % witness === 0n) return value === witness;
  }
  const minusOne = value - 1n;
  let odd = minusOne, shifts = 0;
  while ((odd & 1n) === 0n) {
    odd >>= 1n;
    shifts++;
  }
  return PRIME_WITNESSES.every(witness => {
    let power = modularPower(witness, odd, value);
    if (power === 1n) return true;
    for (let i = 0; i < shifts; i++) {
      if (power === minusOne) return true;
      power = power * power % value;
    }
    return false;
  });
}

const SMALL_PRIMES = (() => {
  const composite = new Uint8Array(1001);
  const primes = [];
  for (let candidate = 2; candidate < composite.length; candidate++) {
    if (composite[candidate]) continue;
    primes.push(BigInt(candidate));
    for (let multiple = candidate * candidate; multiple < composite.length; multiple += candidate) {
      composite[multiple] = 1;
    }
  }
  return primes;
})();

function pollardBrent(n) {
  // Trial division removed primes up to 1000. At c = p - 2 for the least
  // remaining prime p, the first difference is p * (p + 5) modulo n.
  // Every prime divisor of p + 5 is smaller than p, so that batch finds p.
  for (let c = 1n; ; c += 1n) {
    const step = value => (value * value + c) % n;
    let y = 2n;
    let divisor = 1n;
    let x = y, batchStart = y;
    // Retry long walks with a new constant. A first-batch split still fits.
    for (let span = 1; divisor === 1n && span <= 2 ** 20; span *= 2) {
      x = y;
      for (let i = 0; i < span; i++) y = step(y);
      for (let offset = 0; offset < span && divisor === 1n; offset += 128) {
        batchStart = y;
        let product = 1n;
        const batch = Math.min(128, span - offset);
        for (let i = 0; i < batch; i++) {
          y = step(y);
          product = product * (x > y ? x - y : y - x) % n;
        }
        divisor = gcd(product, n);
      }
    }
    if (divisor === n) {
      do {
        batchStart = step(batchStart);
        divisor = gcd(x > batchStart ? x - batchStart : batchStart - x, n);
      } while (divisor === 1n);
    }
    if (divisor > 1n && divisor < n) return divisor;
  }
}

function factorize(n) {
  const factors = new Map();
  const record = prime => factors.set(prime, (factors.get(prime) ?? 0) + 1);
  let remaining = n;
  for (const prime of SMALL_PRIMES) {
    if (prime * prime > remaining) break;
    while (remaining % prime === 0n) {
      record(prime);
      remaining /= prime;
    }
  }
  const pending = remaining === 1n ? [] : [remaining];
  while (pending.length > 0) {
    const value = pending.pop();
    if (isPrime(value)) {
      record(value);
    } else {
      const divisor = pollardBrent(value);
      pending.push(divisor, value / divisor);
    }
  }
  return factors;
}

function findBoundedDivisors(n, limitCount = 2) {
  const lower = (n + MAX_INPUT_NUM - 1n) / MAX_INPUT_NUM;
  const upper = minBigInt(n, MAX_INPUT_DEN);
  if (n > MAX_COMPOUND_PROD || lower > upper || limitCount <= 0) return [];
  if (limitCount === 1) {
    if (n <= MAX_INPUT_NUM) return [1n];
    if (isPrime(n)) return [];
  }
  if (lower === upper) return n % lower === 0n ? [lower] : [];

  let forcedNumerator = 1n;
  const smallFactors = [];
  for (const [prime, exponent] of factorize(n)) {
    if (prime > MAX_INPUT_DEN) forcedNumerator *= prime ** BigInt(exponent);
    else smallFactors.push([prime, exponent]);
  }
  if (forcedNumerator > MAX_INPUT_NUM) return [];

  smallFactors.sort(([a], [b]) => compare(b, a));
  const suffixMax = Array(smallFactors.length + 1).fill(1n);
  for (let i = smallFactors.length - 1; i >= 0; i--) {
    const [prime, exponent] = smallFactors[i];
    suffixMax[i] = suffixMax[i + 1] * prime ** BigInt(exponent);
  }
  const results = [];
  function search(index, current) {
    if (current * suffixMax[index] < lower) return;
    if (index === smallFactors.length) {
      results.push(current);
      return;
    }
    const [prime, exponent] = smallFactors[index];
    for (let power = 0, next = current; power <= exponent && next <= upper && results.length < limitCount;
      power++, next *= prime) {
      search(index + 1, next);
    }
  }
  search(0, 1n);
  return results;
}

function rawUnitRatio(num, den, factor, divisorFactor = 1n) {
  const rawNum = num * divisorFactor, rawDen = den * factor;
  const common = gcd(rawNum, rawDen);
  return [rawNum / common, rawDen / common];
}

function quantity(value, pack, helpers) {
  if (!closedShape(value, QUANTITY_FIELDS, helpers) || typeof value.canonical_unit !== 'string' ||
      value.canonical_unit.length > 9) return false;
  const bases = value.canonical_unit.split('/');
  const dims = bases.map(base => dimensions.get(base));
  if (bases.length > (pack ? 1 : 2) || !dims.every(Boolean) || value.dimension !== dims.join('/') ||
      !reduced(value, pack ? PACK_NUM_LIMIT : QUANTITY_LIMIT, pack ? PACK_DEN_LIMIT : QUANTITY_LIMIT)) return false;

  const num = BigInt(value.num), den = BigInt(value.den);
  const [base, divisorBase] = bases;
  if (bases.length === 1) {
    return BASE_FACTORS[base].some(factor => {
      const [a, b] = rawUnitRatio(num, den, factor);
      return a <= MAX_INPUT_NUM && b <= MAX_INPUT_DEN;
    });
  }
  return BASE_FACTORS[base].some(factor => BASE_FACTORS[divisorBase].some(divisorFactor => {
    const [p, q] = rawUnitRatio(num, den, factor, divisorFactor);
    // Cancelling a common scale from any solution leaves bounded factor pairs for p and q.
    return p <= MAX_COMPOUND_PROD && q <= MAX_COMPOUND_PROD &&
      findBoundedDivisors(p, 1).length > 0 && findBoundedDivisors(q, 1).length > 0;
  }));
}

function uniqueRawQuantity(value, pack) {
  const num = BigInt(value.num), den = BigInt(value.den);
  const [base, divisorBase] = value.canonical_unit.split('/');
  const entries = Object.entries(units);
  let tuple = null;
  if (divisorBase === undefined) {
    for (const [unit, [unitBase, factor]] of entries) {
      if (unitBase !== base) continue;
      const [a, b] = rawUnitRatio(num, den, factor);
      const maxScale = minBigInt(MAX_INPUT_NUM / a, MAX_INPUT_DEN / b);
      if (maxScale === 0n) continue;
      if (maxScale > 1n || tuple !== null) return null;
      tuple = [Number(a), Number(b), unit];
      if (!pack) tuple.push(null, null, null);
    }
    return tuple;
  }

  for (const [unit, [unitBase, factor]] of entries) {
    if (unitBase !== base) continue;
    for (const [divisorUnit, [unitDivisorBase, divisorFactor]] of entries) {
      if (unitDivisorBase !== divisorBase) continue;
      const [p, q] = rawUnitRatio(num, den, factor, divisorFactor);
      if (p > MAX_COMPOUND_PROD || q > MAX_COMPOUND_PROD) continue;
      const divisorDenominators = findBoundedDivisors(p);
      if (divisorDenominators.length === 0) continue;
      const numeratorDenominators = findBoundedDivisors(q);
      if (numeratorDenominators.length === 0) continue;
      if (tuple !== null || divisorDenominators.length > 1 || numeratorDenominators.length > 1) return null;

      // A product at most HALF_PROD has a factor that can be doubled.
      if (p <= HALF_PROD && q <= HALF_PROD) return null;
      // At least one product exceeds a quarter of the bound, so only scales 2 and 3 can fit.
      const maxScale = MAX_COMPOUND_PROD / (p > q ? p : q);
      for (let k = 2n; k <= maxScale; k += 1n) {
        if (findBoundedDivisors(k * p, 1).length > 0 && findBoundedDivisors(k * q, 1).length > 0) return null;
      }
      const [d] = divisorDenominators, [b] = numeratorDenominators;
      tuple = [Number(p / d), Number(b), unit, Number(q / b), Number(d), divisorUnit];
    }
  }
  return tuple;
}

function stage2Feasible(receipt) {
  const codes = receipt.finding_codes;
  if (!isList(codes, 1, STAGE2_FINDINGS.length) ||
      !sameList(codes, STAGE2_FINDINGS.filter(code => codes.includes(code)))) return false;
  const { vmp_count: vmps, amp_count: amps, ampp_count: ampps, vmp_ingredient_count: links } = receipt;
  const has = code => codes.includes(code);
  const duplicate = has('duplicate_vmp_ingredient');
  const danglingIngredient = has('dangling_ingredient_reference');
  const danglingVmp = has('dangling_vmp_reference');
  const danglingAmp = has('dangling_amp_reference');
  const mismatch = has('ampp_vmp_mismatch');
  const self = has('vpidprev_self_reference');
  const cycle = has('vpidprev_cycle');
  const nonemptyTables = ENTITY_COUNTS.filter(key => receipt[key] > 0).length;
  const maxDistinctLinks = vmps * Math.min(DMD_LIMITS.links_per_vmp, receipt.ingredient_count);
  return (!has('ambiguous_entity_code') || nonemptyTables >= 2) &&
    (!danglingIngredient || links >= 1) && (!duplicate || links >= 2) &&
    (danglingIngredient || links === 0 || (receipt.ingredient_count > 0 && (duplicate || links <= maxDistinctLinks))) &&
    (!danglingVmp || amps + ampps >= 1) &&
    (danglingAmp ? ampps >= 1 : amps > 0 || ampps === 0) &&
    (!mismatch || (amps >= 1 && ampps >= (danglingAmp ? 2 : 1) && (danglingVmp || vmps >= 2))) &&
    vmps >= Number(self) + 2 * Number(cycle);
}

function validItem(item, receipt, helpers) {
  if (!closedShape(item, ITEM_FIELDS, helpers)) return false;
  const { entity_type: type, appid, apid, vpid, vtm_id, isid, vpidprev, code, ingredients,
    invalid_codes, discontinued_codes, vpidprev_successor_vpids: successors, submitted_to_vmp_ratio: comparedRatio } = item;
  const primary = PRIMARY_FIELDS.get(type);
  const optionalId = value => value === null || isSctid(value);
  const hasProduct = ['ampp', 'amp', 'vmp'].includes(type);
  const hintKey = type === null ? code : vpid;
  if (!isIdentifier(item.item_id) || !isSctid(code) || (type !== null && (primary === undefined || item[primary] !== code)) ||
      ![appid, apid, vpid, vtm_id, isid, vpidprev].every(optionalId) ||
      (appid !== null) !== (type === 'ampp') || (apid !== null) !== (type === 'ampp' || type === 'amp') ||
      (vpid !== null) !== hasProduct || (isid !== null) !== (type === 'ingredient') ||
      (vtm_id !== null && !hasProduct && type !== 'vtm') ||
      (vpidprev !== null && (vpid === null || vpidprev === vpid)) ||
      (item.pack_size !== null && (appid === null || !quantity(item.pack_size, true, helpers))) ||
      (item.submitted_strength !== null && !quantity(item.submitted_strength, false, helpers)) ||
      !isList(ingredients, 0, hasProduct ? DMD_LIMITS.links_per_vmp : 0) ||
      !ingredients.every(link => closedShape(link, ['isid', 'strength'], helpers) &&
        isSctid(link.isid) && quantity(link.strength, false, helpers))) return false;
  const ingredientIds = ingredients.map(link => link.isid);
  const reached = [appid, apid, vpid, vtm_id, isid, ...ingredientIds].filter(id => id !== null);
  const ids = (list, max, accepts) => isList(list, 0, max) &&
    ordered(list) && list.every(value => isSctid(value) && accepts(value));
  if (!ordered(ingredientIds) || !ids(invalid_codes, 20, id => reached.includes(id)) ||
      !ids(discontinued_codes, 2, id => id === appid || id === apid) ||
      !ids(successors, hintKey === null ? 0 : receipt.vmp_count, id => id !== hintKey)) return false;

  const expected = itemDecision(item);
  const expectedRatio = expected.submitted_to_vmp_ratio;
  return item.strength_comparison === expected.strength_comparison && item.resolution_status === expected.resolution_status &&
    sameList(item.finding_codes, expected.finding_codes) &&
    (expectedRatio === null ? comparedRatio === null
      : closedShape(comparedRatio, RATIO_FIELDS, helpers) && reduced(comparedRatio, RATIO_LIMIT, RATIO_LIMIT) &&
        comparedRatio.num === expectedRatio.num && comparedRatio.den === expectedRatio.den);
}

function consistentEntities(receipt, helpers) {
  const { canonicalize } = helpers;
  const owners = new Map(), unmapped = new Set(), predecessors = new Map(), hints = new Map();
  const facts = Object.fromEntries(tables.map(([, type]) => [type, new Map()]));
  let observedLinks = 0;
  function claim(type, id) {
    if (unmapped.has(id) || (owners.has(id) && owners.get(id) !== type)) return false;
    owners.set(id, type);
    return true;
  }
  function agree(map, key, value) {
    if (map.has(key)) return map.get(key) === value;
    map.set(key, value);
    return true;
  }
  for (const item of receipt.items) {
    const { appid, apid, vpid, vtm_id, isid, vpidprev, ingredients, invalid_codes, discontinued_codes,
      vpidprev_successor_vpids: successors } = item;
    if (item.entity_type === null) {
      if (owners.has(item.code)) return false;
      unmapped.add(item.code);
    }
    const invalid = id => invalid_codes.includes(id);
    const discontinued = id => discontinued_codes.includes(id);
    const entries = [
      ['ampp', appid, [apid, vpid, item.pack_size, invalid(appid), discontinued(appid)]],
      ['amp', apid, [vpid, invalid(apid), discontinued(apid)]],
      ['vmp', vpid, [vtm_id, vpidprev, invalid(vpid), ingredients]],
      ['vtm', vtm_id, [invalid(vtm_id)]],
      ...[isid, ...ingredients.map(link => link.isid)].map(id => ['ingredient', id, [invalid(id)]]),
    ];
    if (vpid !== null && !facts.vmp.has(vpid)) observedLinks += ingredients.length;
    for (const [type, id, fields] of entries) {
      if (id === null) continue;
      if (!claim(type, id)) return false;
      const encoded = canonicalize(fields);
      const known = facts[type].get(id);
      if (known === undefined) facts[type].set(id, { encoded, fields });
      else if (known.encoded !== encoded) return false;
    }
    if (vpid !== null && !agree(predecessors, vpid, vpidprev)) return false;
    const hintKey = item.entity_type === null ? item.code : vpid;
    if (hintKey !== null) {
      const known = hints.get(hintKey);
      if (known !== undefined && !sameList(successors, known)) return false;
      hints.set(hintKey, successors);
      for (const successor of successors) {
        if (!claim('vmp', successor) || !agree(predecessors, successor, hintKey)) return false;
      }
    }
  }
  for (const [successor, previous] of predecessors) {
    if (hints.has(previous) && !hints.get(previous).includes(successor)) return false;
  }
  const counts = new Map();
  for (const type of owners.values()) counts.set(type, (counts.get(type) ?? 0) + 1);
  const uninspectedVmps = receipt.vmp_count - facts.vmp.size;
  const maxOtherLinks = uninspectedVmps * Math.min(DMD_LIMITS.links_per_vmp, receipt.ingredient_count);
  const feasible = tables.every(([, type]) => (counts.get(type) ?? 0) <= receipt[type + '_count']) &&
    observedLinks <= receipt.vmp_ingredient_count && receipt.vmp_ingredient_count <= observedLinks + maxOtherLinks &&
    (receipt.ampp_count === 0 || receipt.amp_count > 0) && !hasCycle(predecessors);
  if (!feasible) return false;

  if (observedLinks !== receipt.vmp_ingredient_count ||
      tables.some(([, type]) => facts[type].size !== receipt[type + '_count'])) return true;
  const rawRows = {};
  for (const [name, type] of tables) {
    const rows = facts[type];
    const entries = [];
    for (const id of sorted(rows.keys())) {
      const { fields } = rows.get(id);
      if (type === 'ampp' && fields[2] !== null) {
        const [apid, vpid, pack, invalid, discontinued] = fields;
        const rawPack = uniqueRawQuantity(pack, true);
        if (rawPack === null) return true;
        entries.push([id, apid, vpid, rawPack, invalid, discontinued]);
      } else if (type === 'vmp') {
        const [vtmId, previous, invalid, ingredients] = fields;
        const rawLinks = [];
        for (const { isid, strength } of ingredients) {
          const rawStrength = uniqueRawQuantity(strength, false);
          if (rawStrength === null) return true;
          rawLinks.push([isid, rawStrength]);
        }
        entries.push([id, vtmId, previous, invalid, sortRawLinks(rawLinks, canonicalize)]);
      } else {
        entries.push([id, ...fields]);
      }
    }
    rawRows[name] = entries;
  }
  return receipt.snapshot_sha256 === snapshotHash(receipt.edition_id, receipt.effective_time, rawRows, helpers);
}

function receiptDecision(receipt, helpers) {
  const { verdict, items, query_count, finding_codes, snapshot_digest_matched } = receipt;
  if (snapshot_digest_matched === false || verdict === 'refuse_snapshot_digest_mismatch' || verdict === INVALID_HIERARCHY) {
    const validStage = snapshot_digest_matched === false
      ? verdict === 'refuse_snapshot_digest_mismatch' && sameList(finding_codes, [DIGEST_MISMATCH])
      : verdict === INVALID_HIERARCHY && stage2Feasible(receipt);
    return validStage && isList(items, 0, 0) && isList(receipt.canonical_ingredient_isids, 0, 0) &&
      receipt.resolved_count === 0 && receipt.resolved_with_caution_count === 0 && receipt.refused_count === query_count;
  }
  if (!isList(items, 1, DMD_LIMITS.queries) || items.length !== query_count ||
      !items.every(item => validItem(item, receipt, helpers)) || !unique(items.map(item => item.item_id)) ||
      !consistentEntities(receipt, helpers)) return false;
  const expected = summarize(items);
  return verdict === expected.verdict && sameList(finding_codes, expected.finding_codes) &&
    sameList(receipt.canonical_ingredient_isids, expected.canonical_ingredient_isids) &&
    ['resolved_count', 'resolved_with_caution_count', 'refused_count'].every(key => receipt[key] === expected[key]);
}

const domain = 'Clinical & Healthcare Safety';
const scopeNote = 'Normalize medication identifiers and exact strengths over a caller-supplied NHS dm+d snapshot (BYOS).';
export default freezeTree({
  type: 'stateless', api: KIND, units: 3,
  catalog: {
    name: 'dm+d Medication Normalization', domain, note: scopeNote,
    limit: '32 queries, 1,024 entities, 2,048 ingredient links, 524,288 UTF-8 bytes',
  },
  release: { keywords: ['dmd', 'dmd-normalize', 'clinical-terminology', 'sctid'], scopeNote, capabilityDomain: domain },
  operations: [{
    path: '/v1/clinical/dmd-normalize', method: 'normalizeDmdMedication', tool: 'normalize_dmd_medication',
    command: 'normalize-dmd-medication', kind: KIND, schema: SCHEMA, label: 'dm+d medication normalization',
    parse: { exactNumbers: true, exactIntCode: INVALID_REQUEST, responseExactNumbers: true },
    echoes: ['query_id', 'edition_id'], optionalEchoes: ['expected_snapshot_sha256'], openObjects: [],
    documentSchema: { ...inputSchema, examples: [G1_SAMPLE, G1_CAUGHT_SAMPLE] },
    toolDescription: scopeNote,
    documentDescription: 'Queries and a bounded NHS dm+d snapshot slice for terminology interoperability. Use non-personal references.',
    cli: { help: 'normalize-dmd-medication <file|-> — Normalize NHS dm+d medication SCTIDs and strengths over a submitted BYOS snapshot.' },
    release: { exampleFile: 'dmd-normalize.json', fixedStatements: [HONESTY_BOUNDARY], boundary: HONESTY_BOUNDARY },
    bind,
    verifier: {
      graded: true,
      invariants: [
        { description: 'use the closed dm+d receipt shape and consistent commitments and grade', holds: receiptHeader },
        { description: 'derive the dm+d decision and counts from consistent hierarchy evidence', holds: receiptDecision },
      ],
      integers: [{
        description: 'use whole counts within the dm+d table, link and query bounds',
        holds: receipt => Object.entries(COUNT_RANGES).every(([key, [min, max]]) => isInteger(receipt[key], min, max)) &&
          ENTITY_COUNTS.reduce((total, key) => total + receipt[key], 0) <= DMD_LIMITS.entities &&
          receipt.vmp_ingredient_count <= DMD_LIMITS.links_per_vmp * receipt.vmp_count &&
          receipt.resolved_count + receipt.resolved_with_caution_count + receipt.refused_count === receipt.query_count,
      }],
      artifacts: [],
    },
  }],
});
