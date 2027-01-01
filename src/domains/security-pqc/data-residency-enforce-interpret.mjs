import {
  codes, documentSchema, europe, limits, matchesSchema, privacy, regimes, ruleIds, tiers,
} from './data-residency-enforce-schema.mjs';

export const bytes = value => new TextEncoder().encode(value).byteLength;
export const textOrder = (a, b) => a < b ? -1 : Number(a > b);
const orderedScopes = [...regimes, 'sovereign_restricted'];
export const scopeOrder = (a, b) => orderedScopes.indexOf(a) - orderedScopes.indexOf(b);
export const numericOrder = (a, b) => a - b;

function ensure(condition) {
  if (!condition) throw new TypeError('Invalid residency replay');
}
export const custodyTuple = option => [option.key_custody, option.custody_ref, option.key_country, option.key_region_id];
export function custodyRecord(option) {
  const [key_custody, custody_ref, key_country, key_region_id] = custodyTuple(option);
  return { key_custody, custody_ref, key_country, key_region_id };
}

export function readReplay(document, canonicalize) {
  ensure(matchesSchema(document, documentSchema));
  ensure(bytes(canonicalize(document)) <= limits.input);
  const { stages, links, proposed_link_ids, entry_bases } = document;
  ensure(proposed_link_ids.length + 1 === stages.length);
  const locations = new Map();
  const identity = new Map();
  const remember = (namespace, id, fields) => {
    const key = namespace + ':' + id;
    const declaration = canonicalize(fields);
    ensure(!identity.has(key) || identity.get(key) === declaration);
    identity.set(key, declaration);
    return declaration;
  };

  let physicalSource;
  const layers = stages.map((stage, index) => {
    ensure(stage.role === 'source' ? index === 0 : index !== 0);
    if (index + 1 === stages.length) ensure(stage.role !== 'transit');
    const equivalents = new Set();
    return stage.options.map(option => {
      const { option_id, parent_countries, ...rest } = option;
      const parents = [...parent_countries].sort(textOrder);
      ensure(!locations.has(option_id));
      locations.set(option_id, index);
      const signature = canonicalize({ ...rest, parent_countries: parents });
      ensure(!equivalents.has(signature));
      equivalents.add(signature);
      if (option.tee.state === 'attested') ensure(option.tee.valid_from < option.tee.expires_at);
      remember('region', option.region_id, option.country);
      remember('region', option.key_region_id, option.key_country);
      remember('operator', option.operator_id, [option.group_id, option.operator_country]);
      remember('custody', option.custody_ref, custodyTuple(option));
      const owner = [option.country, option.region_id, option.operator_id, option.group_id, option.operator_country, parents];
      remember('endpoint', option.endpoint_id, owner);
      if (index === 0) {
        const source = canonicalize([option.endpoint_id, owner, option.encrypted_at_rest, option.tee]);
        physicalSource ??= source;
        ensure(source === physicalSource);
      }
      return option;
    }).sort((a, b) => numericOrder(a.option_id, b.option_id));
  });

  let basisCount = 0;
  const checkEvidence = records => {
    const present = new Set();
    for (const basis of records) {
      ensure(!present.has(basis.regime));
      present.add(basis.regime);
      if (basis.mechanism !== 'none') ensure(basis.valid_from < basis.expires_at);
      basisCount++;
    }
  };
  checkEvidence(entry_bases);
  const edges = new Map(), pairs = new Map();
  const pairKey = (from, to) => from * 256 + to;
  for (const link of links) {
    const { link_id, from_option_id, to_option_id, bases, encrypted } = link;
    ensure(!edges.has(link_id) && locations.has(from_option_id) &&
      locations.get(to_option_id) === locations.get(from_option_id) + 1);
    checkEvidence(bases);
    const key = pairKey(from_option_id, to_option_id);
    const connected = pairs.get(key) ?? [];
    const variant = canonicalize([...bases].sort((a, b) => scopeOrder(a.regime, b.regime)));
    ensure(connected.length < 2 && !connected.some(edge => edge.encrypted === encrypted &&
      canonicalize([...edge.bases].sort((a, b) => scopeOrder(a.regime, b.regime))) === variant));
    connected.push(link);
    pairs.set(key, connected);
    edges.set(link_id, link);
  }
  ensure(basisCount <= 48);
  const connecting = (from, to) => pairs.get(pairKey(from.option_id, to.option_id)) ?? [];
  const walk = (stageLists, direction) => {
    let reachable = stageLists[0];
    for (const layer of stageLists.slice(1)) {
      const next = layer.filter(option => reachable.some(neighbor =>
        (direction ? connecting(neighbor, option) : connecting(option, neighbor)).length !== 0));
      ensure(next.length === layer.length);
      reachable = next;
    }
  };
  walk(layers, true);
  walk([...layers].reverse(), false);

  const proposed = layers.map((layer, index) => {
    const option = layer.find(value => value.option_id === stages[index].proposed_option_id);
    ensure(option !== undefined);
    return option;
  });
  const proposedLinks = proposed_link_ids.map((id, index) => {
    const link = edges.get(id);
    ensure(connecting(proposed[index], proposed[index + 1]).includes(link));
    return link;
  });
  return { document, layers, connecting, locations, proposed, proposedLinks };
}

const europeanArea = new Set(europe);
const insideHome = (scope, country) => {
  if (scope === 'eu_gdpr') return europeanArea.has(country);
  return scope === 'uk_gdpr' ? country === 'GB' : country === 'CH';
};

function classify(document, origin) {
  const detected = new Set([document.sensitivity]);
  for (const indicator of document.payload_indicators ?? []) {
    switch (indicator) {
      case 'account_field':
        detected.add('regulated_financial');
        break;
      case 'diagnosis_field':
      case 'patient_id_field':
      case 'biometric_field':
        detected.add('special_category_phi');
        break;
      case 'sovereign_marking':
        detected.add('sovereign_restricted');
        break;
      default:
        detected.add('personal_pii');
    }
  }
  const effective_sensitivity = tiers.findLast(tier => detected.has(tier));
  const classification_flags = {
    contains_personal_data: detected.has('personal_pii') || detected.has('special_category_phi'),
    contains_financial_data: detected.has('regulated_financial'),
    contains_health_data: detected.has('special_category_phi'),
    sovereign_restricted: detected.has('sovereign_restricted'),
  };
  const subject_jurisdictions = [...document.subject_jurisdictions].sort(textOrder);
  const declared_regimes = regimes.filter(regime => document.regimes.includes(regime));
  const derived_regimes = Object.values(classification_flags).includes(true)
    ? privacy.filter(scope => insideHome(scope, origin) || subject_jurisdictions.some(code => insideHome(scope, code))) : [];
  return {
    declared_sensitivity: document.sensitivity, effective_sensitivity, classification_flags, subject_jurisdictions,
    declared_regimes, derived_regimes,
    effective_regimes: regimes.filter(scope => declared_regimes.includes(scope) || derived_regimes.includes(scope)),
  };
}

function violation(stage_index, option_id, link_id, rule, fields) {
  return { stage_index, option_id, link_id, rule_id: ruleIds[rule - 1], code: codes[rule - 1], ...fields };
}

export function findingOrder(a, b) {
  const differences = [
    a.stage_index - b.stage_index, a.option_id - b.option_id, (a.link_id ?? 0) - (b.link_id ?? 0),
    textOrder(a.rule_id, b.rule_id), scopeOrder(a.regime, b.regime),
    textOrder((a.implicated_countries ?? []).join(','), (b.implicated_countries ?? []).join(',')),
  ];
  return differences.find(value => value !== 0) ?? 0;
}

function ruleIdsOf(findings) {
  return ruleIds.filter(rule => findings.some(finding => finding.rule_id === rule));
}

function evidenceState(at, { valid_from, expires_at }) {
  if (expires_at <= at) return 'expired';
  return valid_from <= at ? 'active' : 'not_yet_valid';
}

function localFindings(option, role, stage, policy) {
  const findings = [];
  const note = (rule, fields) => findings.push(violation(stage, option.option_id, null, rule, fields));
  const suppliers = [...new Set([...option.parent_countries, option.operator_country])].sort(textOrder);
  const exposed = suppliers.filter(code => !(code === option.country && policy.transfers.every(scope => insideHome(scope, code))));
  const customer = option.key_custody === 'customer_hsm_local';
  const controlled = customer || option.key_custody === 'sovereign_kms';
  const tee = option.tee.state === 'attested' ? evidenceState(policy.at, option.tee) : option.tee.state;

  if (!policy.allowed.includes(option.country)) note(1);
  if (!option.encrypted_at_rest && role !== 'transit') note(4);
  if ((customer && option.key_region_id !== option.region_id) || (controlled && option.key_country !== option.country)) {
    note(5, { regime: null, required_country: option.country });
  }
  if (exposed.length > 0) {
    if (!controlled) note(6, { implicated_countries: exposed });
    if (policy.protectedData && !customer) note(8, { regime: null });
  }
  if (policy.requiresControlled && !controlled) note(7, { regime: null });
  for (const { scope, country } of policy.localization) {
    if (option.country !== country) note(2, { regime: scope, required_country: country });
    const foreign = suppliers.filter(code => code !== country);
    if (foreign.length > 0) note(3, { regime: scope, implicated_countries: foreign });
    if (option.key_country !== country) note(5, { regime: scope, required_country: country });
    if (scope === 'sovereign_restricted') {
      if (!customer) note(8, { regime: scope });
    } else if (!controlled) note(7, { regime: scope });
  }
  if (['processing', 'model_endpoint'].includes(role) && (policy.protectedData || policy.localization.length) &&
      tee === 'absent') note(9);
  if (tee === 'failed') note(10);
  if (tee === 'not_yet_valid') note(11, { valid_from: option.tee.valid_from });
  if (tee === 'expired') note(12, { expires_at: option.tee.expires_at });

  const { option_id, endpoint_id, region_id, country, operator_id, group_id, operator_country, encrypted_at_rest } = option;
  return {
    findings: findings.sort(findingOrder),
    assessment: {
      stage_index: stage, role, option_id, endpoint_id, region_id, country, operator_id, group_id, operator_country,
      parent_countries: [...option.parent_countries].sort(textOrder), exposed_countries: exposed,
      custody: custodyRecord(option), encrypted_at_rest, tee, compliant: findings.length === 0,
      rule_ids: ruleIdsOf(findings),
    },
  };
}

function transferFindings(from, to, link, index, policy) {
  const coordinates = { from_country: from?.country ?? null, to_country: to.country };
  const linkId = link === null ? null : link.link_id;
  const encrypted = link === null ? null : link.encrypted;
  const bases = link === null ? policy.entryBases : link.bases;
  const exporter = from === null ? policy.entryGroup : from.group_id;
  const findings = [], basis_assessments = [];
  if (encrypted === false) findings.push(violation(index, to.option_id, linkId, 13, coordinates));

  for (const scope of privacy) {
    const record = bases.find(candidate => candidate.regime === scope);
    const applies = policy.transfers.includes(scope);
    if (!record && !applies) continue;
    const required = applies && !insideHome(scope, to.country);
    const mechanism = record?.mechanism ?? 'none';
    const context = { ...coordinates, regime: scope, mechanism };
    const basisFindings = [];
    const note = (rule, fields) => basisFindings.push(violation(index, to.option_id, linkId, rule, { ...context, ...fields }));
    let validity;
    switch (mechanism) {
      case 'none':
        validity = required ? 'missing' : 'not_required';
        if (required) note(14);
        break;
      case 'scc_with_tia': {
        const accepted = scope === 'eu_gdpr' ? record.instrument === 'eu_scc' :
          scope === 'uk_gdpr' ? ['uk_idta', 'uk_addendum'].includes(record.instrument) : record.instrument === 'ch_terms';
        if (!accepted) note(18, { instrument: record.instrument });
        if (!record.tia_passed) note(19);
        break;
      }
      case 'bcr':
        if (exporter !== to.group_id) note(20, { exporter_group_id: exporter, importer_group_id: to.group_id });
        break;
    }
    if (mechanism !== 'none') {
      validity = evidenceState(policy.at, record);
      if (validity === 'not_yet_valid') note(15, { valid_from: record.valid_from });
      if (validity === 'expired') note(16, { expires_at: record.expires_at });
      if (!record.approved) note(17);
    }
    basis_assessments.push({ regime: scope, mechanism, required, validity, rule_ids: ruleIdsOf(basisFindings) });
    findings.push(...basisFindings);
  }
  return {
    findings: findings.sort(findingOrder),
    assessment: {
      stage_index: index, option_id: to.option_id, link_id: linkId, ...coordinates,
      crosses_country: from !== null && from.country !== to.country, encrypted, basis_assessments,
      compliant: findings.length === 0, rule_ids: ruleIdsOf(findings),
    },
  };
}

export function interpretReplay(graph) {
  const { document, layers, locations } = graph;
  const source = layers[0][0].country;
  const classification = classify(document, source);
  const { effective_regimes, classification_flags: flags } = classification;
  const localCountries = { us_fed: 'US', de_bsi_c5: 'DE', fr_secnum: 'FR', sovereign_restricted: source };
  const strictScopes = effective_regimes.filter(scope => Object.hasOwn(localCountries, scope));
  if (flags.sovereign_restricted) strictScopes.push('sovereign_restricted');
  const policy = {
    at: document.evaluated_at, allowed: document.allowed_countries,
    transfers: privacy.filter(scope => effective_regimes.includes(scope)),
    localization: strictScopes.map(scope => ({ scope, country: localCountries[scope] })),
    entryBases: document.entry_bases, entryGroup: document.entry_group_id,
    protectedData: Object.values(flags).includes(true),
    requiresControlled: flags.contains_health_data || flags.contains_financial_data,
  };

  const option = value => localFindings(value, document.stages[locations.get(value.option_id)].role,
    locations.get(value.option_id), policy);
  const edge = (link, from, to) => transferFindings(from, to, link, locations.get(to.option_id), policy);
  return { classification, option, edge };
}
