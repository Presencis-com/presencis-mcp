import {
  API, SCHEMA, HONESTY, fixedFalse, limits, objectiveFields, outcomes,
  decisionField, routingField, decisionDigest, routingDigest, decisionFormat, routingFormat,
} from './data-residency-enforce-schema.mjs';
import {
  bytes, custodyRecord, custodyTuple, findingOrder, interpretReplay, readReplay, scopeOrder,
} from './data-residency-enforce-interpret.mjs';

const optionIds = options => options.map(option => option.option_id);
const linkIds = links => links.map(link => link.link_id);

export function digest(value, helpers) {
  return helpers.sha256Hex(helpers.canonicalize(value));
}

function observedRoute(graph, checks, options, links) {
  const hops = options.map(checks.option);
  const transfers = options.map((option, index) => index === 0 ? checks.edge(null, null, option) :
    checks.edge(links[index - 1], options[index - 1], option));
  for (let index = 0; index < links.length; index++) {
    if (!graph.connecting(options[index], options[index + 1]).includes(links[index])) {
      throw new TypeError('Disconnected residency route');
    }
  }
  return {
    hop_assessments: hops.map(check => check.assessment),
    transfer_assessments: transfers.map(check => check.assessment),
    violations: [...hops, ...transfers].flatMap(check => check.findings).sort(findingOrder),
  };
}

function eligibleChoices(graph, checks) {
  const validOptions = new Set(), validLinks = new Set();
  const rejected_options = [], rejected_links = [];
  const { layers, connecting } = graph;
  for (const [index, layer] of layers.entries()) {
    for (const option of layer) {
      const optionFindings = checks.option(option).findings;
      const entryFindings = index === 0 ? checks.edge(null, null, option).findings : [];
      const first = [...optionFindings, ...entryFindings].sort(findingOrder)[0];
      if (first) rejected_options.push(first);
      else validOptions.add(option);
      if (index === 0) continue;
      for (const previous of layers[index - 1]) {
        for (const link of connecting(previous, option)) {
          const [failure] = checks.edge(link, previous, option).findings;
          if (failure) rejected_links.push(failure);
          else validLinks.add(link);
        }
      }
    }
  }
  return { validOptions, validLinks, rejected_options, rejected_links: rejected_links.sort(findingOrder) };
}

function preferredLink(links, original) {
  if (links.includes(original)) return original;
  return links.reduce((smallest, link) => link.link_id < smallest.link_id ? link : smallest);
}

function routeCost(options, links, graph) {
  const original = graph.proposed;
  const changedCustody = (option, index) => {
    const prior = custodyTuple(original[index]);
    return custodyTuple(option).some((value, position) => value !== prior[position]);
  };
  return [
    options.filter((option, index) => option !== original[index]).length,
    options.filter((option, index) => option.endpoint_id !== original[index].endpoint_id).length,
    options.filter(changedCustody).length,
    links.filter((link, index) => link !== graph.proposedLinks[index]).length,
    links.filter((_, index) => options[index].country !== options[index + 1].country).length,
  ];
}

function enumerate(graph, eligible) {
  const { layers } = graph;
  const { validOptions, validLinks } = eligible;
  const digits = Array(layers.length).fill(0);
  const combinations = layers.reduce((count, layer) => count * layer.length, 1);
  if (combinations > limits.vectors) throw new RangeError('Residency vector limit exceeded');

  let structural = 0, compliant = 0, best = null;
  for (let iteration = 0; iteration < combinations; iteration++) {
    const options = layers.map((layer, index) => layer[digits[index]]);
    for (let index = digits.length - 1; index >= 0; index--) {
      digits[index]++;
      if (digits[index] < layers[index].length) break;
      digits[index] = 0;
    }
    const pairs = options.slice(1).map((option, index) => graph.connecting(options[index], option));
    structural += pairs.reduce((count, links) => count * links.length, 1);
    if (!options.every(option => validOptions.has(option))) continue;

    const available = pairs.map(links => links.filter(link => validLinks.has(link)));
    const ways = available.reduce((count, links) => count * links.length, 1);
    if (ways === 0) continue;
    compliant += ways;

    // For this vector the first three costs, and physical crossings, are fixed.
    // Choose each edge by changed-link cost, then by its numeric ID.
    const links = available.map((choices, index) => preferredLink(choices, graph.proposedLinks[index]));
    const costs = routeCost(options, links, graph);
    const tuple = [...costs, ...optionIds(options), ...linkIds(links)];
    const difference = best && tuple.findIndex((value, index) => value !== best.tuple[index]);
    if (!best || (difference >= 0 && tuple[difference] < best.tuple[difference])) {
      best = { options, links, costs, tuple };
    }
  }
  if (structural < 1 || structural > limits.routes || compliant > structural || (compliant > 0) !== Boolean(best)) {
    throw new RangeError('Residency route count is inconsistent');
  }
  return { structural, compliant, best };
}

function prefixProof(graph, eligibility, enumeration) {
  const { layers, connecting } = graph;
  const { validOptions, validLinks, rejected_options, rejected_links } = eligibility;
  const stage_frontiers = [];
  let previous = [];
  for (const [stage_index, layer] of layers.entries()) {
    const frontier = layer.map(option => {
      const eligible = validOptions.has(option);
      let structural_path_count = stage_index === 0 ? 1 : 0;
      let compliant_path_count = stage_index === 0 && eligible ? 1 : 0;
      for (const prefix of previous) {
        const edges = connecting(prefix.option, option);
        structural_path_count += prefix.structural_path_count * edges.length;
        if (eligible) {
          compliant_path_count += prefix.compliant_path_count * edges.filter(link => validLinks.has(link)).length;
        }
      }
      return { option, option_id: option.option_id, structural_path_count, compliant_path_count };
    });
    stage_frontiers.push({
      stage_index, options: frontier.map(({ option, ...counts }) => counts),
      reachable_option_ids: frontier.filter(entry => entry.compliant_path_count !== 0).map(entry => entry.option_id),
    });
    previous = frontier;
  }
  const structural_route_count = previous.reduce((sum, entry) => sum + entry.structural_path_count, 0);
  const compliant_route_count = previous.reduce((sum, entry) => sum + entry.compliant_path_count, 0);
  if (structural_route_count !== enumeration.structural || compliant_route_count !== enumeration.compliant) {
    throw new TypeError('Residency frontiers disagree with complete vectors');
  }
  return {
    stage_count: layers.length, option_count: graph.locations.size, link_count: graph.document.links.length,
    structural_route_count, compliant_route_count, stage_frontiers, rejected_options, rejected_links,
    first_empty_stage: stage_frontiers.find(row => row.reachable_option_ids.length === 0)?.stage_index ?? null,
  };
}

function reconstruct(graph, checks, best) {
  const stage_changes = [], link_changes = [];
  if (!best) return { stage_changes, link_changes, selected_route: null, objective: null };
  const { proposed, proposedLinks } = graph;
  const summarize = records => [...records].sort((a, b) => scopeOrder(a.regime, b.regime));
  for (let index = 0; index < best.options.length; index++) {
    const before = proposed[index], after = best.options[index];
    if (before !== after) stage_changes.push({
      stage_index: index, role: graph.document.stages[index].role, before_option_id: before.option_id,
      after_option_id: after.option_id, before_endpoint_id: before.endpoint_id, after_endpoint_id: after.endpoint_id,
      before_country: before.country, after_country: after.country,
      before_custody: custodyRecord(before), after_custody: custodyRecord(after),
    });
    if (index === 0 || proposedLinks[index - 1] === best.links[index - 1]) continue;
    const oldLink = proposedLinks[index - 1], newLink = best.links[index - 1];
    link_changes.push({
      transition_index: index - 1, before_link_id: oldLink.link_id, after_link_id: newLink.link_id,
      before_encrypted: oldLink.encrypted, after_encrypted: newLink.encrypted,
      before_basis_summary: summarize(oldLink.bases), after_basis_summary: summarize(newLink.bases),
    });
  }

  const restoredOptions = [...proposed], restoredLinks = [...proposedLinks];
  for (const change of stage_changes) restoredOptions[change.stage_index] =
    graph.layers[change.stage_index].find(option => option.option_id === change.after_option_id);
  for (const change of link_changes) {
    const index = change.transition_index;
    restoredLinks[index] = graph.connecting(restoredOptions[index], restoredOptions[index + 1])
      .find(link => link.link_id === change.after_link_id);
  }
  if (!restoredOptions.every((option, index) => option === best.options[index]) ||
      !restoredLinks.every((link, index) => link === best.links[index]) ||
      observedRoute(graph, checks, restoredOptions, restoredLinks).violations.length !== 0) {
    throw new TypeError('Residency route changes fail replay');
  }

  const selected_route = { option_ids: optionIds(restoredOptions), link_ids: linkIds(restoredLinks) };
  const objective = {
    ...Object.fromEntries(objectiveFields.map((field, index) => [field, best.costs[index]])),
    selected_option_id_sequence: selected_route.option_ids, selected_link_id_sequence: selected_route.link_ids,
  };
  return { stage_changes, link_changes, selected_route, objective };
}

export function replayResidency(document, helpers) {
  const graph = readReplay(document, helpers.canonicalize);
  const checks = interpretReplay(graph);
  const eligible = eligibleChoices(graph, checks);
  const enumeration = enumerate(graph, eligible);
  const search_proof = prefixProof(graph, eligible, enumeration);
  const { best } = enumeration;
  const repair = reconstruct(graph, checks, best);
  const assessment = observedRoute(graph, checks, graph.proposed, graph.proposedLinks);
  const violation_count = assessment.violations.length;
  const routing_status = violation_count === 0 ? outcomes[0] : best ? outcomes[1] : outcomes[2];
  if (violation_count > limits.findings || (!violation_count && (!best || best.costs.slice(0, 4).some(Boolean)))) {
    throw new TypeError('Residency outcome is inconsistent');
  }

  const identity = { evaluated_at: document.evaluated_at, policy_version: document.policy_version, doc_sha256: digest(document, helpers) };
  const boundary = { ...fixedFalse, honesty_boundary: HONESTY };
  const proposed = { proposed_option_ids: optionIds(graph.proposed), proposed_link_ids: linkIds(graph.proposedLinks) };
  const { classification } = checks;
  const { effective_sensitivity, subject_jurisdictions, effective_regimes, classification_flags } = classification;
  const decision = violation_count ? 'block' : 'allow';
  const residencyDecision = {
    ...identity, ...boundary, ...proposed, ...assessment, format: decisionFormat,
    classification, subject_jurisdictions, effective_regimes, decision, violation_count,
  };
  const routingPlan = {
    ...identity, ...boundary, ...proposed, ...repair, format: routingFormat, routing_status,
    search_proof, selected_route_violation_count: best ? 0 : null,
  };
  if (bytes(helpers.canonicalize(residencyDecision)) > limits.decision ||
      bytes(helpers.canonicalize(routingPlan)) > limits.routing) {
    throw new RangeError('Residency artifact exceeds publication limit');
  }
  const { stage_count, option_count, link_count, structural_route_count, compliant_route_count } = search_proof;
  const body = {
    ...identity, ...boundary, kind: API, schema: SCHEMA, replay_input: document,
    effective_sensitivity, classification_flags, effective_regimes, decision, routing_status,
    stage_count, option_count, link_count, structural_route_count, compliant_route_count, violation_count,
    selected_option_ids: repair.selected_route?.option_ids ?? null, selected_link_ids: repair.selected_route?.link_ids ?? null,
    objective: repair.objective, [decisionDigest]: digest(residencyDecision, helpers), [routingDigest]: digest(routingPlan, helpers),
  };
  return { body, artifacts: { [decisionField]: residencyDecision, [routingField]: routingPlan } };
}
