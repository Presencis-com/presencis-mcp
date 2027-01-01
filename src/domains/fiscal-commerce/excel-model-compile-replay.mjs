import { CURRENCY_EXPONENTS } from './obligation-netting-schema.mjs';
import { admit, bytes, compare, compareCells, insist, matchesShape, sorted } from './excel-model-compile-input.mjs';
import { graphFor } from './excel-model-compile-graph.mjs';
import { authorized, item, structural } from './excel-model-compile-repair.mjs';
import { simulate } from './excel-model-compile-evaluate.mjs';
import { normalizeDecimal } from './excel-model-compile-parser.mjs';
import {
  API, AUDIT, auditSchema, compiledSchema, FLAGS, HONESTY, IR, LIMITS, MAX_ARTIFACT, MAX_RESPONSE,
  receiptProperties, RESERVED_SEAL_BYTES, SCHEMA,
} from './excel-model-compile-schema.mjs';

const baseScenario = { id: 'BASE', overrides: [] };

function normalizeFindings(rows, canonicalize) {
  const keyed = new Map();
  for (const row of rows) {
    keyed.set(canonicalize(row), row);
    insist(keyed.size <= LIMITS.findings);
  }
  return [...keyed.values()].sort((a, b) =>
    compare(a.phase, b.phase) || compare(a.scenario ?? '', b.scenario ?? '') ||
    compareCells(a.cell ?? '', b.cell ?? '') || compare(a.code, b.code) ||
    compare(a.parameter ?? '', b.parameter ?? '') || compare(canonicalize(a.evidence), canonicalize(b.evidence)) ||
    compare(a.severity, b.severity));
}
export function replay(source, { canonicalize, sha256Hex }) {
  const hash = value => sha256Hex(canonicalize(value));
  const original = admit(source, canonicalize), beforeGraph = graphFor(original, source);
  const submitted = structural(original, beforeGraph, 'submitted');
  const before = simulate(source, original, beforeGraph, 'submitted', baseScenario);
  const { model, graph, applied, refused } = authorized(source, original, beforeGraph, submitted.proposals);
  const amended = structural(model, graph, 'effective');
  const base = simulate(source, model, graph, 'effective', baseScenario);
  const runs = [base, ...sorted(source.scenarios, 'id').map(scenario =>
    simulate(source, model, graph, 'effective', scenario, base.outcomes))];
  const scenarios = runs.slice(1).map(run => run.calculation);
  const proofs = runs.flatMap(run => run.proofs);
  const failed = proofs.reduce((count, proof) => count + Number(!proof.passed), 0);
  const executable = !graph.witnesses.length && !refused.length && !failed &&
    runs.every(run => run.calculation.errors.length === 0) && amended.findings.every(row => row.severity !== 'review');
  const verdict = executable ? applied.length ? 'repaired' : 'compiled' :
    graph.witnesses.length || refused.length || failed || runs.some(run => run.calculation.errors.length)
      ? 'blocked' : 'review_required';

  const findings = normalizeFindings([
    ...submitted.findings, ...before.findings, ...amended.findings, ...runs.flatMap(run => run.findings),
    ...refused.map(row => item('effective', 'repair_conflict', 'error', row.cell, null, [row.reason])),
  ], canonicalize);
  const parameters = sorted([...model.parameters].map(([name, value]) => ({ name, value: normalizeDecimal(value) })), 'name');
  const doc_sha256 = hash(source), exponent = CURRENCY_EXPONENTS[source.currency];
  const compiled_model = {
    schema: IR, model_id: source.model_id, currency: source.currency, minor_unit_exponent: exponent,
    source_sha256: doc_sha256, verdict, executable, parameters,
    output_definitions: [...source.outputs].sort((a, b) => compareCells(a.cell, b.cell)),
    execution_order: executable ? graph.order : [],
    program: executable ? graph.order.map(cell => {
      const { instructions, root } = graph.programs.get(cell);
      return { cell, dependencies: graph.dependencies.get(cell), instructions, root };
    }) : [],
    base_outputs: executable ? base.calculation.outputs : [],
  };
  const excel_execution_sha256 = hash({
    effective_parameters: parameters,
    effective_cells: graph.keys.map(cell => {
      const member = model.cells.get(cell);
      return member.formula === undefined ? { cell, value: normalizeDecimal(member.value) } : { cell, formula: member.formula };
    }),
    effective_base: base.calculation, scenarios, guardrail_proofs: proofs, applied_repairs: applied,
  });
  const compiled_model_sha256 = hash(compiled_model);
  const model_audit = {
    schema: AUDIT, model_id: source.model_id, source_sha256: doc_sha256,
    compiled_model_sha256, excel_execution_sha256, verdict, findings, cycle_witnesses: beforeGraph.witnesses,
    repair_candidates: submitted.proposals, applied_repairs: applied, refused_repairs: refused,
    submitted_base: before.calculation, effective_base: base.calculation, scenarios, guardrail_proofs: proofs,
    submitted_guardrail_proofs: before.proofs,
    drift_comparisons: [before, ...runs].flatMap(run => run.drift),
    unused_parameters: graph.unused, orphaned_parameters: graph.orphaned,
  };
  const receipt = {
    kind: API, schema: SCHEMA, doc_sha256, source, model_id: source.model_id, currency: source.currency, minor_unit_exponent: exponent,
    verdict, executable, cell_count: graph.keys.length, formula_count: graph.formulaCount, parameter_count: parameters.length,
    scenario_count: scenarios.length, repair_count: applied.length, finding_count: findings.length, failed_guardrail_count: failed,
    finding_codes: [...new Set(findings.map(row => row.code))].sort(compare), base_outputs: base.calculation.outputs,
    excel_execution_sha256, compiled_model_sha256, model_audit_sha256: hash(model_audit), ...FLAGS, honesty_boundary: HONESTY,
  };
  const business = Object.fromEntries(Object.keys(receiptProperties).map(key => [key, receipt[key]]));
  insist(Object.entries(receiptProperties).every(([key, spec]) => matchesShape(business[key], spec)));
  insist(matchesShape(compiled_model, compiledSchema) && matchesShape(model_audit, auditSchema));
  insist([compiled_model, model_audit].every(artifact => bytes(canonicalize(artifact)) <= MAX_ARTIFACT));
  insist(bytes(canonicalize({ receipt, compiled_model, model_audit })) + RESERVED_SEAL_BYTES <= MAX_RESPONSE);
  return { receipt, compiled_model, model_audit };
}
