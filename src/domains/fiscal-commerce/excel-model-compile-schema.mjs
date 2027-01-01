import { SUPPORTED_CURRENCIES } from './obligation-netting-schema.mjs';

const SHA256_PATTERN = '^[a-f0-9]{64}$';
const fixed = value => ({ type: typeof value, const: value });
const record = (properties, required = Object.keys(properties)) =>
  ({ type: 'object', properties, required, additionalProperties: false });
const choice = values => ({ type: 'string', enum: values });
const integer = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const array = (items, minItems, maxItems) => ({ type: 'array', items, minItems, maxItems });

export const API = 'excel_model_compile';
export const PATH = '/v1/finance/excel-model-compile';
export const SCHEMA = 'presencis-excel-model-compile-v1';
export const IR = 'presencis-excel-ir-v1';
export const AUDIT = 'presencis-excel-audit-v1';
export const INVALID = 'invalid_excel_model_compile_request';
export const UNSUPPORTED = 'excel_model_compile_unsupported_formula';
export const LIMIT = 'excel_model_compile_limit_exceeded';
export const UNAVAILABLE = 'excel_model_compile_receipt_unavailable';
export const MAX_RESPONSE = 131072;
export const MAX_ARTIFACT = 49152;
export const RESERVED_SEAL_BYTES = 8192;
export const LIMITS = Object.freeze({
  source: 16384, sheets: 4, cells: 64, parameters: 12, outputs: 8, formula: 192,
  formulaChars: 6144, tokens: 96, totalTokens: 768, depth: 12, nodes: 384, args: 8,
  rows: 999, columns: 52, range: 32, expanded: 256, references: 384, edges: 384,
  sumChecks: 8, repairs: 4, scenarios: 4, overrides: 8, guardrails: 4,
  periods: 12, findings: 512,
});
const list = (item, bound) => array(item, 0, LIMITS[bound]);
export const FUNCTIONS = [
  'SUM', 'AVERAGE', 'MIN', 'MAX', 'SUMPRODUCT', 'ROUND', 'ROUNDUP', 'ROUNDDOWN',
  'IF', 'AND', 'OR', 'NOT', 'ABS', 'IFERROR', 'NPV',
];
export const ARITHMETIC_ERRORS = ['division_by_zero', 'invalid_discount_rate'];
export const FINDINGS = [
  'unused_parameter', 'orphaned_parameter', 'hardcoded_override', 'ambiguous_formula_pattern',
  'truncated_sum', 'sum_boundary_mismatch', 'possible_truncated_sum', 'division_by_zero',
  'potential_division_by_zero', 'invalid_discount_rate', 'binary_float_drift', 'guardrail_breach',
  'guardrail_undefined', 'circular_reference', 'repair_conflict',
];
export const VERDICTS = ['compiled', 'repaired', 'review_required', 'blocked'];
export const FLAGS = {
  payment_initiated: false, funds_custodied: false, workbook_modified: false, external_data_accessed: false,
};
export const HONESTY = 'This calculation uses only the submitted cells, formulas, parameters and scenarios. It covers the supported formula subset and declared financial controls. It does not inspect an original workbook, confirm business assumptions, establish legal or tax compliance, or predict future outcomes. Repairs apply only to the returned model. No workbook was changed, payment initiated or funds held.';
export const HELP = 'Compile a bounded JSON export of spreadsheet cells, formulas, named inputs and financial controls. Apply authorized repairs and test independent scenarios. This accepts JSON only and does not open workbook containers, run macros, refresh data or follow links.';
export const DESCRIPTION = 'Use qualified selectors and decimal strings.';

export const text = (maxLength, minLength = 1) => ({ type: 'string', minLength, maxLength });
export const pattern = (body, max, min = 1) => ({ ...text(max, min), pattern: '^' + body + '$(?![\\s\\S])' });
export const matches = (value, spec) => typeof value === 'string' && new RegExp(spec.pattern, 'u').test(value);
export const id = pattern('[A-Za-z0-9][A-Za-z0-9._:-]{0,31}', 32);
export const caseId = { ...id, not: fixed('BASE') };
export const name = pattern('[A-Z][A-Z0-9_]{0,23}', 24);
const addressBody = '(?:A[A-Z]|[A-Z])[1-9][0-9]{0,2}';
const selectorBody = '[A-Z][A-Z0-9_]{0,23}!' + addressBody;
const address = pattern(addressBody, 5, 2);
export const selector = pattern(selectorBody, 30, 4);
const qualifiedRange = pattern(selectorBody + ':' + addressBody, 36, 7);
export const digest = { ...text(64, 64), pattern: SHA256_PATTERN };
export const decimal = pattern('(?!-0(?:\\.0+)?$)-?(?:0|[1-9][0-9]{0,17})(?:\\.[0-9]{1,8})?', 28);
export const formula = pattern('=[ -~]+', LIMITS.formula, 2);
export const format = choice(['money', 'decimal']);
export const currency = choice(SUPPORTED_CURRENCIES);
export const repairKind = choice(['restore_formula', 'extend_sum']);
export const guardKind = choice(['min_margin_bps', 'min_balance']);
export const guardBps = integer(0, 10000);
export const parameter = record({ name, value: decimal });
export const output = record({ cell: selector, format });
export const sumCheck = record({ cell: selector, expected: qualifiedRange });
export const repair = record({ kind: repairKind, cell: selector, expected_before: { oneOf: [decimal, formula] } });
export const guardrail = { oneOf: [
  record({ id: caseId, kind: fixed('min_margin_bps'), revenue: selector, cost: selector, minimum_bps: guardBps }),
  record({ id: caseId, kind: fixed('min_balance'), balance: selector, minimum: decimal }),
] };
const cell = { oneOf: [record({ address, value: decimal }), record({ address, formula })] };
export const request = {
  ...record({
    model_id: id, currency, parameters: list(parameter, 'parameters'),
    sheets: array(record({ name, cells: array(cell, 1, LIMITS.cells) }), 1, LIMITS.sheets),
    outputs: list(output, 'outputs'), sum_checks: list(sumCheck, 'sumChecks'),
    repairs: list(repair, 'repairs'),
    scenarios: array(record({ id: caseId, overrides: list(parameter, 'overrides') }), 0, LIMITS.scenarios),
    guardrails: list(guardrail, 'guardrails'),
  }),
  description: DESCRIPTION,
};
export const managed = pattern('dev_[A-Za-z0-9_.-]{1,120}', 124, 5);
export const standalone = pattern('(?!dev_)(?!pub[_:])[A-Za-z0-9_.-]{1,128}', 128);
export const keyedTiers = ['sandbox_key', 'test_billing_sandbox'];
const flag = { type: 'boolean' };
const exponent = integer(0, 3);
const verdict = choice(VERDICTS);
const phase = choice(['submitted', 'effective']);
const optional = schema => ({ oneOf: [schema, { type: 'null' }] });
const reason = choice([...ARITHMETIC_ERRORS, 'circular_reference']);
const signedInt = digits => pattern('(?:0|-?[1-9][0-9]{0,' + (digits - 1) + '})', digits + 1);
const result = record({
  numerator: signedInt(36), denominator: pattern('[1-9][0-9]{0,35}', 36), display: text(50),
});
const delta = { oneOf: [
  record({ status: fixed('ok'), value: result }),
  record({ status: fixed('unavailable'), reason: fixed('base_unavailable') }),
] };
const outputResult = { oneOf: [
  record({ ...output.properties, status: fixed('ok'), value: result, delta }, [...output.required, 'status', 'value']),
  record({ ...output.properties, status: fixed('unavailable'), reason }),
] };
const outputs = list(outputResult, 'outputs');
const calculation = status => record({
  status: fixed(status), scenario_id: id, overrides: list(parameter, 'overrides'), outputs,
  errors: array(record({ cell: selector, reason }), status === 'ok' ? 0 : 1, status === 'ok' ? 0 : LIMITS.cells),
});
const measured = { oneOf: [
  calculation('ok'), calculation('unavailable'),
  record({ status: fixed('refused'), scenario_id: id, reason: fixed('repair_conflict') }),
] };
const guard = { guardrail_id: id, scenario_id: id, kind: guardKind };
const proof = { oneOf: [
  record({ ...guard, status: fixed('ok'), lhs: signedInt(80), rhs: signedInt(80), comparison: fixed('>='), passed: flag }),
  record({ ...guard, status: fixed('undefined'), reason: choice([...reason.enum, 'nonpositive_revenue']), passed: fixed(false) }),
] };
const repairs = record({
  kind: repairKind, cell: selector, before: repair.properties.expected_before, after: formula,
  supporting_cells: array(selector, 1, LIMITS.range), evidence_code: choice(['hardcoded_override', 'truncated_sum']),
});
const index = integer(0, LIMITS.nodes - 1);
const args = (min, max = min) => array(index, min, max);
const instruction = (op, fields) => record({ op: fixed(op), ...fields });
const instructions = { oneOf: [
  instruction('decimal', { value: parameter.properties.value }),
  instruction('reference', { cell: selector }),
  instruction('parameter', { name }),
  instruction('range', { cells: array(selector, 1, LIMITS.range) }),
  instruction('boolean', { value: flag }),
  ...['positive', 'negate'].map(op => instruction(op, { args: args(1) })),
  ...['add', 'subtract', 'multiply', 'divide'].map(op => instruction(op, { args: args(2) })),
  instruction('compare', { comparator: choice(['=', '<>', '<', '<=', '>', '>=']), args: args(2) }),
  instruction('call', { name: choice(FUNCTIONS), args: args(1, LIMITS.args) }),
] };
const program = record({
  cell: selector, dependencies: list(selector, 'cells'), instructions: array(instructions, 1, LIMITS.nodes), root: index,
});
const executableVerdicts = choice(['compiled', 'repaired']);
const nonExecutableVerdicts = choice(['review_required', 'blocked']);
const executableBranches = [
  { properties: { executable: fixed(true), verdict: executableVerdicts } },
  { properties: { executable: fixed(false), verdict: nonExecutableVerdicts } },
];
export const compiledSchema = {
  ...record({
    schema: fixed(IR), model_id: id, currency, minor_unit_exponent: exponent, source_sha256: digest, verdict,
    executable: flag, parameters: list(parameter, 'parameters'), output_definitions: list(output, 'outputs'),
    execution_order: list(selector, 'cells'), program: list(program, 'cells'), base_outputs: outputs,
  }),
  oneOf: [
    { properties: { ...executableBranches[0].properties, execution_order: { minItems: 1 }, program: { minItems: 1 } } },
    { properties: { ...executableBranches[1].properties, execution_order: { maxItems: 0 }, program: { maxItems: 0 }, base_outputs: { maxItems: 0 } } },
  ],
};
const driftReason = choice(['branch', 'display', 'shortest_decimal', 'unavailable']);
export const auditSchema = record({
  schema: fixed(AUDIT), model_id: id, source_sha256: digest, compiled_model_sha256: digest, excel_execution_sha256: digest, verdict,
  findings: list(record({
    phase, code: choice(FINDINGS), severity: choice(['error', 'review', 'warning']),
    cell: optional(selector), parameter: optional(name), scenario: optional(id), evidence: array(text(192), 0, LIMITS.cells + 1),
  }), 'findings'),
  cycle_witnesses: list(record({
    code: fixed('circular_reference'), path: array(selector, 2, LIMITS.cells + 1), edge_count: integer(1, LIMITS.cells),
  }), 'cells'),
  repair_candidates: array(repairs, 0, LIMITS.cells + LIMITS.sumChecks), applied_repairs: list(repairs, 'repairs'),
  refused_repairs: list(record({
    ...repair.properties, reason: choice(['existing_cycle', 'batch_conflict', 'no_matching_candidate', 'introduced_cycle']),
  }), 'repairs'),
  submitted_base: measured, effective_base: measured, scenarios: list(measured, 'scenarios'),
  submitted_guardrail_proofs: list(proof, 'guardrails'),
  guardrail_proofs: array(proof, 0, LIMITS.guardrails * (LIMITS.scenarios + 1)),
  drift_comparisons: array(record({
    phase, scenario_id: id, cell: selector, reasons: array(driftReason, 1, 4), exact_display: optional(text(50)),
    binary_display: optional(text(82)), binary_shortest: optional(text(32)),
  }), 0, LIMITS.cells * (LIMITS.scenarios + 2)),
  unused_parameters: list(name, 'parameters'), orphaned_parameters: list(name, 'parameters'),
});
export const receiptProperties = {
  source: request, model_id: id, currency, minor_unit_exponent: exponent, verdict, executable: flag,
  cell_count: integer(1, LIMITS.cells), formula_count: integer(0, LIMITS.cells), parameter_count: integer(0, LIMITS.parameters),
  scenario_count: integer(0, LIMITS.scenarios), repair_count: integer(0, LIMITS.repairs),
  finding_count: integer(0, LIMITS.findings), failed_guardrail_count: integer(0, LIMITS.guardrails * (LIMITS.scenarios + 1)),
  finding_codes: { ...array(choice(FINDINGS), 0, FINDINGS.length), uniqueItems: true }, base_outputs: outputs,
  excel_execution_sha256: digest, compiled_model_sha256: digest, model_audit_sha256: digest,
  ...Object.fromEntries(Object.keys(FLAGS).map(key => [key, fixed(false)])),
  honesty_boundary: fixed(HONESTY),
};
export const sample = {
  model_id: 'pricing-2027', currency: 'USD',
  parameters: [{ name: 'PRICE', value: '10' }],
  sheets: [{
    name: 'MODEL',
    cells: [
      { address: 'A1', value: '10' },
      { address: 'A2', value: '20' },
      { address: 'A3', value: '30' },
      { address: 'B1', formula: '=A1*PRICE' },
      { address: 'B2', value: '5' },
      { address: 'B3', formula: '=A3*PRICE' },
      { address: 'B4', formula: '=SUM(B1:B2)' },
      { address: 'C1', value: '420' },
      { address: 'C2', formula: '=B4-C1' },
    ],
  }],
  outputs: [{ cell: 'MODEL!B4', format: 'money' }, { cell: 'MODEL!C2', format: 'money' }],
  sum_checks: [{ cell: 'MODEL!B4', expected: 'MODEL!B1:B3' }],
  repairs: [
    { kind: 'restore_formula', cell: 'MODEL!B2', expected_before: '5' },
    { kind: 'extend_sum', cell: 'MODEL!B4', expected_before: '=SUM(B1:B2)' },
  ],
  scenarios: [{ id: 'discount', overrides: [{ name: 'PRICE', value: '9.5' }] }],
  guardrails: [
    { id: 'margin', kind: 'min_margin_bps', revenue: 'MODEL!B4', cost: 'MODEL!C1', minimum_bps: 2500 },
    { id: 'solvency', kind: 'min_balance', balance: 'MODEL!C2', minimum: '0' },
  ],
};
export const caughtSample = { ...sample, scenarios: [{ id: 'discount', overrides: [{ name: 'PRICE', value: '8' }] }] };

export const documentSchema = { ...request, examples: [sample, caughtSample] };
export const PARSE = { exactNumbers: true, exactIntCode: INVALID, responseExactNumbers: true };
