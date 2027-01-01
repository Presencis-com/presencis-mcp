const kind = 'schema_migration_prove';
const schema = 'presencis-schema-migration-prove-v1';
const path = '/v1/compute/schema-migration-prove';
const exactIntCode = 'invalid_schema_migration_request';
const boundary = 'Proof covers the submitted contracts and rows. Partition completeness is declared by the caller. Proposed changes require fresh reconciliation after application. Receipts contain the submitted rows.';
const description = 'Compare storage contracts and observed rows, propose a minimum repair, and assess cutover. ' + boundary;
const dialects = ['postgres', 'mysql', 'oracle', 'sqlserver', 'db2'];
const modes = ['TRUNC', 'HALF_UP', 'HALF_EVEN'];
const verdicts = ['cutover_safe_proven', 'repaired_schema_safe', 'cutover_blocked_hazards'];
const grades = ['public_sandbox', 'sandbox_key', 'test_billing_sandbox', 'licensed_tier1'];
const end = '$(?![\\s\\S])';
const sqlPattern = '^(?!(?:constructor|prototype)' + end + ')[a-z][a-z0-9_]{0,19}' + end;
const idPattern = '^(?!(?:constructor|prototype)' + end + ')[A-Za-z0-9][A-Za-z0-9_.-]';
const managedPattern = '^dev_[A-Za-z0-9_.-]{1,120}' + end;
const standalonePattern = '^(?!dev_|pub[_:])[A-Za-z0-9_.-]{1,128}' + end;
const numericPattern = '^(?!-0(?:\\.0+)?' + end + ')-?(?:0|[1-9][0-9]*)(?:\\.[0-9]+)?' + end;
const binaryPattern = '^[0-9a-f]{16}' + end;
const timePattern = '^([1-9][0-9]{3})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\\.([0-9]{1,6}))?(Z|[+-][0-9]{2}:[0-9]{2})?' + end;

const literal = value => ({ const: value });
const choices = (...values) => ({ type: 'string', enum: values });
const text = (maxLength, pattern, minLength = 0) => ({
  type: 'string', minLength, maxLength, ...(pattern && { pattern }),
});
const integer = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const list = (items, maxItems, minItems = 0) => ({ type: 'array', items, minItems, maxItems });
const record = (properties, optional = []) => ({
  type: 'object', properties, required: Object.keys(properties).filter(key => !optional.includes(key)),
  additionalProperties: false,
});
const oneOf = (...shapes) => ({ oneOf: shapes });
const nullable = shape => oneOf(shape, literal(null));
const flag = { type: 'boolean' };
const name = text(20, sqlPattern, 1);
const id = n => text(n, idPattern + '{0,' + (n - 1) + '}' + end, 1);
const rowId = id(32);
const fields = (shape, keys) => Object.fromEntries(keys.split(' ').map(key => [key, shape]));
const dialect = choices(...dialects);
const dialectFields = fields(dialect, 'source_dialect target_dialect');
const scopeShape = choices('sample', 'canary', 'full_partition');
const mode = choices(...modes);
const basis = choices('wall', 'instant');
const decimalText = text(160, numericPattern, 1);
const hashShape = text(64, '^[0-9a-f]{64}' + end, 64);
const integerTypes = ['int32', 'int64'];
const exactTypes = [...integerTypes, 'decimal'];
const scaleShape = integer(0, 18);
const decimalFields = { precision: integer(1, 38), scale: scaleShape };
function storage(side) {
  const typed = (type, fields) => record({ type: literal(type), nullable: flag, ...fields });
  return oneOf(
    ...exactTypes.map(type => typed(type, type === 'decimal' ? { ...decimalFields, rounding: mode } : { rounding: mode })),
    typed('varchar', { length: integer(1, 64), ...(side === 'target' && { overflow: choices('reject', 'truncate') }) }),
    typed('timestamp', { fraction_digits: integer(0, 6), basis }),
    ...(side === 'target' ? [typed('double', {})] : []),
  );
}
const sourceType = storage('source'), targetType = storage('target');
const wireText = text(64, '^[ -~]*' + end);
const wire = nullable(wireText);
const step = oneOf(record({ op: literal('coalesce'), value: wireText }),
  record({ op: literal('round'), scale: scaleShape }));
const stepsShape = list(step, 2);
const columnShape = record({ name, source: sourceType, target: targetType, steps: stepsShape });
const foreignShape = record({ column: name, references_table: name, references_column: name });
const constraintShape = (primary_key, unique = 2, foreign = 2) => record({
  primary_key, unique: list(name, unique), foreign_keys: list(foreignShape, foreign),
});
const sourceConstraint = constraintShape(name);
const targetConstraint = constraintShape(nullable(name)), proposedConstraint = constraintShape(nullable(name), 4, 4);
const partitionRows = integer(1, 24);
const rowShape = record({ row_id: rowId, values: list(wire, 8, 1) });
const tableProperties = {
  name, columns: list(columnShape, 8, 1),
  source_constraints: sourceConstraint, target_constraints: targetConstraint,
  source_rows: list(rowShape, 24, 1), target_rows: list(rowShape, 24), expected_rows: partitionRows,
};
const requestShape = record({
  partition_id: id(64), snapshot_id: id(64), scope: scopeShape, ...dialectFields,
  tables: list(record(tableProperties, ['expected_rows']), 3, 1),
});
const requestContract = {
  ...requestShape,
  anyOf: [{ not: { properties: { scope: literal('full_partition') } } },
    { properties: { tables: list(record(tableProperties), 3, 1) } }],
};

const key = { type: 'int32', nullable: false, rounding: 'TRUNC' };
const keyColumn = { name: 'id', source: key, target: key, steps: [] };
const source = { type: 'decimal', precision: 6, scale: 3, nullable: false, rounding: 'HALF_UP' };
const target = { ...source, precision: 7, rounding: 'HALF_EVEN' };
const constraints = { primary_key: 'id', unique: [], foreign_keys: [] };
const sampleRows = (a, b) => [{ row_id: 'r01', values: ['1', a] }, { row_id: 'r02', values: ['2', b] }];
const sample = {
  partition_id: 'ledger-a', snapshot_id: 'close-01', scope: 'full_partition',
  source_dialect: 'postgres', target_dialect: 'sqlserver',
  tables: [{
    name: 'entries', expected_rows: 2,
    columns: [keyColumn, { name: 'amount', source, target, steps: [] }],
    source_constraints: constraints, target_constraints: constraints,
    source_rows: sampleRows('1.005', '-1.005'), target_rows: sampleRows('1.005', '-1.005'),
  }],
};
const caughtSample = {
  ...sample, tables: [{
    ...sample.tables[0],
    columns: [keyColumn, { name: 'amount', source, target: { ...target, precision: 6, scale: 2 }, steps: [] }],
    target_rows: sampleRows('1.00', '-1.00'),
  }],
};
const input = { ...requestContract, description, examples: [sample, caughtSample] };

const hazardCodes = [
  'scale_reduction', 'integer_overflow', 'rounding_carry_overflow', 'rounding_mode_divergence',
  'explicit_rounding_loss', 'binary_precision_loss', 'text_truncation', 'empty_string_to_null',
  'timestamp_precision_loss', 'timestamp_basis_change', 'nullability_tightened', 'nullability_weakened',
  'null_rewrite', 'primary_key_removed', 'unique_removed', 'foreign_key_removed', 'constraint_conflict',
];
const differenceCodes = [
  'missing_target_row', 'unexpected_target_row', 'value_drift', 'rounding_disagreement',
  'unexpected_target_value', 'cast_overflow', 'binary_drift', 'null_to_value', 'value_to_null',
  'null_constraint_violation', 'text_truncated', 'timestamp_truncated', 'timestamp_basis_mismatch',
  'duplicate_primary_key', 'duplicate_unique_key', 'orphan_foreign_key', 'reference_unresolved',
];
const blockerCodes = [
  'incomplete_partition_evidence', 'partition_row_count_mismatch', 'hazardous_schema', 'row_discrepancies',
  'integrity_violations', 'unconserved_values', 'candidate_schema_hazards', 'candidate_projection_failed',
  'manual_repair_required', 'apply_repair_and_reconcile',
];
const manualCodes = [
  'capacity_limit', 'nullable_source_requires_decision', 'source_integrity_required',
  'empty_string_requires_decision', 'timezone_policy_required', 'incompatible_primary_key',
  'target_constraint_requires_decision',
];
const actionCodes = [
  'quarantine_row', 'reload_from_source', 'resolve_duplicate_key', 'resolve_missing_parent',
  'obtain_authoritative_value', 'confirm_timezone_policy', 'review_constraint_change', 'repeat_reconciliation',
];
const classification = choices('lossless', 'hazardous');
const address = { table: name, column: name };
const declaration = oneOf(record({ kind: choices('primary_key', 'unique'), column: name }),
  record({ kind: literal('foreign_key'), ...foreignShape.properties }));
const hazard = oneOf(...[
  [choices('scale_reduction', 'rounding_carry_overflow', 'explicit_rounding_loss', 'binary_precision_loss'), record({ source_value: decimalText })],
  [literal('integer_overflow'), record(fields(decimalText, 'source_min source_max target_min target_max'))],
  [literal('rounding_mode_divergence'), record({ source_value: decimalText, source_mode: mode, target_mode: mode, scale: scaleShape })],
  [literal('timestamp_basis_change'), record({ source_basis: basis, target_basis: basis })],
  [choices('primary_key_removed', 'unique_removed', 'foreign_key_removed', 'constraint_conflict'), record({ declaration })],
  [choices('text_truncation', 'empty_string_to_null', 'timestamp_precision_loss'), record({ source_value: wireText })],
  [choices('nullability_tightened', 'nullability_weakened', 'null_rewrite'), record({ source_value: literal(null) })],
].map(([code, witness]) => record({ code, witness })));
const count = integer(0, 24);
const rowCounts = fields(count, 'source_row_count target_row_count');
const rowComparisons = fields(count, 'compared_rows mismatched_rows');
const hazardCount = integer(0, 256);
const analysisColumn = record({ ...address, classification, hazards: list(hazard, 24) });
const aggregate = record({
  ...fields(count, 'row_count non_null_count null_count'),
  ...fields(nullable(decimalText), 'sum min max'),
});
const reconciliation = record({
  source_scale: scaleShape, reconciliation_scale: integer(0, 116),
  ...fields(aggregate, 'source observed projected'),
  net_drift_minor: decimalText, matched_absolute_drift_minor: text(160, '^(?:0|[1-9][0-9]*)(?:\\.[0-9]+)?' + end, 1),
  ...fields(count, 'matched_value_differences unpaired_source_values unpaired_target_values null_transition_count'),
  ...fields(flag, 'sum_equal count_equal min_equal max_equal conserved'),
});
const columnResult = record({
  ...analysisColumn.properties, mismatched_rows: count, null_transition_count: count,
  numeric_reconciliation: nullable(reconciliation), candidate_classification: classification,
});
const roundingEvidence = record({
  stage: choices('explicit', 'storage'), scale: scaleShape, mode,
  input: decimalText, output: decimalText, carry_overflow: flag,
});
const projection = (status, value) => record({ status, value, rounding: list(roundingEvidence, 1) });
const projectionShape = oneOf(projection(literal('stored'), wire),
  projection(choices('overflow', 'basis_mismatch', 'text_rejected'), literal(null)));
const cellProof = record({
  column: name, source: wire, ...fields(nullable(projectionShape), 'source_reference projected_target'),
  observed_target: wire,
  ...fields(nullable(decimalText), 'drift_minor drift_microseconds'),
  reasons: list(choices(...differenceCodes), differenceCodes.length),
});
const rowProof = record({
  table: name, row_id: rowId, source_present: flag, target_present: flag,
  cell_results: list(cellProof, 8, 1), constraint_violations: list(integer(0, 767), 64),
  reasons: list(choices(...differenceCodes), 2), mismatch: flag,
});
// Batches flatten in ledger order. Each first row gives the key on the named side.
const violationShape = record({
  table: name, side: choices('source', 'observed', 'projected', 'candidate'),
  code: choices('null_constraint_violation', ...differenceCodes.slice(-4)),
  constraint: oneOf(declaration, record({ kind: literal('not_null'), column: name })),
  rows: list(list(integer(0, 23), 24, 1), 24, 1),
});
const tableProof = record({
  table: name, expected_rows: nullable(partitionRows), ...rowCounts, ...rowComparisons, partition_count_matches: flag,
});
const aggregateProof = record({ ...address, numeric_reconciliation: reconciliation });
const proposedShape = record({ dialect, tables: list(record({
  name, columns: list(record({ name, target: targetType, steps: stepsShape }), 8, 1), target_constraints: proposedConstraint,
}), 3, 1) });
const manualShape = record({ ...address, code: choices(...manualCodes), required_precision: nullable(integer(1, 56)) });
const repairResult = {
  ...fields(hazardCount, 'original_hazard_count remaining_hazard_count'),
  ...fields(flag, 'candidate_schema_safe candidate_projection_conserved'),
};
const manualBlockers = list(manualShape, 112);
const validationShape = record({ ...repairResult, unresolved_data_count: count, manual_blockers: manualBlockers });
const changeShape = oneOf(
  record({ ...address, action: literal('storage'), before: targetType, after: targetType }),
  record({ ...address, action: literal('remove_steps'), before: stepsShape, after: stepsShape }),
  record({ ...address, action: literal('restore_constraint'), before: literal(null), after: declaration }),
);
const transformShape = record({
  ...address, input: sourceType, output: targetType, steps: stepsShape,
  scale: nullable(scaleShape), rounding: nullable(mode), overflow: choices('reject', 'truncate'),
});
const ddl = (action, column, before, after) => record({
  dialect, table: name, column, action: literal(action), before, after,
  statement: text(8192), preconditions: list(text(200), 6, 1), reload_required: flag,
});
const absent = literal(null);
const ddlShape = oneOf(ddl('create_shadow_table', absent, targetConstraint, proposedConstraint),
  ddl('add_foreign_key', name, absent, foreignShape));
const actionFields = {
  table: name, column: nullable(name),
  action: choices(...actionCodes), reason: choices(...differenceCodes, ...manualCodes, 'storage_change', 'fresh_evidence'),
};
const actionShape = record({ ...actionFields, row_id: rowId });
const reloadShape = record({ ...actionFields, row_ids: list(rowId, 24) });
const cellRemedies = { timestamp_basis_mismatch: 'confirm_timezone_policy', null_to_value: 'obtain_authoritative_value' };
const constraintRemedy = code => code.startsWith('duplicate_') ? 'resolve_duplicate_key' :
  code === 'null_constraint_violation' ? 'obtain_authoritative_value' : 'resolve_missing_parent';
const manualRemedy = code => code === 'timezone_policy_required' ? 'confirm_timezone_policy' : 'review_constraint_change';
const actionPhase = { confirm_timezone_policy: 0, review_constraint_change: 0, obtain_authoritative_value: 1,
  resolve_duplicate_key: 1, resolve_missing_parent: 1, reload_from_source: 2, repeat_reconciliation: 3 };
const identity = { partition_id: id(64), snapshot_id: id(64), doc_sha256: hashShape };
const repairSchema = 'presencis-schema-migration-repair-plan-v1';
const proofSchema = 'presencis-schema-migration-proof-ledger-v1';
const noWrites = { ddl_executed: false, data_changed: false };
const noWriteShape = fields(literal(false), 'ddl_executed data_changed');
const repairPlanShape = record({
  schema: literal(repairSchema), ...identity, ...dialectFields,
  original_hazards: list(analysisColumn, 16), proposed_target: nullable(proposedShape), changes: list(changeShape, 64),
  transforms: list(transformShape, 16), ddl: list(ddlShape, 15),
  quarantine: list(actionShape, 24), reload_actions: list(reloadShape, 512),
  manual_blockers: manualBlockers, candidate_validation: validationShape,
  cutover_go: flag, ...noWriteShape,
});
const measurementsShape = {
  submitted_rows_conserved: flag, ...rowComparisons, mismatched_cells: integer(0, 96),
  integrity_violation_count: integer(0, 768), blockers: list(choices(...blockerCodes), blockerCodes.length),
};
const conservationShape = record({ full_partition_closed: flag, original_hazard_count: hazardCount, ...measurementsShape });
const ledgerEvidence = {
  column_proofs: list(analysisColumn, 16), row_results: list(rowProof, 24),
  constraint_results: list(violationShape, 123), aggregate_results: list(aggregateProof, 16),
};
const proofLedgerShape = record({
  schema: literal(proofSchema), ...identity, scope: scopeShape, table_results: list(tableProof, 3), ...ledgerEvidence,
  candidate_results: record({ validation: validationShape, ...ledgerEvidence }),
  conservation: conservationShape, verdict: choices(...verdicts),
});
const commitmentFields = ['analysis', 'conservation', 'candidate', 'repair_plan', 'proof_ledger']
  .map(key => 'migration_' + key + '_sha256');
const domainShape = record({
  schema: literal(schema), kind: literal(kind), doc_sha256: hashShape,
  partition_id: identity.partition_id, snapshot_id: identity.snapshot_id, request: requestContract, scope: scopeShape,
  ...dialectFields, verdict: choices(...verdicts), cutover_go: flag,
  ...repairResult, ...measurementsShape,
  table_count: integer(1, 3), column_count: integer(1, 16), ...fields(integer(0, 16), 'lossless_columns hazardous_columns'),
  ...rowCounts, column_results: list(columnResult, 16, 1),
  ...Object.fromEntries(commitmentFields.map((key, index) => [key, index === 2 ? nullable(hashShape) : hashShape])),
  database_read: literal(false), ...noWriteShape,
  completeness_verified: literal(false), honesty_boundary: literal(boundary),
});

// Replay uses a common integer grid. Every admitted decimal and binary value
// has an exact coordinate on this grid, including the smallest binary quantum.
const powers = Array.from({ length: 117 }, (_, places) => 10n ** BigInt(places));
const grid = powers[116];
const quantum = places => powers[116 - places];
const digits = contract => contract.scale ?? 0;
const isExact = contract => exactTypes.includes(contract.type);
const numeric = value => typeof value === 'bigint';
const magnitude = n => n < 0n ? -n : n;
const decimalLimit = profile => profile === 'db2' ? 31 : 38;
const ordinal = (a, b) => a === b ? 0 : a === null ? -1 : b === null ? 1 : a < b ? -1 : 1;
function by(...fields) {
  return (a, b) => {
    for (const field of fields) {
      const comparison = ordinal(a[field], b[field]);
      if (comparison !== 0) return comparison;
    }
    return 0;
  };
}
const sort = (array, ...fields) => [...array].sort(by(...fields));
const join = (table, column) => table + '/' + column;
const foreignKey = ({ column, references_table, references_column }) => [column, references_table, references_column].join('/');
const ruleKey = rule => rule.kind + '/' + foreignKey(rule);
const byForeign = by('column', 'references_table', 'references_column');
const byConstraint = by('kind', 'column', 'references_table', 'references_column');
const sameType = (left, right) =>
  left.type === right.type && digits(left) === digits(right) && left.precision === right.precision;
const utf8 = new TextEncoder();
const pattern = value => new RegExp(value, 'u');
const requestAmount = pattern(numericPattern), binaryWord = pattern(binaryPattern), civilTime = pattern(timePattern);
const managedTenant = pattern(managedPattern), standaloneTenant = pattern(standalonePattern);
const observation = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$(?![\s\S])/u;
const isRecord = x => x && typeof x === 'object' && [null, Object.prototype].includes(Object.getPrototypeOf(x));
function check(condition) {
  if (!condition) throw new Error('Invalid migration evidence');
}
function conforms(value, shape) {
  if ('const' in shape) return value === shape.const;
  if (shape.oneOf) return shape.oneOf.filter(branch => conforms(value, branch)).length === 1;
  if (shape.enum) return shape.enum.includes(value);
  switch (shape.type) {
    case 'boolean': return typeof value === 'boolean';
    case 'integer': return Number.isSafeInteger(value) && value >= shape.minimum && value <= shape.maximum;
    case 'string': return typeof value === 'string' && value.length >= shape.minLength && value.length <= shape.maxLength &&
      (!shape.pattern || pattern(shape.pattern).test(value));
    case 'array': return Array.isArray(value) && value.length >= shape.minItems && value.length <= shape.maxItems &&
      Object.keys(value).length === value.length && Array.from(value).every(item => conforms(item, shape.items));
    case 'object': return isRecord(value) && shape.required.every(key => Object.hasOwn(value, key)) &&
      Object.entries(value).every(([key, item]) => Object.hasOwn(shape.properties, key) && conforms(item, shape.properties[key]));
    default: return false;
  }
}

function decimalWire(n, places, trim = false) {
  const sign = n < 0n ? '-' : '';
  const factor = powers[places], unsigned = magnitude(n);
  const whole = String(unsigned / factor);
  if (!places) return sign + whole;
  const digits = String(unsigned % factor).padStart(places, '0');
  const fraction = trim ? digits.replace(/0+$/u, '') : digits;
  return sign + whole + (fraction ? '.' + fraction : '');
}
const show = value => decimalWire(value, 116, true);
const fixedValue = (value, places) => decimalWire(value / quantum(places), places);

function bounds(contract) {
  switch (contract.type) {
    case 'int32': return [-2147483648n, 2147483647n];
    case 'int64': return [-9223372036854775808n, 9223372036854775807n];
    default: {
      const high = powers[contract.precision] - 1n;
      return [-high, high];
    }
  }
}
function nearest(n, step, mode) {
  const whole = n / step, near = magnitude(n % step), far = step - near;
  const up = mode !== 'TRUNC' && (far < near || far === near && (mode === 'HALF_UP' || whole % 2n !== 0n));
  return up ? whole + (n < 0n ? -1n : 1n) : whole;
}
const significandBit = 2n ** 52n;
function readBinary(value) {
  check(binaryWord.test(value));
  const raw = BigInt('0x' + value);
  if (raw === 0n) return 0n;
  const sign = raw >= 2n ** 63n ? -1n : 1n;
  const exponent = raw / significandBit % 2048n - 1023n;
  check(exponent >= -64n && exponent <= 126n);
  const coefficient = significandBit + raw % significandBit;
  return sign * coefficient * (grid >> 116n) * (2n ** (exponent + 64n));
}
function roundedBinary(value) {
  if (value === 0n) return '0000000000000000';
  const absolute = magnitude(value);
  const base = grid >> 116n;
  // Search for the power of two that brackets the coordinate.
  let low = 0n, high = 192n;
  while (high - low > 1n) {
    const middle = (low + high) / 2n;
    if (absolute >= base << (middle + 52n)) low = middle;
    else high = middle;
  }
  let exponent = low - 64n;
  let fraction = nearest(absolute, base << low, 'HALF_EVEN');
  if (fraction === 2n * significandBit) {
    exponent++;
    fraction /= 2n;
  }
  const raw = (value < 0n ? 2n ** 63n : 0n) + (exponent + 1022n) * significandBit + fraction;
  return raw.toString(16).padStart(16, '0');
}
const million = 1_000_000n, dayLength = 86400n * million;
const offsets = [0n, 31n, 59n, 90n, 120n, 151n, 181n, 212n, 243n, 273n, 304n, 334n, 365n];
const leapYear = y => y % 400n === 0n || (y % 4n === 0n && y % 100n !== 0n);
function yearStart(y) {
  const prior = y - 1n;
  return 365n * prior + prior / 4n - prior / 100n + prior / 400n;
}
const monthStart = (year, month) => offsets[month - 1] + (month > 2 && leapYear(year) ? 1n : 0n);
function civilValid(year, month, day, hour, minute, second) {
  return month >= 1 && month <= 12 && day > 0n && day <= monthStart(year, month + 1) - monthStart(year, month) &&
    hour < 24n && minute < 60n && second < 60n;
}
const validObservation = value => typeof value === 'string' && observation.test(value) &&
  new Date(value).toISOString() === value;
function readTime(value, type) {
  const parsed = civilTime.exec(value);
  check(parsed);
  const [year, m, day, hh, mm, ss] = parsed.slice(1, 7).map(BigInt);
  const month = Number(m), fraction = parsed[7] ?? '', zone = parsed[8];
  check(civilValid(year, month, day, hh, mm, ss) && fraction.length === type.fraction_digits &&
    (zone === undefined) === (type.basis === 'wall'));
  let offset = 0n;
  if (zone && zone !== 'Z') {
    const [hours, minutes] = zone.slice(1).split(':').map(BigInt);
    const total = hours * 60n + minutes;
    check(minutes < 60n && total <= 840n && zone !== '-00:00');
    offset = total * (zone[0] === '+' ? 60n : -60n);
  }
  const micros = (yearStart(year) + monthStart(year, month) + day - 1n) * dayLength +
    (3600n * hh + 60n * mm + ss - offset) * million + BigInt(fraction.padEnd(6, '0'));
  check(micros >= yearStart(1000n) * dayLength && micros < yearStart(10000n) * dayLength);
  return micros;
}
const unixEpoch = yearStart(1970n) * 86400n;
function writeTime(value, { fraction_digits, basis }) {
  // Whole seconds in the admitted year range fit exactly in epoch milliseconds.
  const seconds = value / million - unixEpoch;
  const stamp = new Date(Number(seconds * 1000n)).toISOString();
  const fraction = String(value % million).padStart(6, '0').slice(0, fraction_digits);
  return stamp.slice(0, 19) + (fraction ? '.' + fraction : '') + (basis === 'instant' ? 'Z' : '');
}

function readCell(wire, storage, dialect) {
  if (wire === null) return null;
  if (storage.type === 'timestamp') return readTime(wire, storage);
  if (storage.type === 'double') return readBinary(wire);
  if (storage.type === 'varchar') {
    check(wire.length <= storage.length && (wire !== '' || dialect !== 'oracle'));
    return wire;
  }
  const scale = digits(storage), dot = wire.indexOf('.');
  check(requestAmount.test(wire) && (dot < 0 ? 0 : wire.length - dot - 1) === scale);
  const coefficient = BigInt(wire.replace('.', ''));
  const [min, max] = bounds(storage);
  check(coefficient >= min && coefficient <= max);
  return coefficient * quantum(scale);
}
function keyRules({ primary_key, unique, foreign_keys }) {
  return [
    ...unique.map(column => ({ kind: 'unique', column })),
    ...foreign_keys.map(foreign => ({ kind: 'foreign_key', ...foreign })),
    ...(primary_key === null ? [] : [{ kind: 'primary_key', column: primary_key }]),
  ].sort(byConstraint);
}
const keyHas = (keys, column) => keys.primary_key === column || keys.unique.includes(column);
function readDeclarations(doc) {
  const tables = new Map();
  let width = 0, rows = 0, cells = 0;
  for (const declaration of sort(doc.tables, 'name')) {
    const { name, expected_rows, source_rows, target_rows, columns: pairs } = declaration;
    const columns = new Map(sort(pairs, 'name').map(pair => [pair.name, pair]));
    const ids = [...new Set(source_rows.concat(target_rows).map(row => row.row_id))].sort();
    check(!tables.has(name) && columns.size === pairs.length &&
      (doc.scope !== 'full_partition' || expected_rows !== undefined));
    width += columns.size;
    rows += ids.length;
    cells += ids.length * columns.size;
    check(width <= 16 && rows <= 24 && cells <= 96);
    tables.set(name, { declaration, columns, rowIds: ids, inputs: {} });
  }
  return tables;
}
function decodeDocument(doc, helpers, binding = false) {
  check(isRecord(doc));
  const entries = Object.entries(doc);
  const known = binding ? entries.filter(([key]) => Object.hasOwn(requestShape.properties, key)) : entries;
  const extra = known.length < entries.length;
  check(conforms(extra ? Object.fromEntries(known) : doc, requestShape));
  const canonical = helpers.canonicalize(doc);
  check(utf8.encode(canonical).length <= 12288);
  const tables = readDeclarations(doc);
  for (const table of tables.values()) {
    const { declaration: contract, columns, inputs } = table;
    for (const { source, target, steps } of columns.values()) {
      check(isExact(source) ? isExact(target) || target.type === 'double' : source.type === target.type);
      for (const [storage, dialect] of [[source, doc.source_dialect], [target, doc.target_dialect]]) {
        check(storage.type !== 'decimal' || (storage.scale <= storage.precision && storage.precision <= decimalLimit(dialect)));
      }
      for (const [index, step] of steps.entries()) {
        if (step.op === 'round') {
          check(index === steps.length - 1 && isExact(source) && isExact(target) &&
            step.scale < digits(source) && step.scale <= digits(target));
        } else {
          check(index === 0 && source.nullable);
          readCell(step.value, source, doc.source_dialect);
        }
      }
    }
    for (const side of ['source', 'target']) {
      const keys = contract[side + '_constraints'];
      const rules = keyRules(keys);
      check(!keys.unique.includes(keys.primary_key) && new Set(rules.map(ruleKey)).size === rules.length);
      for (const rule of rules) {
        const storage = columns.get(rule.column)?.[side];
        check(storage && isExact(storage));
        if (rule.kind === 'foreign_key') {
          const table = tables.get(rule.references_table);
          const parent = table?.columns.get(rule.references_column)?.[side];
          check(parent && sameType(storage, parent) && keyHas(table.declaration[side + '_constraints'], rule.references_column));
        } else {
          check(!storage.nullable);
        }
      }
      const rows = contract[side + '_rows'];
      inputs[side] = new Map(rows.map(({ row_id, values }) => {
        check(values.length === columns.size);
        return [row_id, new Map(contract.columns.map(({ name, [side]: storage }, i) => [name, {
          original: values[i], value: readCell(values[i], storage, doc[side + '_dialect']),
        }]))];
      }));
      check(inputs[side].size === rows.length);
    }
  }
  return { tables, canonical, extra };
}

function castCell(pair, original, doc, mode) {
  const { source, target, steps } = pair;
  let coordinate = original.value;
  const trace = [];
  const outcome = (status, value, stored, rounded) => ({ value, rounded, original: stored, record: { status, value: stored, rounding: trace } });
  if (coordinate === null && steps[0]?.op === 'coalesce') coordinate = readCell(steps[0].value, source, doc.source_dialect);
  if (coordinate === null) return outcome('stored', null, null);
  switch (source.type) {
    case 'varchar': {
      if (coordinate.length > target.length && target.overflow === 'reject') return outcome('text_rejected', undefined, null);
      const stored = coordinate === '' && doc.target_dialect === 'oracle' ? null : coordinate.substring(0, target.length);
      return outcome('stored', stored, stored);
    }
    case 'timestamp': {
      if (source.basis !== target.basis) return outcome('basis_mismatch', undefined, null);
      const resolution = powers[6 - target.fraction_digits];
      const stored = coordinate - coordinate % resolution;
      return outcome('stored', stored, writeTime(stored, target));
    }
    default: {
      if (target.type === 'double') {
        const wire = roundedBinary(coordinate);
        return outcome('stored', readBinary(wire), wire);
      }
      const [minimum, maximum] = bounds(target);
      const finalPlaces = digits(target), finalGrid = quantum(finalPlaces);
      const explicit = steps.find(step => step.op === 'round');
      const places = explicit?.scale ?? finalPlaces, interval = quantum(places);
      const chosen = nearest(coordinate, interval, mode) * interval;
      const stored = chosen / finalGrid, overflow = stored < minimum || stored > maximum;
      if (places < digits(source)) {
        const truncated = (coordinate - coordinate % interval) / finalGrid;
        trace.push({ stage: explicit ? 'explicit' : 'storage', scale: places, mode: mode,
          input: fixedValue(coordinate, digits(source)), output: fixedValue(chosen, places),
          carry_overflow: minimum <= truncated && truncated <= maximum && overflow });
      }
      return overflow ? outcome('overflow', undefined, null, stored) : outcome('stored', chosen, fixedValue(chosen, finalPlaces), stored);
    }
  }
}

function impliesForeign(tables, table, rule) {
  const goal = join(rule.references_table, rule.references_column);
  const reachable = new Set([join(table, rule.column)]);
  for (const address of reachable) {
    if (address === goal) return true;
    const [name, column] = address.split('/');
    const { source_constraints: source, target_constraints: target } = tables.get(name).declaration;
    const retained = new Set(source.foreign_keys.map(foreignKey));
    for (const fk of target.foreign_keys) {
      if (fk.column === column && retained.has(foreignKey(fk))) reachable.add(join(fk.references_table, fk.references_column));
    }
  }
  return false;
}
function changedRules(tables, table) {
  const { source_constraints: source, target_constraints: target } = tables.get(table).declaration;
  const left = keyRules(source), right = keyRules(target);
  const has = (rules, rule) => rules.some(item => ruleKey(item) === ruleKey(rule));
  return {
    lost: left.filter(rule => !has(right, rule) && !(rule.kind === 'unique' && keyHas(target, rule.column))),
    introduced: right.filter(rule => !has(left, rule) && !(rule.kind === 'foreign_key' ?
      impliesForeign(tables, table, rule) : keyHas(source, rule.column))),
  };
}
function proveNumericDomain(pair, witness) {
  const { source, target, steps } = pair;
  const from = digits(source), to = digits(target);
  const [min, max] = bounds(source);
  if (target.type === 'double') {
    const limit = 9007199254740992n;
    if (from !== 0 || min < -limit || max > limit) {
      witness('binary_precision_loss', { source_value: decimalWire(from ? 1n : limit + 1n, from) });
    }
    return;
  }
  const [lower, upper] = bounds(target);
  const step = quantum(from), output = quantum(to);
  if (min * step / output < lower || max * step / output > upper) {
    witness('integer_overflow', { source_min: decimalWire(min, from), source_max: decimalWire(max, from),
      target_min: decimalWire(lower, to), target_max: decimalWire(upper, to) });
  }
  const explicit = steps.find(step => step.op === 'round');
  if (explicit) witness('explicit_rounding_loss', { source_value: decimalWire(1n, from) });
  if (to < from) witness('scale_reduction', { source_value: decimalWire(1n, from) });
  const retained = explicit?.scale ?? to;
  if (retained >= from) return;
  const interval = quantum(retained), tie = interval / 2n;
  if (source.rounding !== target.rounding) {
    for (const probe of [tie, tie + step]) {
      if (probe <= max * step && nearest(probe, interval, source.rounding) !== nearest(probe, interval, target.rounding)) {
        witness('rounding_mode_divergence', { source_value: fixedValue(probe, from),
          source_mode: source.rounding, target_mode: target.rounding, scale: retained });
        break;
      }
    }
  }
  if (target.rounding === 'TRUNC') return;
  for (const [limit, available, sign] of [[upper, max, 1n], [-lower, -min, -1n]]) {
    const last = limit * output / interval;
    const boundary = last * interval + tie;
    const first = nearest(boundary, interval, target.rounding) === last ? boundary + step : boundary;
    if (first <= available * step && first / output <= limit &&
      nearest(first, interval, target.rounding) * interval > limit * output) {
      witness('rounding_carry_overflow', { source_value: fixedValue(sign * first, from) });
      break;
    }
  }
}
function replayAnalysis(doc, tables) {
  const all = [];
  for (const [table, { columns }] of tables) {
    const { lost, introduced } = changedRules(tables, table);
    for (const [column, pair] of columns) {
      const { source, target, steps } = pair;
      const hazards = [];
      const witness = (code, evidence) => hazards.push({ code, witness: evidence });
      const value = (code, source_value) => witness(code, { source_value });
      if (source.nullable !== target.nullable) value(source.nullable ? 'nullability_tightened' : 'nullability_weakened', null);
      if (steps.some(step => step.op === 'coalesce')) value('null_rewrite', null);
      switch (source.type) {
        case 'varchar':
          if (source.length > target.length) value('text_truncation', 'x'.repeat(target.length + 1));
          if (doc.target_dialect === 'oracle' && doc.source_dialect !== 'oracle') value('empty_string_to_null', '');
          break;
        case 'timestamp': {
          if (source.basis !== target.basis) witness('timestamp_basis_change', { source_basis: source.basis, target_basis: target.basis });
          if (source.fraction_digits > target.fraction_digits) {
            value('timestamp_precision_loss', '2026-01-01T00:00:00.' +
              '0'.repeat(source.fraction_digits - 1) + '1' + (source.basis === 'instant' ? 'Z' : ''));
          }
          break;
        }
        default: proveNumericDomain(pair, witness);
      }
      for (const rule of lost) if (rule.column === column) witness(rule.kind + '_removed', { declaration: rule });
      for (const rule of introduced) if (rule.column === column) witness('constraint_conflict', { declaration: rule });
      hazards.sort((a, b) => ordinal(hazardCodes.indexOf(a.code), hazardCodes.indexOf(b.code)));
      all.push({ table, column, classification: hazards.length ? 'hazardous' : 'lossless', hazards });
    }
  }
  return all;
}

function constraintReplay(doc, tables, input, side, scopes) {
  const indexes = new Map();
  const issues = [];
  const index = (table, column) => {
    const address = join(table, column);
    if (indexes.has(address)) return indexes.get(address);
    const keys = new Map();
    for (const [id, row] of input.get(table)) {
      const value = row.get(column).value;
      if (!numeric(value)) continue;
      const group = keys.get(value) ?? [];
      group.push(id);
      keys.set(value, group);
    }
    indexes.set(address, keys);
    return keys;
  };
  for (const [table, data] of tables) {
    const rules = scopes.flatMap(scope => keyRules(data.declaration[scope + '_constraints']));
    const keys = new Map(rules.map(rule => [ruleKey(rule), rule]));
    const emit = (code, constraint, row_ids, value) =>
      issues.push({ table, side, code, constraint, row_ids, key: value === null ? null : show(value) });
    for (const rule of keys.values()) {
      const groups = index(table, rule.column);
      if (rule.kind === 'foreign_key') {
        const parents = index(rule.references_table, rule.references_column);
        const code = doc.scope === 'full_partition' ? 'orphan_foreign_key' : 'reference_unresolved';
        for (const [value, rows] of groups) if (!parents.has(value)) for (const id of rows) emit(code, rule, [id], value);
      } else {
        const code = rule.kind === 'unique' ? 'duplicate_unique_key' : 'duplicate_primary_key';
        for (const [value, rows] of groups) if (rows.length > 1) emit(code, rule, rows.slice().sort(), value);
      }
    }
    for (const [id, row] of input.get(table)) {
      for (const [column, pair] of data.columns) {
        if (row.get(column).value === null && scopes.some(scope => !pair[scope].nullable)) {
          emit('null_constraint_violation', { kind: 'not_null', column }, [id], null);
        }
      }
    }
  }
  return issues;
}
const byIssue = by('side', 'code', 'key');
const compareViolation = (a, b) => ordinal(a.table, b.table) || byConstraint(a.constraint, b.constraint) ||
  byIssue(a, b) || ordinal(a.row_ids[0], b.row_ids[0]);
const reconciliationScale = ({ source, target }) => target.type === 'double' ? 116 : Math.max(digits(source), digits(target));
const minorWire = (value, pair) => decimalWire(value, 116 - digits(pair.source), true);

function compareCell(pair, source, observed, target, reference) {
  const left = source?.value, right = observed?.value, cast = target?.value;
  const { type, basis } = pair.target;
  const time = type === 'timestamp', differentBasis = time && pair.source.basis !== basis;
  const both = source && observed;
  const paired = both && left !== null && right !== null;
  const discrepancy = both && (left !== right || (differentBasis && paired));
  const status = target?.record.status, referenceStatus = reference?.record.status;
  const conditions = {
    value_drift: discrepancy,
    rounding_disagreement: target && (status !== referenceStatus || cast !== reference.value || target.rounded !== reference.rounded),
    unexpected_target_value: target && observed && cast !== right,
    cast_overflow: status === 'overflow' || status === 'text_rejected' || referenceStatus === 'overflow',
    binary_drift: paired && discrepancy && type === 'double',
    null_to_value: discrepancy && left === null,
    value_to_null: discrepancy && right === null,
    text_truncated: target && type === 'varchar' && typeof left === 'string' &&
      (typeof cast === 'string' && cast.length < left.length ||
        typeof right === 'string' && right.length < left.length && left.startsWith(right)),
    timestamp_truncated: time && !differentBasis && numeric(left) && numeric(cast) && cast !== left,
    timestamp_basis_mismatch: status === 'basis_mismatch',
  };
  return {
    column: pair.name, source: source?.original ?? null, source_reference: reference?.record ?? null,
    projected_target: target?.record ?? null, observed_target: observed?.original ?? null,
    drift_minor: paired && isExact(pair.source) ? minorWire(right - left, pair) : null,
    drift_microseconds: paired && time && !differentBasis ? String(right - left) : null,
    reasons: differenceCodes.filter(code => conditions[code]),
  };
}

function aggregateCells(cells) {
  const usable = cells.filter(numeric);
  let total = 0n, low = null, high = null;
  for (const value of usable) {
    total += value;
    if (low === null || value < low) low = value;
    if (high === null || value > high) high = value;
  }
  return { total, aggregate: {
    row_count: cells.length, non_null_count: usable.length, null_count: cells.filter(value => value === null).length,
    sum: usable.length ? show(total) : null, min: low === null ? null : show(low), max: high === null ? null : show(high),
  } };
}
function numericEvidence(pair, triples) {
  const tally = side => aggregateCells(triples.filter(row => row[side]).map(row => row[side].value));
  const from = tally('left'), to = tally('right'), cast = tally('cast');
  let missing = 0, extra = 0, nullChanges = 0, changed = 0, drift = 0n;
  let matched = true;
  for (const { left, right, cell } of triples) {
    if (!left || !right) {
      matched = false;
      if (left && numeric(left.value)) missing++;
      if (right && numeric(right.value)) extra++;
    } else if (left.value !== right.value) {
      if (left.value === null || right.value === null) nullChanges++;
      else {
        changed++;
        drift += magnitude(right.value - left.value);
      }
    }
    if (cell.reasons.length) matched = false;
  }
  const source = from.aggregate, observed = to.aggregate;
  const equal = key => source[key] === observed[key];
  const sum_equal = equal('sum'), min_equal = equal('min'), max_equal = equal('max');
  const count_equal = equal('row_count') && equal('non_null_count');
  return {
    source_scale: digits(pair.source), reconciliation_scale: reconciliationScale(pair),
    source, observed, projected: cast.aggregate,
    net_drift_minor: minorWire(to.total - from.total, pair), matched_absolute_drift_minor: minorWire(drift, pair),
    matched_value_differences: changed, unpaired_source_values: missing, unpaired_target_values: extra,
    null_transition_count: nullChanges, sum_equal, count_equal, min_equal, max_equal,
    conserved: matched && changed === 0 && nullChanges === 0 && sum_equal && count_equal && min_equal && max_equal,
  };
}

function replayRows(doc, tables, repaired) {
  const inferred = new Map();
  const rows = [], summaries = [], aggregates = [];
  for (const [table, entry] of tables) {
    const { columns, declaration, inputs } = entry;
    const castTable = new Map(), local = new Map([...columns].map(([name]) => [name, []]));
    inferred.set(table, castTable);
    let paired = 0;
    const ids = repaired ? [...inputs.source.keys()].sort() : entry.rowIds;
    for (const id of ids) {
      const source = inputs.source.get(id), measured = repaired ? source : inputs.target.get(id);
      const cells = [], casts = new Map();
      if (source) castTable.set(id, casts);
      const reasons = source && measured ? [] : [source ? 'missing_target_row' : 'unexpected_target_row'];
      if (source && measured) paired++;
      for (const [column, pair] of columns) {
        const left = source?.get(column);
        const cast = left && castCell(pair, left, doc, pair.target.rounding);
        const reference = left && castCell(pair, left, doc, pair.source.rounding);
        if (cast) casts.set(column, cast);
        const cellValue = repaired ? cast : measured?.get(column);
        const right = cellValue?.value === undefined ? undefined : cellValue;
        const cell = compareCell(pair, left, right, cast, reference);
        cells.push(cell);
        local.get(column).push({ left, right, cast, cell });
      }
      rows.push({ table, row_id: id, source_present: Boolean(source), target_present: Boolean(measured),
        cell_results: cells, constraint_violations: [], reasons,
        mismatch: Boolean(reasons.length || cells.some(cell => cell.reasons.length)) });
    }
    for (const [column, pair] of columns) {
      if (isExact(pair.source)) aggregates.push({ table, column, numeric_reconciliation: numericEvidence(pair, local.get(column)) });
    }
    const expected = declaration.expected_rows ?? null, targetCount = repaired ? castTable.size : inputs.target.size;
    summaries.push({ table, expected_rows: expected, source_row_count: inputs.source.size, target_row_count: targetCount,
      compared_rows: paired, mismatched_rows: 0, partition_count_matches: expected === inputs.source.size && expected === targetCount });
  }

  const sides = repaired ? ['candidate'] : ['source', 'projected', 'observed'];
  const violations = sides.flatMap(side => {
    const values = side === 'projected' || repaired ? inferred :
      new Map([...tables].map(([table, entry]) => [table, entry.inputs[side === 'source' ? 'source' : 'target']]));
    return constraintReplay(doc, tables, values, side, side === 'source' ? ['source'] : ['source', 'target']);
  }).sort(compareViolation);
  const index = new Map(rows.map(row => [join(row.table, row.row_id), row]));
  for (const [position, problem] of violations.entries()) {
    for (const id of problem.row_ids) {
      const row = index.get(join(problem.table, id));
      row.constraint_violations.push(position);
      row.mismatch = true;
    }
  }
  const cellCounts = new Map();
  let drifted = 0, cellDrift = 0;
  for (const row of rows) {
    const columns = new Set(row.constraint_violations.map(i => violations[i].constraint.column));
    if (row.mismatch) {
      drifted++;
      summaries.find(table => table.table === row.table).mismatched_rows++;
    }
    for (const cell of row.cell_results) {
      const address = join(row.table, cell.column);
      const totals = cellCounts.get(address) ?? { mismatched_rows: 0, null_transition_count: 0 };
      if (cell.reasons.length) cellDrift++;
      if (cell.reasons.length || row.reasons.length || columns.has(cell.column)) totals.mismatched_rows++;
      if (cell.reasons.includes('null_to_value') || cell.reasons.includes('value_to_null')) totals.null_transition_count++;
      cellCounts.set(address, totals);
    }
  }
  return {
    rows, tables: summaries, violations, aggregates, cellCounts,
    drifted, cellDrift, compared: summaries.reduce((n, table) => n + table.compared_rows, 0),
    conserved: drifted === 0 && aggregates.every(item => item.numeric_reconciliation.conserved),
  };
}

function storageGraph(tables) {
  const nodes = new Map();
  for (const [table, { columns }] of tables) {
    for (const [column, pair] of columns) {
      if (isExact(pair.source)) nodes.set(join(table, column), { table, column, pair, neighbors: [], keyed: false });
    }
  }
  for (const [table, { declaration }] of tables) {
    for (const rule of keyRules(declaration.source_constraints).concat(keyRules(declaration.target_constraints))) {
      const origin = nodes.get(join(table, rule.column));
      origin.keyed = true;
      if (rule.kind === 'foreign_key') {
        const parent = nodes.get(join(rule.references_table, rule.references_column));
        origin.neighbors.push(parent);
        parent.neighbors.push(origin);
      }
    }
  }
  const visited = new Set(), groups = [];
  for (const vertex of nodes.values()) {
    if (visited.has(vertex)) continue;
    const group = [vertex];
    visited.add(vertex);
    for (let i = 0; i < group.length; i++) {
      for (const neighbor of group[i].neighbors) {
        if (visited.has(neighbor)) continue;
        visited.add(neighbor);
        group.push(neighbor);
      }
    }
    groups.push(group);
  }
  return groups;
}
function repairedNumeric(tables, dialect, block) {
  const types = new Map();
  for (const group of storageGraph(tables)) {
    const targets = group.map(item => item.pair.target);
    if (group.every(({ pair, keyed }) => {
      let safe = true;
      proveNumericDomain({ ...pair, steps: [] }, () => { safe = false; });
      return safe && sameType(targets[0], pair.target) && !(keyed && pair.target.type === 'double');
    })) continue;
    const domains = group.flatMap(({ pair }) => [pair.source, pair.target]).filter(isExact);
    const choices = integerTypes.filter(type => {
      const [min, max] = bounds({ type });
      return targets.some(target => target.type === type) && domains.every(domain => {
        const [lo, hi] = bounds(domain);
        return !digits(domain) && lo >= min && hi <= max;
      });
    }).map(type => ({ type }));
    const scale = Math.max(...domains.map(digits));
    const precision = scale + Math.max(...domains.map(type =>
      type.type === 'decimal' ? type.precision - digits(type) : type.type === 'int64' ? 19 : 10));
    const decimal = domains.some(type => type.type === 'decimal') ||
      group.some(({ pair }) => pair.source.type === 'int64' && pair.target.type === 'double');
    if (!decimal || precision <= decimalLimit(dialect)) {
      const type = domains.some(item => item.type === 'int64') ? 'int64' : 'int32';
      choices.push(decimal ? { type: 'decimal', precision, scale } : { type });
    }
    const kept = storage => targets.filter(target => sameType(target, storage)).length;
    const storage = choices.sort((a, b) => kept(b) - kept(a))[0];
    for (const { table, column, pair: { source, target } } of group) {
      if (!storage) block(table, column, 'capacity_limit', precision);
      else types.set(join(table, column), { ...storage, nullable: target.nullable, rounding: target.rounding ?? source.rounding });
    }
  }
  return types;
}
const normalizedKeys = ({ primary_key, unique, foreign_keys }) =>
  ({ primary_key, unique: [...unique].sort(), foreign_keys: [...foreign_keys].sort(byForeign) });
function replayRepair(doc, tables, helpers) {
  const manual = new Map(), changes = [], candidate = new Map();
  function block(table, column, code, required_precision = null) {
    manual.set([table, column, code].join('/'), { table, column, code, required_precision });
  }
  const types = repairedNumeric(tables, doc.target_dialect, block);
  for (const [table, entry] of tables) {
    const columns = new Map();
    const rows = entry.inputs.source;
    for (const [column, pair] of entry.columns) {
      const { source, target, steps } = pair;
      const after = types.get(join(table, column)) ?? { ...target };
      if (source.type === 'timestamp') {
        after.fraction_digits = Math.max(source.fraction_digits, target.fraction_digits);
        if (source.basis === 'instant') after.basis = 'instant';
        else if (target.basis === 'instant') block(table, column, 'timezone_policy_required');
      }
      if (source.type === 'varchar') {
        after.length = Math.max(source.length, target.length);
        if (doc.target_dialect === 'oracle' && doc.source_dialect !== 'oracle') block(table, column, 'empty_string_requires_decision');
      }
      if (source.nullable !== target.nullable) {
        if (source.nullable) block(table, column, 'nullable_source_requires_decision');
        else if ([...rows.values()].every(row => row.get(column).value !== null)) after.nullable = false;
        else block(table, column, 'source_integrity_required');
      }
      if (helpers.canonicalize(after) !== helpers.canonicalize(target)) {
        changes.push({ table, column, action: 'storage', before: target, after });
      }
      if (steps.length !== 0) changes.push({ table, column, action: 'remove_steps', before: steps, after: [] });
      columns.set(column, { name: column, source, target: after, steps: [] });
    }
    candidate.set(table, { ...entry, columns, declaration: { ...entry.declaration,
      target_constraints: normalizedKeys(entry.declaration.target_constraints) } });
  }

  function restore(table, rule) {
    changes.push({ table, column: rule.column, action: 'restore_constraint', before: null, after: rule });
  }
  for (const [table, { declaration: { target_constraints: target }, columns }] of candidate) {
    const { lost } = changedRules(candidate, table);
    for (const rule of lost) {
      if (rule.kind === 'foreign_key') continue;
      const { column, kind } = rule;
      const storage = columns.get(column).target;
      if (kind === 'primary_key' && target.primary_key !== null) {
        block(table, column, 'incompatible_primary_key');
        continue;
      }
      if (!isExact(storage) || storage.nullable) {
        block(table, column, 'source_integrity_required');
        continue;
      }
      if (kind === 'primary_key') {
        target.primary_key = column;
        target.unique = target.unique.filter(name => name !== column);
      } else {
        target.unique.push(column);
      }
      restore(table, rule);
    }
    target.unique.sort();
  }
  for (const [table, { columns, declaration }] of candidate) {
    const { target_constraints: target, source_constraints: source } = declaration;
    for (const rule of source.foreign_keys) {
      if (target.foreign_keys.some(key => foreignKey(key) === foreignKey(rule))) continue;
      const parent = candidate.get(rule.references_table);
      const parentKeys = parent.declaration.target_constraints;
      const childType = columns.get(rule.column).target, parentType = parent.columns.get(rule.references_column).target;
      if (isExact(childType) && sameType(childType, parentType) && keyHas(parentKeys, rule.references_column)) {
        target.foreign_keys.push(rule);
        restore(table, { kind: 'foreign_key', ...rule });
      } else {
        block(table, rule.column, 'source_integrity_required');
      }
    }
    target.foreign_keys.sort(byForeign);
  }
  for (const table of candidate.keys()) {
    for (const { column } of changedRules(candidate, table).introduced) {
      block(table, column, 'target_constraint_requires_decision');
    }
  }
  const phases = { storage: 0, remove_steps: 1, restore_constraint: 2 }, address = by('table', 'column');
  changes.sort((a, b) => phases[a.action] - phases[b.action] || address(a, b) ||
    (a.action === 'restore_constraint' ? byConstraint(a.after, b.after) : 0));
  return { candidate, changes, manual: sort([...manual.values()], 'table', 'column', 'code') };
}
const quoting = { mysql: ['`', '`'], sqlserver: ['[', ']'] };
const binarySql = {
  postgres: 'DOUBLE PRECISION', mysql: 'DOUBLE', oracle: 'BINARY_DOUBLE', sqlserver: 'FLOAT(53)', db2: 'DOUBLE',
};
function sqlStorage(dialect, storage) {
  if (storage.type === 'int32') return dialect === 'sqlserver' ? 'INT' : dialect === 'oracle' ? 'NUMBER(10,0)' : 'INTEGER';
  if (storage.type === 'int64') return dialect === 'oracle' ? 'NUMBER(19,0)' : 'BIGINT';
  if (storage.type === 'double') return binarySql[dialect];
  if (storage.type === 'varchar') return dialect === 'oracle' ?
    'VARCHAR2(' + storage.length + ' CHAR)' : 'VARCHAR(' + storage.length + ')';
  if (storage.type === 'decimal') {
    const type = { oracle: 'NUMBER', postgres: 'NUMERIC' }[dialect] ?? 'DECIMAL';
    return `${type}(${storage.precision},${storage.scale})`;
  }
  const fraction = `(${storage.fraction_digits})`, instant = storage.basis === 'instant';
  if (dialect === 'mysql') return 'DATETIME' + fraction;
  if (dialect === 'sqlserver') return (instant ? 'DATETIMEOFFSET' : 'DATETIME2') + fraction;
  const suffix = instant ? ' WITH TIME ZONE' : ' WITHOUT TIME ZONE';
  return 'TIMESTAMP' + fraction + (dialect === 'postgres' || dialect === 'oracle' && instant ? suffix : '');
}
function replayDdl(dialect, original, candidate, manual) {
  const [open, close] = quoting[dialect] ?? ['"', '"'];
  const q = name => open + name + close;
  const shadow = table => q('sm_' + table);
  const tables = [], links = [];
  for (const [table, entry] of candidate) {
    const checks = [
      'Confirm staging names are free.', 'Validate target storage and constraints.',
      'Load exact typed values from source.',
    ];
    if (manual.length) checks.push('Resolve manual blockers before applying the contract.');
    const defs = [];
    let hasInstant = false;
    for (const [column, { target }] of entry.columns) {
      const name = q(column);
      let definition = name + ' ' + sqlStorage(dialect, target);
      if (!target.nullable) definition += ' NOT NULL';
      if (dialect === 'oracle' && integerTypes.includes(target.type)) {
        const [min, max] = bounds(target);
        definition += ` CHECK (${name} BETWEEN ${min} AND ${max})`;
      }
      defs.push(definition);
      hasInstant ||= target.type === 'timestamp' && target.basis === 'instant';
    }
    if (hasInstant) checks.push('Normalize instants to UTC on load and readback.');
    const after = entry.declaration.target_constraints;
    if (after.primary_key !== null) defs.push('PRIMARY KEY (' + q(after.primary_key) + ')');
    for (const column of after.unique) defs.push('UNIQUE (' + q(column) + ')');
    const context = { dialect, table, reload_required: true };
    const before = normalizedKeys(original.get(table).declaration.target_constraints);
    tables.push({ ...context, column: null, action: 'create_shadow_table', before, after,
      statement: `CREATE TABLE ${shadow(table)} (${defs.join(', ')});`, preconditions: checks });
    for (const fk of after.foreign_keys) {
      const { column, references_table, references_column } = fk;
      const parent = `${shadow(references_table)} (${q(references_column)})`;
      const sql = `ALTER TABLE ${shadow(table)} ADD FOREIGN KEY (${q(column)}) REFERENCES ${parent};`;
      links.push({ ...context, column, action: 'add_foreign_key', before: null, after: fk,
        statement: sql, preconditions: checks.concat('Create staging tables and validate parent keys first.') });
    }
  }
  return tables.concat(links);
}

function groupViolations({ rows, violations }) {
  const positions = new Map(rows.map((row, index) => [join(row.table, row.row_id), index]));
  const groups = new Map();
  for (const { table, side, code, constraint, row_ids } of violations) {
    const label = [table, ruleKey(constraint), side, code].join('/');
    const batch = groups.get(label) ?? { table, side, code, constraint, rows: [] };
    batch.rows.push(row_ids.map(id => positions.get(join(table, id))));
    groups.set(label, batch);
  }
  return [...groups.values()];
}

function replayFollowUp(tables, replay, manual, changed) {
  const held = [], actions = new Map();
  function action(table, row_id, column, action, reason) {
    const key = [table, column, action, reason].join('/');
    if (!actions.has(key)) actions.set(key, { table, column, action, reason, row_ids: new Set() });
    if (row_id !== null) actions.get(key).row_ids.add(row_id);
  }
  for (const row of replay.rows) {
    const { table, row_id, mismatch, reasons, source_present, cell_results } = row;
    if (!changed && !mismatch) continue;
    const codes = reasons.concat(row.constraint_violations.map(i => replay.violations[i].code),
      cell_results.flatMap(cell => cell.reasons));
    const reason = differenceCodes.find(code => codes.includes(code));
    if (source_present) action(table, row_id, null, 'reload_from_source', changed ? 'storage_change' : reason);
    if (!mismatch) continue;
    held.push({ table, row_id, column: null, action: 'quarantine_row', reason });
    if (!source_present) action(table, row_id, null, 'obtain_authoritative_value', 'unexpected_target_row');
    for (const { column, reasons } of cell_results) {
      for (const code of reasons) if (Object.hasOwn(cellRemedies, code)) action(table, row_id, column, cellRemedies[code], code);
    }
  }
  for (const { table, constraint, row_ids, code } of replay.violations) {
    for (const id of row_ids) action(table, id, constraint.column, constraintRemedy(code), code);
  }
  for (const { table, column, code } of manual) action(table, null, column, manualRemedy(code), code);
  for (const table of tables.keys()) action(table, null, null, 'repeat_reconciliation', 'fresh_evidence');
  const address = by('table', 'column', 'action', 'reason');
  const reload = [...actions.values()].sort((a, b) => actionPhase[a.action] - actionPhase[b.action] || address(a, b));
  return { quarantine: held, next: reload.map(item => ({ ...item, row_ids: [...item.row_ids].sort() })) };
}

export function replaySchemaMigration(doc, helpers, decoded = decodeDocument(doc, helpers)) {
  const { tables, canonical } = decoded;
  const digest = value => helpers.sha256Hex(helpers.canonicalize(value));
  const analysis = replayAnalysis(doc, tables);
  const from = replayRows(doc, tables, false);
  const { candidate, changes, manual } = replayRepair(doc, tables, helpers);
  const to = replayRows(doc, candidate, true);
  const candidateProofs = replayAnalysis(doc, candidate);
  const hazards = analysis.filter(item => item.hazards.length !== 0);
  const hazardTotal = items => items.reduce((n, item) => n + item.hazards.length, 0);
  const hazardCount = hazardTotal(hazards), remaining = hazardTotal(candidateProofs);
  const safe = remaining === 0;
  const conserved = to.conserved;
  const full = doc.scope === 'full_partition';
  const countsMatch = from.tables.every(item => item.partition_count_matches);
  const closed = full && countsMatch &&
    from.violations.every(item => item.code !== 'orphan_foreign_key' && item.code !== 'reference_unresolved');
  const admissible = closed && from.conserved && manual.length === 0;
  const cutover_go = admissible && hazards.length === 0;
  const repaired = !cutover_go && admissible && safe && conserved;
  const verdict = verdicts[cutover_go ? 0 : repaired ? 1 : 2];
  const blockers = cutover_go ? [] : blockerCodes.filter((_, i) => [
    !full, full && !countsMatch, hazards.length !== 0, from.drifted !== 0, from.violations.length !== 0,
    !from.conserved, !safe, !conserved, manual.length !== 0, repaired,
  ][i]);
  const counts = { submitted_rows_conserved: from.conserved, compared_rows: from.compared,
    mismatched_rows: from.drifted, mismatched_cells: from.cellDrift,
    integrity_violation_count: from.violations.length, blockers };
  const conservation = { full_partition_closed: closed, original_hazard_count: hazardCount, ...counts };
  const evidence = replay => ({ row_results: replay.rows,
    constraint_results: groupViolations(replay), aggregate_results: replay.aggregates });
  const observation = { table_results: from.tables, ...evidence(from), conservation };
  const { partition_id, snapshot_id, scope, source_dialect, target_dialect } = doc;
  const identity = { partition_id, snapshot_id, doc_sha256: helpers.sha256Hex(canonical) };
  const dialects = { source_dialect, target_dialect };
  const repair = { original_hazard_count: hazardCount, remaining_hazard_count: remaining,
    candidate_schema_safe: safe, candidate_projection_conserved: conserved };
  const validation = { ...repair, unresolved_data_count: from.drifted, manual_blockers: manual };
  const proposal = { dialect: target_dialect, tables: [...candidate].map(([name, { columns, declaration }]) => ({
    name, columns: [...columns.values()].map(({ name, target, steps }) => ({ name, target, steps })),
    target_constraints: declaration.target_constraints,
  })) };
  const changed = changes.length !== 0;
  const transforms = [];
  if (changed) for (const [table, { columns }] of candidate) for (const [column, pair] of columns) {
    const { source: input, target: output, steps } = pair;
    transforms.push({ table, column, input, output, steps,
      scale: isExact(output) ? digits(output) : null, rounding: output.rounding ?? null, overflow: output.overflow ?? 'reject' });
  }
  const { quarantine, next } = replayFollowUp(tables, from, manual, changed);
  const plan = {
    schema: repairSchema, ...identity, ...dialects, original_hazards: hazards, proposed_target: proposal,
    changes, transforms, ddl: changed ? replayDdl(target_dialect, tables, candidate, manual) : [],
    quarantine, reload_actions: cutover_go ? [] : next,
    manual_blockers: manual, candidate_validation: validation, cutover_go, ...noWrites,
  };
  const ledger = {
    schema: proofSchema, ...identity, scope, ...observation, column_proofs: analysis,
    candidate_results: { validation, column_proofs: candidateProofs, ...evidence(to) },
    verdict,
  };
  const column_results = analysis.map((item, i) => ({
    ...item, ...from.cellCounts.get(join(item.table, item.column)),
    numeric_reconciliation: from.aggregates.find(a => a.table === item.table && a.column === item.column)?.numeric_reconciliation ?? null,
    candidate_classification: candidateProofs[i].classification,
  }));
  const domain = {
    schema, kind, ...identity, request: doc, scope, ...dialects, verdict, cutover_go,
    ...repair, ...counts,
    table_count: tables.size, column_count: analysis.length, lossless_columns: analysis.length - hazards.length,
    hazardous_columns: hazards.length, source_row_count: from.tables.reduce((n, item) => n + item.source_row_count, 0),
    target_row_count: from.tables.reduce((n, item) => n + item.target_row_count, 0),
    column_results,
    ...Object.fromEntries([analysis, observation, proposal, plan, ledger]
      .map((value, index) => [commitmentFields[index], digest(value)])),
    database_read: false, ...noWrites, completeness_verified: false, honesty_boundary: boundary,
  };
  return { domain, migration_repair_plan: plan, migration_proof_ledger: ledger };
}
const strictHex = (wire, size) => typeof wire === 'string' && wire.length === size && !/[^0-9a-f]/u.test(wire);
function readEnvelope(receipt) {
  check(isRecord(receipt));
  const { attestation_tier: tier, production_audit_eligible: eligible, observed_at, tenant_id,
    key_id, receipt_sha256, signatures, ...domain } = receipt;
  const grade = grades.indexOf(tier);
  check(grade >= 0 && eligible === (grade === 3));
  check(grade === 0 ? !Object.hasOwn(receipt, 'tenant_id') : typeof tenant_id === 'string' &&
    (managedTenant.test(tenant_id) || grade === 3 && standaloneTenant.test(tenant_id)));
  check(validObservation(observed_at));
  check(strictHex(key_id, 64) && strictHex(receipt_sha256, 64) && isRecord(signatures) &&
    Object.keys(signatures).length === 2 && strictHex(signatures.ed25519, 128) && strictHex(signatures.ml_dsa_65, 6618));
  check(conforms(domain, domainShape));
  return domain;
}

function accepts(prove) {
  try {
    return prove();
  } catch {
    return false;
  }
}
export function checkSchemaMigrationIntegers(receipt, helpers) {
  return accepts(() => {
    const domain = readEnvelope(receipt);
    const { request } = domain;
    const { tables } = decodeDocument(request, helpers);
    const { source_dialect: from, target_dialect: to } = request;
    check(domain.source_dialect === from && domain.target_dialect === to);
    for (const { table, column, hazards, numeric_reconciliation: numbers } of domain.column_results) {
      const { source, target } = tables.get(table)?.columns.get(column) ?? {};
      check(source && isExact(source) === (numbers !== null));
      for (const { witness } of hazards) {
        for (const key of ['source_value', 'source_min', 'source_max', 'target_min', 'target_max']) {
          if (typeof witness[key] !== 'string') continue;
          const destination = key.startsWith('target');
          readCell(witness[key], destination ? target : source, destination ? to : from);
        }
      }
      if (numbers) for (const { non_null_count, sum, min, max } of [numbers.source, numbers.observed, numbers.projected]) {
        check([sum, min, max].every(amount => (amount === null) === (non_null_count === 0)));
      }
    }
    return true;
  });
}

function checkedReplay(receipt, helpers) {
  const actual = readEnvelope(receipt);
  const decoded = decodeDocument(receipt.request, helpers);
  check(helpers.sha256Hex(decoded.canonical) === receipt.doc_sha256);
  const expected = replaySchemaMigration(receipt.request, helpers, decoded);
  check(helpers.canonicalize(actual) === helpers.canonicalize(expected.domain));
  return expected;
}

export function checkSchemaMigrationReceipt(receipt, helpers) {
  return accepts(() => Boolean(checkedReplay(receipt, helpers)));
}
const echoes = ['partition_id', 'snapshot_id', 'scope'];
const receiptEchoes = echoes.concat(Object.keys(dialectFields));
export function bindSchemaMigrationProve(document, body, helpers) {
  const { canonical, extra } = decodeDocument(document, helpers, true);
  return receipt => !extra && accepts(() => canonical === body && canonical === helpers.canonicalize(receipt.request) &&
    helpers.sha256Hex(canonical) === receipt.doc_sha256 &&
    receiptEchoes.every(key => document[key] === receipt[key])) ?
    null : 'Migration proof must match the request.';
}

const artifactRule = (field, shape) => ({
  fields: { [field]: shape }, digestField: field + '_sha256', due: () => true,
  matches: (receipt, supplied, helpers) => accepts(() => {
    check(isRecord(supplied) && Object.keys(supplied).length === 1 && Object.hasOwn(supplied, field));
    check(conforms(supplied[field], shape));
    const expected = checkedReplay(receipt, helpers)[field];
    const canonical = helpers.canonicalize(supplied[field]);
    return canonical === helpers.canonicalize(expected) && helpers.sha256Hex(canonical) === receipt[field + '_sha256'];
  }),
});
const repairRule = artifactRule('migration_repair_plan', repairPlanShape);
const ledgerRule = artifactRule('migration_proof_ledger', proofLedgerShape);
export const checkMigrationRepairPlan = repairRule.matches, checkMigrationProofLedger = ledgerRule.matches;
const help = 'Prove migration equivalence for submitted contracts and rows and verify an exact repair.';
const limit = 'Up to 3 tables, 16 columns, 24 distinct row identities, 96 logical cells and 12,288 canonical request bytes.';
const verifier = {
  graded: true,
  alwaysFalse: ['database_read', 'ddl_executed', 'data_changed', 'completeness_verified'],
  invariants: [{ description: 'carry a complete and exact migration proof', holds: checkSchemaMigrationReceipt }],
  integers: [{ description: 'carry exact bounded migration measurements', holds: checkSchemaMigrationIntegers }],
  artifacts: [repairRule, ledgerRule],
};
export default {
  type: 'stateless', api: kind, units: 4,
  catalog: { name: 'Schema Migration Equivalence API', domain: 'Data migration', note: help, limit },
  release: { keywords: ['schema-migration'], scopeNote: boundary, capabilityDomain: 'Data migration' },
  operations: [{
    path, kind, schema, method: 'proveSchemaMigration', tool: 'prove_schema_migration', command: 'prove-schema-migration',
    label: 'Schema migration equivalence', parse: { exactNumbers: true, exactIntCode, responseExactNumbers: true },
    documentSchema: input, documentDescription: description, toolDescription: help, echoes,
    bind: bindSchemaMigrationProve, maxResponseBytes: 524288, verifier, cli: { help },
    release: { exampleFile: 'schema-migration-prove.json', boundary },
  }],
};
