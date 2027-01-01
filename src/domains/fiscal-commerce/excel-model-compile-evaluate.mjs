import { CURRENCY_EXPONENTS } from './obligation-netting-schema.mjs';
import { compareCells, sorted } from './excel-model-compile-input.mjs';
import {
	add, binaryText, encoded, minus, NumericError, ONE, order, proofSides, quotient, read, rounded,
	shortestDiffers, text, timesValue, ZERO,
} from './excel-model-compile-math.mjs';
import { item } from './excel-model-compile-repair.mjs';
import { ARITHMETIC_ERRORS, LIMIT } from './excel-model-compile-schema.mjs';

const rational = {
	make: read, zero: ZERO, one: ONE, add, subtract: minus, multiply: timesValue, divide: quotient,
	sign: value => order(value, ZERO), order, negative: value => ({ p: -value.p, q: value.q }),
	round: (value, digits, mode) => rounded(value, Number(digits.p), mode),
};
const float = {
	make: Number, zero: 0, one: 1,
	add: (a, b) => a + b, subtract: (a, b) => a - b, multiply: (a, b) => a * b,
	divide(a, b) {
		if (b === 0) throw new NumericError('division_by_zero');
		return a / b;
	},
	sign: Math.sign, order: (a, b) => a === b ? 0 : a < b ? -1 : 1, negative: a => -a,
	round(value, digits, mode) {
		const factor = 10 ** digits, shifted = Math.abs(value) * factor;
		const units = mode === 'ROUNDUP' ? Math.ceil(shifted) :
			mode === 'ROUNDDOWN' ? Math.trunc(shifted) : Math.floor(shifted + 0.5);
		return Math.sign(value) * units / factor;
	},
};

function interpret(program, algebra, fetchCell, fetchParam, tracer, start = program.root) {
	const { instructions } = program;
	function compute(index) {
		const op = instructions[index];
		const argument = n => compute(op.args[n]);
		const spread = child => {
			const code = instructions[child];
			return code.op === 'range' ? code.cells.map(fetchCell) : [compute(child)];
		};
		function invoke() {
			switch (op.name) {
				case 'IF': {
					const branch = argument(0) ? 1 : 2;
					tracer.selected.set(index, branch);
					return argument(branch);
				}
				case 'IFERROR': {
					try {
						const primary = argument(0);
						tracer.selected.set(index, 0);
						return primary;
					} catch (error) {
						if (!(error instanceof NumericError) || !ARITHMETIC_ERRORS.includes(error.message)) throw error;
						tracer.recovered.add(error.message);
						tracer.selected.set(index, 1);
						return argument(1);
					}
				}
				case 'NOT': return !argument(0);
				case 'AND': return op.args.map(compute).every(Boolean);
				case 'OR': return op.args.map(compute).some(Boolean);
				case 'ABS': {
					const value = argument(0);
					return algebra.sign(value) < 0 ? algebra.negative(value) : value;
				}
				case 'ROUND': case 'ROUNDUP': case 'ROUNDDOWN':
					return algebra.round(argument(0), argument(1), op.name);
				case 'NPV': {
					const rate = argument(0);
					if (algebra.order(rate, algebra.negative(algebra.one)) <= 0) throw new NumericError('invalid_discount_rate');
					const divisor = algebra.add(algebra.one, rate);
					const flows = op.args.slice(1).flatMap(spread);
					return flows.reduceRight((balance, flow) => algebra.divide(algebra.add(balance, flow), divisor), algebra.zero);
				}
				case 'SUMPRODUCT': {
					const ranges = op.args.map(spread);
					return ranges[0].reduce((sum, value, row) => {
						const product = ranges.slice(1).reduce((step, range) => algebra.multiply(step, range[row]), value);
						return algebra.add(sum, product);
					}, algebra.zero);
				}
				default: {
					const values = op.args.flatMap(spread);
					if (op.name === 'SUM' || op.name === 'AVERAGE') {
						const sum = values.reduce(algebra.add, algebra.zero);
						return op.name === 'SUM' ? sum : algebra.divide(sum, algebra.make(String(values.length)));
					}
					const direction = op.name === 'MIN' ? 1 : -1;
					return values.reduce((a, b) => direction * algebra.order(a, b) > 0 ? b : a);
				}
			}
		}
		let result;
		switch (op.op) {
			case 'decimal': result = algebra.make(op.value); break;
			case 'reference': result = fetchCell(op.cell); break;
			case 'parameter': result = fetchParam(op.name); break;
			case 'boolean': result = op.value; break;
			case 'positive': result = argument(0); break;
			case 'negate': result = algebra.negative(argument(0)); break;
			case 'call': result = invoke(); break;
			case 'compare': {
				const sign = algebra.order(argument(0), argument(1));
				return {
					'=': sign === 0, '<>': sign !== 0, '<': sign < 0, '<=': sign <= 0, '>': sign > 0, '>=': sign >= 0,
				}[op.comparator];
			}
			default: {
				const left = argument(0), right = argument(1);
				if (op.op === 'divide') tracer.divided.add(index);
				result = algebra[op.op](left, right);
			}
		}
		if (typeof result === 'number' && !Number.isFinite(result)) throw new NumericError('diagnostic_unavailable');
		return result;
	}
	return compute(start);
}

const makeTrace = () => ({ selected: new Map(), recovered: new Set(), divided: new Set() });
function pass(order, programs, environment, math) {
	const outcomes = new Map(), traces = new Map();
	function get(cell) {
		const entry = outcomes.get(cell);
		if (entry && !entry.reason) return entry.value;
		throw new NumericError(entry?.reason ?? 'circular_reference');
	}
	const params = new Map([...environment].map(([key, value]) => [key, math.make(value)]));
	for (const cell of order) {
		const events = makeTrace();
		traces.set(cell, events);
		try {
			outcomes.set(cell, { value: interpret(programs.get(cell), math, get, name => params.get(name), events) });
		} catch (error) {
			if (!(error instanceof NumericError)) throw error;
			outcomes.set(cell, { reason: error.message });
		}
	}
	return { outcomes, traces, get };
}
class UnknownError extends Error {}
function unknown() { throw new UnknownError(); }
const unavailable = error => error instanceof UnknownError || error.message === LIMIT;

function constantReader(graph) {
	const constants = new Map();
	function get(cell) {
		const entry = constants.get(cell);
		if (!entry) return unknown();
		if (entry.reason) throw new NumericError(entry.reason);
		return entry.value;
	}
	for (const cell of graph.order) {
		try {
			const value = interpret(graph.programs.get(cell), rational, get, unknown, makeTrace());
			constants.set(cell, { value });
		} catch (error) {
			if (error instanceof NumericError) constants.set(cell, { reason: error.message });
			else if (!unavailable(error)) throw error;
		}
	}
	return get;
}
function staticZero(program, index, get) {
	try { return interpret(program, rational, get, unknown, makeTrace(), index).p === 0n; }
	catch (error) {
		if (error instanceof NumericError || unavailable(error)) return false;
		throw error;
	}
}
function resultsFor(source, evaluation, baseline, exponent) {
	return [...source.outputs].sort((a, b) => compareCells(a.cell, b.cell)).map(({ cell, format }) => {
		const entry = evaluation.outcomes.get(cell);
		if (!entry || entry.reason) return { cell, format, status: 'unavailable', reason: entry?.reason ?? 'circular_reference' };
		const places = format === 'money' ? exponent : 8;
		const keep = format === 'money' ? places : 0;
		const result = { cell, format, status: 'ok', value: encoded(entry.value, places, keep) };
		if (baseline) {
			const prev = baseline.get(cell);
			result.delta = prev && !prev.reason
				? { status: 'ok', value: encoded(minus(entry.value, prev.value), places, keep) }
				: { status: 'unavailable', reason: 'base_unavailable' };
		}
		return result;
	});
}
export function simulate(source, model, graph, phase, scenario, baseline) {
	const overrides = sorted(scenario.overrides, 'name'), scenario_id = scenario.id;
	const env = new Map(model.parameters);
	for (const row of overrides) env.set(row.name, row.value);
	const numbers = pass(graph.order, graph.programs, env, rational);
	const binary = pass(graph.order, graph.programs, env, float);
	const exponent = CURRENCY_EXPONENTS[source.currency];
	const outputs = resultsFor(source, numbers, baseline, exponent);
	const formats = new Map(source.outputs.map(row => [row.cell, row.format]));
	const errors = [], findings = [], drift = [], proofs = [];
	const note = (code, severity, cell, evidence = []) => findings.push(item(phase, code, severity, cell, scenario_id, evidence));

	let getConstant;
	for (const cell of graph.keys) {
		const actual = numbers.outcomes.get(cell);
		if (!actual || actual.reason) {
			const reason = actual?.reason ?? 'circular_reference';
			errors.push({ cell, reason });
			if (ARITHMETIC_ERRORS.includes(reason)) note(reason, 'error', cell);
		}
		const trace = numbers.traces.get(cell);
		const program = graph.programs.get(cell);
		for (const [index, op] of program.instructions.entries()) {
			if (op.op === 'divide' && !trace?.divided.has(index) &&
					staticZero(program, op.args[1], getConstant ??= constantReader(graph))) {
				note('potential_division_by_zero', 'warning', cell);
			}
		}
		if (!actual) continue;
		const approximateTrace = binary.traces.get(cell);
		for (const code of trace.recovered) note(code, 'warning', cell, ['recovered']);
		const reasons = [];
		const branches = trace.selected, binaryBranches = approximateTrace.selected;
		if (branches.size !== binaryBranches.size || [...branches].some(([key, value]) => value !== binaryBranches.get(key))) reasons.push('branch');
		const approx = binary.outcomes.get(cell);
		let exact_display = null, binary_display = null, binary_shortest = null;
		if (!actual.reason) {
			const money = formats.get(cell) !== 'decimal', places = money ? exponent : 8, keep = money ? exponent : 0;
			exact_display = text(actual.value, places, keep);
			if (approx.reason) reasons.push('unavailable');
			else {
				binary_display = binaryText(approx.value, places, keep);
				binary_shortest = String(approx.value);
				if (binary_display === null) reasons.push('unavailable');
				else if (binary_display !== exact_display) reasons.push('display');
				if (shortestDiffers(actual.value, binary_shortest)) reasons.push('shortest_decimal');
			}
		} else if (approx.reason !== actual.reason) reasons.push('unavailable');
		if (reasons.length) {
			note('binary_float_drift', 'warning', cell, reasons);
			drift.push({ phase, scenario_id, cell, reasons, exact_display, binary_display, binary_shortest });
		}
	}
	for (const guard of sorted(source.guardrails, 'id')) {
		const proof = { guardrail_id: guard.id, scenario_id, kind: guard.kind };
		const cell = guard.balance ?? guard.revenue;
		try {
			const left = numbers.get(cell);
			const right = guard.balance ? read(guard.minimum) : numbers.get(guard.cost);
			if (!guard.balance && left.p <= 0n) throw new NumericError('nonpositive_revenue');
			const [lhs, rhs] = proofSides(guard.kind, left, right, guard.minimum_bps);
			const passed = lhs >= rhs;
			proofs.push({ ...proof, status: 'ok', lhs: String(lhs), rhs: String(rhs), comparison: '>=', passed });
			if (!passed) note('guardrail_breach', 'error', cell, [guard.id]);
		} catch (error) {
			if (!(error instanceof NumericError)) throw error;
			proofs.push({ ...proof, status: 'undefined', passed: false, reason: error.message });
			note('guardrail_undefined', 'error', cell, [guard.id, error.message]);
		}
	}
	return {
		calculation: { status: errors.length ? 'unavailable' : 'ok', scenario_id, overrides, outputs, errors },
		outcomes: numbers.outcomes, findings, drift, proofs,
	};
}
