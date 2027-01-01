const IDENTIFIER_PATTERN = '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$';
const SHA256_PATTERN = '^[a-f0-9]{64}$';
const UCUM_SYSTEM = 'http://unitsofmeasure.org';
const matches = (value, re) => typeof value === 'string' && re.exec(value)?.[0] === value;

const kind = 'clinical_hl7_to_fhir';
const schema = 'presencis-clinical-hl7-to-fhir-v1';
const invalidRequest = 'invalid_clinical_hl7_to_fhir_request';

const MAX_MESSAGE_BYTES = 262_144;
const MAX_SEGMENTS = 256;
const MAX_SEGMENT_BYTES = 16_384;
const MAX_FIELDS = 64;
const MAX_FIELD_BYTES = 8_192;
const MAX_RESOURCES = 256;
const MAX_BUNDLE_BYTES = 245_760;
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});
const byteLength = text => encoder.encode(text).length;

const privacyModes = ['pseudonymize', 'preserve_for_ehr'];
const bundleTypes = ['collection', 'transaction', 'message'];
const profiles = ['fhir_r4', 'uk_core_r4'];
const versions = '2.3 2.3.1 2.4 2.5 2.5.1 2.6 2.7 2.7.1 2.8 2.8.1 2.8.2'.split(' ');
const adtTriggers = ['A01', 'A02', 'A03', 'A04', 'A08'];
const messageTypes = [...adtTriggers.map(trigger => 'ADT^' + trigger), 'ORU^R01', 'ORM^O01'];
const resourceTypes = 'Patient Encounter DiagnosticReport Observation AllergyIntolerance ServiceRequest MedicationRequest MessageHeader'.split(' ');
const emptyCounts = () => Object.fromEntries(resourceTypes.map(type => [type, 0]));
const clinicalTypes = new Set(resourceTypes.slice(0, -1));
const ukProfile = type => 'https://fhir.hl7.org.uk/StructureDefinition/UKCore-' + type;

export const HONESTY_BOUNDARY = 'NHS clinical-safety-aligned design (DCB0129/0160); decision-support evidence — does not replace licensed clinical judgement or constitute a CSO-approved clinical safety case.' +
	' Tier A deterministic HL7v2 ER7 to FHIR R4 wire transformation. ' +
	'No clinical interpretation, diagnosis, scoring, re-thresholding or EHR writeback is performed. ' +
	'Source observation flags are relayed as supplied. ' +
	'Uninterpreted segments are reported or refused. ' +
	'The signed receipt contains no direct patient identifiers or submitted clinical text. ' +
	'The preserve_for_ehr side artifact carries caller-supplied patient fields. ' +
	'Pseudonymization removes mapped direct Patient identifiers but does not anonymize clinical text. ' +
	'Digests can be tested against candidate inputs. ' +
	'Profile selection does not establish full profile conformance.';

const singleFrameFindings = ['unsupported_batch_wrapper', 'msh_missing', 'msh_too_short',
	'bad_encoding_characters', 'duplicate_delimiters'];
const stages = [
	['refuse_input_digest_mismatch', ['input_digest_mismatch']],
	['refuse_malformed_hl7', [...singleFrameFindings, 'empty_segment', 'multiple_messages', 'bad_segment_id']],
	['refuse_malformed_hl7', ['segment_limit_exceeded', 'segment_too_large', 'field_limit_exceeded', 'field_too_large',
		'repetition_limit_exceeded', 'component_limit_exceeded', 'subcomponent_limit_exceeded']],
	['refuse_malformed_hl7', ['bad_escape', 'unsupported_character_set', 'forbidden_control', 'bad_message_type',
		'control_id_missing', 'bad_timestamp', 'unsupported_hl7_version']],
	['refuse_unsupported_message_type', ['unsupported_message_type']],
	['refuse_clinical_safety_violation', ['multiple_patients_in_message', 'multiple_encounters_in_message']],
	['refuse_missing_required_segment', ['pid_missing', 'patient_identifier_missing', 'pv1_missing', 'obr_missing',
		'obx_missing', 'orc_missing', 'order_detail_missing']],
	['refuse_clinical_safety_violation', ['invalid_segment_order', 'unexpected_clinical_segment',
		'invalid_nhs_number_check_digit', 'conflicting_nhs_numbers', 'invalid_encounter_period']],
	['refuse_uninterpreted_segment', ['uninterpreted_segment_present']],
	['refuse_unsupported_mapping', ['required_field_missing', 'unsupported_patient_class', 'unsupported_observation_type',
		'unsupported_observation_status', 'unsupported_report_status', 'unsupported_allergy_severity',
		'unsupported_order_control', 'unsupported_order_status', 'unsupported_repetition', 'unsupported_component',
		'invalid_numeric_value', 'invalid_dose_range']],
	['refuse_output_limit', ['resource_limit_exceeded', 'bundle_size_exceeded']],
	['converted_with_warnings', ['line_ending_normalized', 'timestamp_minute_precision', 'uninterpreted_segment_present',
		'unmapped_field_present', 'coding_unmapped', 'unit_unmapped']],
	['converted', []],
];
const findingsAt = (stage, found) => stages[stage - 1][1].filter(code => found.has(code));
const familyRequirements = {ADT: ['pv1_missing'], ORU: ['obr_missing', 'obx_missing'], ORM: ['orc_missing', 'order_detail_missing']};

const segmentId = /^[A-Z][A-Z0-9]{2}$/;
const wrappers = new Set(['FHS', 'BHS', 'BTS', 'FTS']);

function frame(message, found) {
	const normalized = message.replace(/\r\n|\n/g, '\r');
	if (message.includes('\n')) found.add('line_ending_normalized');
	const wire = normalized.endsWith('\r') ? normalized.slice(0, -1) : normalized;
	const firstEnd = wire.indexOf('\r');
	const header = firstEnd < 0 ? wire : wire.slice(0, firstEnd);
	const delimiters = header.slice(3, 8);
	if (!header.startsWith('MSH')) found.add('msh_missing');
	else if (header.length < 8) found.add('msh_too_short');
	else if (header[8] !== delimiters[0] || !/^[!-~]{5}$/.test(delimiters)) found.add('bad_encoding_characters');
	else if (new Set(delimiters).size !== 5) found.add('duplicate_delimiters');

	const segments = [];
	let start = 0;
	let count = 0;
	while (start <= wire.length) {
		const next = wire.indexOf('\r', start);
		const end = next < 0 ? wire.length : next;
		const raw = wire.slice(start, end);
		const id = raw.slice(0, 3);
		if (wrappers.has(id)) found.add('unsupported_batch_wrapper');
		if (!raw) found.add('empty_segment');
		else if (count > 0 && id === 'MSH') found.add('multiple_messages');
		else if (!segmentId.test(id) || (count > 0 && raw[3] !== delimiters[0])) found.add('bad_segment_id');
		if (count < MAX_SEGMENTS) segments.push({id, index: count, raw});
		count++;
		start = end + 1;
	}
	if (count > MAX_SEGMENTS) found.add('segment_limit_exceeded');
	const codes = findingsAt(2, found);
	if (singleFrameFindings.includes(codes[0])) codes.slice(1).forEach(code => found.delete(code));
	return codes.length ? null : {segments, delimiters};
}

const namedEscapes = 'FSRET';
const hexDigit = /^[0-9a-fA-F]$/;
const hexBytes = hex => Uint8Array.from(hex.match(/../g), pair => Number.parseInt(pair, 16));
const hexEscapeDelimiter = escape => escape === 'X' || hexDigit.test(escape);
const FORBIDDEN_NON_TEXT = /[\u0000-\u001f\u007f-\u009f]/u;
const FORBIDDEN_TEXT = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/u;

function shortEscapeEnd(text, open, escape) {
	const start = open + 1;
	if (namedEscapes.includes(text[start]) && text[start + 1] === escape) return start + 1;
	if (text.startsWith('.br' + escape, start)) return start + 3;
}

function resolveEscapes(text, escape) {
	const marks = [], markAt = new Map();
	for (let pos = text.indexOf(escape); pos !== -1; pos = text.indexOf(escape, pos + 1)) {
		markAt.set(pos, marks.length);
		marks.push(pos);
	}
	const err = new Uint32Array(marks.length + 1);
	const closeIdx = new Int32Array(marks.length).fill(-1);
	let bytes;
	for (let i = marks.length - 1; i >= 0; i--) {
		const open = marks[i];
		err[i] = 1 + err[i + 1];
		const short = markAt.get(shortEscapeEnd(text, open, escape));
		if (short !== undefined && err[short + 1] < err[i]) {
			err[i] = err[short + 1];
			closeIdx[i] = short;
		}
		if (text[open + 1] !== 'X') continue;
		bytes ??= new Uint8Array(1024);
		// Break ties in favor of the shortest valid escape.
		for (let len = 1, at = open + 2; len <= bytes.length && err[i] > 0; len++, at += 2) {
			if (!hexDigit.test(text[at]) || !hexDigit.test(text[at + 1])) break;
			bytes[len - 1] = Number.parseInt(text.slice(at, at + 2), 16);
			const j = markAt.get(at + 2);
			if (j === undefined || err[j + 1] >= err[i]) continue;
			try {
				if (FORBIDDEN_NON_TEXT.test(decoder.decode(bytes.subarray(0, len)))) continue;
				err[i] = err[j + 1];
				closeIdx[i] = j;
			} catch {
				// A later boundary may complete this UTF-8 sequence.
			}
		}
	}
	const closes = new Map();
	for (let i = 0; i < marks.length; i++) {
		const j = closeIdx[i];
		if (j < 0) continue;
		closes.set(marks[i], marks[j]);
		i = j;
	}
	return closes;
}

function escapeEnd(text, open, escape, closes) {
	const close = closes ? closes.get(open) : shortEscapeEnd(text, open, escape);
	return close ?? text.indexOf(escape, open + 1);
}

function splitBounded(text, separator, escape, max, finding, found) {
	const closes = hexEscapeDelimiter(escape) && text.includes(escape) ? resolveEscapes(text, escape) : null;
	const parts = [];
	let start = 0;
	for (let i = 0; i < text.length; i++) {
		if (text[i] === escape) {
			const close = escapeEnd(text, i, escape, closes);
			if (close === -1) break; // Decode reports the unterminated escape in stage 4.
			i = close;
		} else if (text[i] === separator) {
			if (parts.length === max - 1) {
				found.add(finding);
				return null;
			}
			parts.push(text.slice(start, i));
			start = i + 1;
		}
	}
	parts.push(text.slice(start));
	return parts;
}

function splitSegments({segments, delimiters}, found) {
	const [field, component, repetition, escape, subcomponent] = delimiters;
	const split = (value, separator, limit, level) => splitBounded(value, separator, escape, limit, level + '_limit_exceeded', found);
	for (const segment of segments) {
		const {raw, index} = segment;
		if (byteLength(raw) > MAX_SEGMENT_BYTES) {
			found.add('segment_too_large');
			continue;
		}
		const msh = index === 0;
		const fields = split(raw.slice(msh ? 9 : 4), field, MAX_FIELDS - (msh ? 2 : 0), 'field');
		if (!fields) continue;
		segment.fields = msh ? [null, [[[field]]], [[[delimiters.slice(1)]]]] : [null];
		for (const rawField of fields) {
			if (byteLength(rawField) > MAX_FIELD_BYTES) {
				found.add('field_too_large');
				segment.fields.push([]);
				continue;
			}
			const reps = split(rawField, repetition, 32, 'repetition') ?? [];
			segment.fields.push(reps.map(rep => (split(rep, component, 32, 'component') ?? [])
				.map(part => split(part, subcomponent, 16, 'subcomponent'))));
		}
	}
}

// Preserve empty slots in fields, repetitions and components.
const repetitions = (segment, number) => segment?.fields[number] ?? [];
const leaf = (rep, component = 1, sub = 1) => rep?.[component - 1]?.[sub - 1] ?? '';
const first = (segment, number, component) => leaf(repetitions(segment, number)[0], component);
const occupied = reps => reps.some(rep => rep.some(part => part.some(Boolean)));
const has = (segment, number) => occupied(repetitions(segment, number));

const textComponents = {
	PID: {5: [1, 2, 3, 4, 5], 11: [1, 2, 3, 4, 5, 6]},
	PV1: {3: [1, 2, 3]},
	AL1: {3: [2, 5], 5: [1]},
	OBR: {4: [2, 5]},
	OBX: {3: [2, 5], 6: [2]},
	RXO: {1: [2, 5], 4: [2]},
};

function decodeLeaf(raw, escape, escapeValues, text, found) {
	if (FORBIDDEN_NON_TEXT.test(raw)) found.add('forbidden_control');
	if (!raw.includes(escape)) return raw;
	const closes = hexEscapeDelimiter(escape) ? resolveEscapes(raw, escape) : null;
	let decoded = '';
	let start = 0;
	for (let open = raw.indexOf(escape); open !== -1; open = raw.indexOf(escape, start)) {
		decoded += raw.slice(start, open);
		const close = escapeEnd(raw, open, escape, closes);
		const code = close < 0 ? '' : raw.slice(open + 1, close);
		if (escapeValues.has(code)) decoded += escapeValues.get(code);
		else if (code === '.br') {
			if (!text) found.add('forbidden_control');
			decoded += '\n';
		} else if (/^X(?:[a-fA-F0-9]{2}){1,1024}$/.test(code)) {
			try {
				const value = decoder.decode(hexBytes(code.slice(1)));
				if (FORBIDDEN_NON_TEXT.test(value)) found.add('forbidden_control');
				decoded += value;
			} catch {
				found.add('bad_escape');
			}
		} else found.add('bad_escape');
		if (close < 0) return decoded;
		start = close + 1;
	}
	return decoded + raw.slice(start);
}

function decodeSegments({segments, delimiters}, found) {
	const escapeValues = new Map([...namedEscapes].map((key, i) => [key, delimiters[i]]));
	let nonAscii = false;
	for (const segment of segments) {
		const {id, index, fields} = segment;
		nonAscii ||= /[^\x00-\x7f]/u.test(segment.raw);
		delete segment.raw;
		segment.badFields = new Set();
		for (let n = index === 0 ? 3 : 1; n < fields.length; n++) {
			const issues = new Set();
			const text = id === 'OBX' && n === 5
				? (first(segment, 2) === 'ST' ? [1] : codedObservation(first(segment, 2)) ? [2, 5] : [])
				: textComponents[id]?.[n] ?? [];
			for (const rep of fields[n]) for (const [i, part] of rep.entries()) {
				for (const [j, value] of part.entries()) {
					part[j] = decodeLeaf(value, delimiters[3], escapeValues, j === 0 && text.includes(i + 1), issues);
					nonAscii ||= /[^\x00-\x7f]/u.test(part[j]);
				}
			}
			if (issues.size) segment.badFields.add(n);
			for (const issue of issues) found.add(issue);
		}
	}
	return nonAscii;
}

const timestampPattern = /^(\d{4})(\d{2})(\d{2})(?:(\d{2})(\d{2})(\d{2})?([+-])(\d{2})(\d{2}))?$/;

function parseTimestamp(value, dateOnly, found) {
	const match = timestampPattern.exec(value);
	const bad = () => { found.add('bad_timestamp'); return null; };
	if (!match || (dateOnly && match[4] !== undefined)) return bad();
	const [, y, m, d, h, min, sec, sign, offH, offM] = match;
	const date = `${y}-${m}-${d}`;
	const clock = `${h ?? '00'}:${min ?? '00'}:${sec ?? '00'}`;
	if (y === '0000' || Number(h) > 23 || Number(min) > 59 || Number(sec) > 59 ||
			Number(offH) > 23 || Number(offM) > 59) return bad();
	const local = new Date(0);
	local.setUTCFullYear(Number(y), Number(m) - 1, Number(d));
	local.setUTCHours(Number(h ?? 0), Number(min ?? 0), Number(sec ?? 0), 0);
	const expected = `${date}T${clock}.000Z`;
	if (local.toISOString() !== expected) return bad();
	if (!h) return {value: date, ms: local.getTime(), dateOnly: true};
	const offset = (sign === '-' ? -1 : 1) * (Number(offH) * 60 + Number(offM)) * 60_000;
	const ms = local.getTime() - offset;
	const utc = new Date(ms).toISOString();
	if (utc.length !== 24 || utc.startsWith('0000') || new Date(ms + offset).toISOString() !== expected) return bad();
	if (sec === undefined) found.add('timestamp_minute_precision');
	return {value: utc.slice(0, 19) + 'Z', ms, dateOnly: false};
}

const timestamps = {MSH: [7], PID: [7], EVN: [2], PV1: [44, 45], OBR: [7], OBX: [14], ORC: [9]};

function inspectWire(frame, found) {
	const {segments} = frame;
	const header = segments[0];
	const nonAscii = decodeSegments(frame, found);
	const charset = first(header, 18);
	const charsetReps = repetitions(header, 18);
	if (!header.badFields.has(18) && (charsetReps.length > 1 ||
			(charsetReps.length === 1 && (charsetReps[0].length !== 1 || charsetReps[0][0].length !== 1)) ||
			!['', 'ASCII', 'UNICODE UTF-8', 'UTF-8'].includes(charset) || (charset === 'ASCII' && nonAscii))) {
		found.add('unsupported_character_set');
	}
	const [type] = repetitions(header, 9);
	const family = leaf(type), trigger = leaf(type, 2);
	const messageType = family + '^' + trigger;
	const structure = ['ADT^A04', 'ADT^A08'].includes(messageType) ? 'ADT_A01' : family + '_' + trigger;
	if (!header.badFields.has(9) && (repetitions(header, 9).length !== 1 || !type || type.length < 2 || type.length > 3 ||
			type.some(part => part.length !== 1) || !matches(family, segmentId) || !matches(trigger, segmentId) ||
			(type.length === 3 && leaf(type, 3) !== structure))) found.add('bad_message_type');
	if (!header.badFields.has(10) && !first(header, 10)) found.add('control_id_missing');
	const version = first(header, 12);
	if (!header.badFields.has(12) && !versions.includes(version)) found.add('unsupported_hl7_version');

	for (const segment of segments) {
		segment.times = {};
		for (const number of timestamps[segment.id] ?? []) {
			if (segment.badFields.has(number) || (segment.id !== 'MSH' && !has(segment, number))) continue;
			segment.times[number] = parseTimestamp(first(segment, number), segment.id === 'PID', found);
		}
	}
	return {family, trigger, messageType, version};
}

const adtOrder = ['MSH', 'EVN', 'PID', 'PV1', 'AL1'];
const commonOrder = ['MSH', 'PID', 'PV1'];
const ormDetails = ['OBR', 'RXO'];
const familySegments = {ADT: adtOrder, ORU: [...commonOrder, 'OBR', 'OBX'], ORM: [...commonOrder, 'ORC', ...ormDetails]};
const known = new Set(Object.values(familySegments).flat());

function groupDetails(segments, ownerId, detailIds) {
	const groups = new Map();
	let owner = null;
	let orphan = false;
	for (const segment of segments) {
		if (segment.id === ownerId) {
			owner = segment;
			groups.set(owner, []);
		} else if (detailIds.includes(segment.id)) {
			if (owner) groups.get(owner).push(segment);
			else orphan = true;
		}
	}
	return {groups, orphan};
}

function inspectGrammar(segments, family, found) {
	const patient = segments.find(segment => segment.id === 'PID');
	const visit = segments.find(segment => segment.id === 'PV1');
	const identifiers = repetitions(patient, 3).map(rep => [leaf(rep), leaf(rep, 4), leaf(rep, 4, 2), leaf(rep, 4, 3), leaf(rep, 5)]);
	if (!patient) found.add('pid_missing');
	else if (!identifiers.length || identifiers.some(identity =>
		!identity[0] || (isNhs(identity) && !identity[0].replaceAll(' ', '')))) found.add('patient_identifier_missing');

	let groups, orphan;
	if (family === 'ADT') {
		if (!visit) found.add('pv1_missing');
	} else {
		const oru = family === 'ORU';
		const detailIds = oru ? ['OBX'] : ormDetails;
		({groups, orphan} = groupDetails(segments, oru ? 'OBR' : 'ORC', detailIds));
		if (!groups.size) found.add(oru ? 'obr_missing' : 'orc_missing');
		if (!segments.some(segment => detailIds.includes(segment.id)) || [...groups.values()].some(details => !details.length)) {
			found.add(oru ? 'obx_missing' : 'order_detail_missing');
		}
	}
	return {patient, visit, identifiers, groups, orphan};
}

function checkOrder(segments, family, {groups, orphan}, found) {
	const rank = family === 'ADT' ? adtOrder : commonOrder;
	let previous = -1;
	let event = false;
	for (const {id} of segments) {
		if (!familySegments[family].includes(id)) {
			found.add('unexpected_clinical_segment');
			continue;
		}
		const position = rank.indexOf(id);
		const comparable = position < 0 ? rank.length : position;
		if (comparable < previous || (id === 'EVN' && event)) found.add('invalid_segment_order');
		if (id === 'EVN') event = true;
		previous = comparable;
	}
	if (orphan || (family === 'ORM' && [...groups.values()].some(details => details.length > 1))) {
		found.add('invalid_segment_order');
	}
}

function nhsNumberValid(value) {
	if (!matches(value, /^[0-9]{10}$/)) return false;
	let sum = 0;
	for (let i = 0; i < 9; i++) sum += Number(value[i]) * (10 - i);
	return (11 - sum % 11) % 11 === Number(value[9]);
}

const NHS_SYSTEM = 'https://fhir.nhs.uk/Id/nhs-number';
const nhsAuthorities = new Set(['nhs', 'nhs-number', 'nhs number', NHS_SYSTEM.toLowerCase(), '2.16.840.1.113883.2.1.4.1',
	'urn:oid:2.16.840.1.113883.2.1.4.1']);
const isNhs = ([, authority, universalId, , type]) =>
	type === 'NH' || nhsAuthorities.has(authority.toLowerCase()) || nhsAuthorities.has(universalId.toLowerCase());

function checkNhs(identifiers, found) {
	const numbers = identifiers.filter(isNhs).map(([value]) => value.replaceAll(' ', ''));
	if (!numbers.length) return null;
	const valid = numbers.filter(nhsNumberValid);
	if (valid.length !== numbers.length) found.add('invalid_nhs_number_check_digit');
	if (new Set(valid).size > 1) found.add('conflicting_nhs_numbers');
	return valid.length === numbers.length;
}

const encounterClasses = new Map([['I', 'IMP'], ['O', 'AMB'], ['E', 'EMER'], ['D', 'SS']]);
const locationTypes = ['ward', 'room', 'bed'];
const resultStatuses = [['F', 'final'], ['C', 'corrected'], ['P', 'preliminary']];
const reportStatuses = new Map([...resultStatuses, ['A', 'partial'], ['R', 'registered'], ['X', 'cancelled']]);
const observationStatuses = new Map([
	...resultStatuses, ['S', 'preliminary'], ['R', 'preliminary'],
	['I', 'registered'], ['X', 'cancelled'], ['D', 'entered-in-error'], ['W', 'entered-in-error'],
]);
const allergyCategories = new Map([['DA', 'medication'], ['FA', 'food'], ['EA', 'environment']]);
const allergySeverities = new Map([['MI', 'mild'], ['MO', 'moderate'], ['SV', 'severe']]);
const orderStatuses = new Map([['IP', 'active'], ['HD', 'on-hold'], ['CM', 'completed'], ['CA', 'revoked']]);
const sexes = new Map([
	['M', 'male'], ['F', 'female'], ['O', 'other'], ['A', 'other'], ['N', 'other'], ['U', 'unknown'],
]);
const codedObservation = type => type === 'CE' || type === 'CWE';

const scalar = [1];
const codingShape = [1, 1, 1, 1, 1, 1];
const unitShape = [1, 0, 1];
// Shapes give the supported subcomponent count per component.
const triple = [1, 1, 1];
const fieldShapes = {
	MSH: [[1, 2, 7, 10, 12, 18], {3: triple, 4: triple, 5: triple, 6: triple, 9: triple, 11: [1, 1]}],
	EVN: [[1, 2]],
	PID: [[1, 7, 8, 13, 14], {3: [1, 0, 0, 3, 1], 5: [1, 1, 1, 1, 1], 11: codingShape}],
	PV1: [[1, 2, 44, 45], {3: triple}],
	OBR: [[1, 7, 25], {4: codingShape}],
	OBX: [[1, 2, 5, 8, 11, 14], {3: codingShape, 6: unitShape}],
	AL1: [[1, 2, 4, 5], {3: codingShape}],
	ORC: [[1, 5, 9]],
	RXO: [[2, 3], {1: codingShape, 4: unitShape}],
};
const repeatedFields = {PID: [3, 5, 11, 13, 14], AL1: [5], OBX: [8]};

function fieldShape(segment, number, family) {
	if (segment.id === 'OBX') {
		const type = first(segment, 2);
		if (number === 5 && codedObservation(type)) return codingShape;
		if (number === 6 && type !== 'NM') return null;
	}
	if (segment.id === 'OBR' && number === 25 && family === 'ORM') return null;
	if (segment.id === 'RXO' && number === 4 && !has(segment, 2) && !has(segment, 3)) return null;
	const [scalars, components] = fieldShapes[segment.id];
	return scalars.includes(number) ? scalar : components?.[number];
}

function countUnmappedFields(segments, family, found) {
	let count = 0;
	for (const segment of segments) {
		const {id, fields} = segment;
		for (let number = 1; number < fields.length; number++) {
			const reps = fields[number];
			const shape = fieldShape(segment, number, family);
			if (shape && reps.length > 1 && !repeatedFields[id]?.includes(number)) found.add('unsupported_repetition');
			if (!occupied(reps)) continue;
			const extra = shape && reps.some(rep => rep.some((part, i) => part.slice(shape[i] ?? 0).some(Boolean)));
			const unmappedCode = (id === 'AL1' && number === 2 && !allergyCategories.has(first(segment, number))) ||
				(id === 'PID' && number === 8 && !sexes.has(first(segment, number)));
			if (extra && ((id === 'OBX' && (number === 5 || number === 8)) || (id === 'RXO' && [2, 3].includes(number)))) {
				found.add('unsupported_component');
			} else if (!shape || extra || unmappedCode) count++;
		}
	}
	if (count) found.add('unmapped_field_present');
	return count;
}

const systems = new Map([
	['LN LOINC', 'http://loinc.org'], ['SCT SNOMEDCT', 'http://snomed.info/sct'],
	['RXNORM', 'http://www.nlm.nih.gov/research/umls/rxnorm'], ['ICD10 I10', 'http://hl7.org/fhir/sid/icd-10'],
	['ICD10CM', 'http://hl7.org/fhir/sid/icd-10-cm'], ['DMD', 'https://dmd.nhs.uk'], ['UCUM', UCUM_SYSTEM],
].flatMap(([names, url]) => [...names.split(' '), url].map(name => [name, url])));

const units = new Map([
	...'1 % /min mm[Hg] kPa Cel [degF] g mg kg ug L mL L/min mL/min mg/dL mg/L g/dL g/L mmol/L mol/L umol/L 10*9/L 10*12/L s min h'
		.split(' ').map(code => [code, code]),
	['percent', '%'], ['bpm', '/min'], ['beats/min', '/min'], ['breaths/min', '/min'], ['mmHg', 'mm[Hg]'],
	['degC', 'Cel'], ['°C', 'Cel'], ['degF', '[degF]'], ['°F', '[degF]'], ['mcg', 'ug'], ['µg', 'ug'], ['µmol/L', 'umol/L'],
]);
const hl7Extension = name => 'urn:presencis:hl7v2:' + name;
const hl7CodeSystem = name => 'http://terminology.hl7.org/CodeSystem/' + name;
const populated = values => values.filter(Boolean);
const populatedObject = object => Object.fromEntries(Object.entries(object).filter(([, value]) => value));

function concept(rep, found) {
	const coding = [];
	for (const offset of [0, 3]) {
		const code = leaf(rep, offset + 1);
		const display = leaf(rep, offset + 2);
		const token = leaf(rep, offset + 3);
		if (offset && (code || display || token) && (!code || !token)) found.add('unsupported_component');
		if (!code) continue;
		const system = systems.get(token);
		if (!system) found.add('coding_unmapped');
		coding.push({code, ...(system && {system}), ...(display && {display})});
	}
	const text = leaf(rep, 2);
	if (!coding.length && !text) found.add('required_field_missing');
	if (text && !leaf(rep)) found.add('coding_unmapped');
	return populatedObject({coding: coding.length && coding, text: !leaf(rep) && text});
}

const nmPattern = /^[+-]?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+)$/;

function exactNumber(raw, found, canonicalize) {
	const bad = () => { found.add('invalid_numeric_value'); return null; };
	if (raw.length > 32 || !nmPattern.test(raw)) return bad();
	const [integer, fraction = ''] = raw.replace(/^[+-]/, '').split('.');
	const whole = integer.replace(/^0+/, '') || '0';
	const decimal = fraction.replace(/0+$/, '');
	if (fraction.length > 12 || (whole + decimal).replace(/^0+/, '').length > 15) return bad();
	const magnitude = whole + (decimal ? '.' + decimal : '');
	const normalized = raw.startsWith('-') && magnitude !== '0' ? '-' + magnitude : magnitude;
	const value = Number(normalized);
	if (!Number.isFinite(value) || canonicalize(value) !== normalized) return bad();
	return value;
}

function quantity(value, raw, rep, found, canonicalize) {
	const unit = leaf(rep);
	const declaration = leaf(rep, 3);
	const code = units.get(unit);
	const recognized = Boolean(code && (!declaration || systems.get(declaration) === UCUM_SYSTEM));
	if ((unit && !recognized) || (!unit && declaration)) found.add('unit_unmapped');
	const extension = value !== null && canonicalize(value) !== raw && [{url: hl7Extension('nm-lexeme'), valueString: raw}];
	return {value, ...populatedObject({unit, system: recognized && UCUM_SYSTEM, code: recognized && code, extension})};
}

function preservePatient(segment, identifiers, subcomponent) {
	const identifier = identifiers.map(identity => {
		const [value, ...authority] = identity.slice(0, 4);
		if (isNhs(identity)) return {system: NHS_SYSTEM, value: value.replaceAll(' ', '')};
		const display = populated(authority).join(subcomponent);
		return {value, ...(display && {assigner: {display}})};
	});
	const name = repetitions(segment, 5).flatMap(rep => {
		const given = populated([leaf(rep, 2), leaf(rep, 3)]), prefix = leaf(rep, 5), suffix = leaf(rep, 4);
		const item = populatedObject({family: leaf(rep), given: given.length && given, prefix: prefix && [prefix], suffix: suffix && [suffix]});
		return Object.keys(item).length ? [item] : [];
	});
	const address = repetitions(segment, 11).flatMap(rep => {
		const line = populated([leaf(rep), leaf(rep, 2)]);
		const city = leaf(rep, 3), state = leaf(rep, 4), postalCode = leaf(rep, 5), country = leaf(rep, 6);
		const item = populatedObject({line: line.length && line, city, state, postalCode, country});
		return Object.keys(item).length ? [item] : [];
	});
	const telecom = [[13, 'home'], [14, 'work']].flatMap(([n, use]) =>
		populated(repetitions(segment, n).map(rep => leaf(rep))).map(value => ({system: 'phone', value, use})));
	const birthDate = segment.times[7]?.value, gender = sexes.get(first(segment, 8));
	return populatedObject({ identifier, name: name.length && name, birthDate, gender,
		address: address.length && address, telecom: telecom.length && telecom });
}

const ref = fullUrl => ({reference: fullUrl});
const effectiveTime = (segment, n) => segment.times[n] ? {effectiveDateTime: segment.times[n].value} : {};
const preferred = (segment, n) => repetitions(segment, n)[0];

function mapEncounter(segment, trigger, subject, found) {
	const value = first(segment, 2), code = encounterClasses.get(value);
	if (!value) found.add('required_field_missing');
	else if (!code) found.add('unsupported_patient_class');
	const start = segment.times[44]?.value, end = segment.times[45]?.value;
	const location = locationTypes.flatMap((text, index) => {
		const display = first(segment, 3, index + 1);
		return display ? [{location: {display}, physicalType: {text}}] : [];
	});
	return populatedObject({ subject, status: encounterStatus(trigger, end), class: {system: hl7CodeSystem('v3-ActCode'), code},
		period: (start || end) && populatedObject({start, end}), location: location.length && location });
}
const encounterStatus = (trigger, end) => trigger === 'A03' || end ? 'finished' : 'in-progress';

function mapObservation(segment, context, found, canonicalize) {
	const type = first(segment, 2), statusToken = first(segment, 11);
	const status = observationStatuses.get(statusToken);
	if (type && type !== 'NM' && type !== 'ST' && !codedObservation(type)) found.add('unsupported_observation_type');
	if (statusToken && !status) found.add('unsupported_observation_status');
	const code = concept(preferred(segment, 3), found);
	const rep = preferred(segment, 5);
	const raw = leaf(rep);
	const flags = populated(repetitions(segment, 8).map(rep => leaf(rep)));
	const interpretation = flags.map(code => ({coding: [{system: hl7CodeSystem('v2-0078'), code}]}));
	const resource = {
		status, code, ...context, ...effectiveTime(segment, 14), ...(interpretation.length && {interpretation}),
	};
	if (!type || !statusToken || !has(segment, 5)) found.add('required_field_missing');
	if (codedObservation(type)) resource.valueCodeableConcept = concept(rep, found);
	if (type === 'ST') {
		if (raw) resource.valueString = raw;
		else found.add('required_field_missing');
	}
	if (type === 'NM') {
		if (raw) resource.valueQuantity = quantity(exactNumber(raw, found, canonicalize), raw, preferred(segment, 6), found, canonicalize);
		else found.add('required_field_missing');
	}
	return resource;
}

function mapReport(segment, context, results, found) {
	const status = first(segment, 25);
	if (status && !reportStatuses.has(status)) found.add('unsupported_report_status');
	return {
		status: status ? reportStatuses.get(status) : 'unknown',
		code: concept(preferred(segment, 4), found), ...context, ...effectiveTime(segment, 7), result: results,
	};
}

function mapAllergy(segment, {subject, encounter}, found) {
	const category = allergyCategories.get(first(segment, 2));
	const severityToken = first(segment, 4);
	const severity = allergySeverities.get(severityToken);
	if (severityToken && !severity) found.add('unsupported_allergy_severity');
	const manifestation = populated(repetitions(segment, 5).map(rep => leaf(rep))).map(text => ({text}));
	const reaction = manifestation.length && [populatedObject({manifestation, severity})];
	const extension = !reaction && severity && [{url: hl7Extension('al1-4'), valueCode: severityToken}];
	return populatedObject({patient: subject, encounter, category: category && [category],
		clinicalStatus: allergyStatus, code: concept(preferred(segment, 3), found), reaction, extension});
}

function mapOrder(order, detail, context, found, canonicalize) {
	const control = first(order, 1), statusToken = first(order, 5);
	const medication = detail.id === 'RXO';
	if (!control) found.add('required_field_missing');
	else if (control !== 'NW') found.add('unsupported_order_control');
	if (statusToken && !orderStatuses.has(statusToken)) found.add('unsupported_order_status');
	const status = medication && statusToken === 'CA' ? 'cancelled' : orderStatuses.get(statusToken) ?? 'unknown';
	const code = concept(preferred(detail, medication ? 1 : 4), found);
	const resource = {status, intent: 'order', ...context};
	if (!medication) return {...resource, code};

	resource.medicationCodeableConcept = code;
	const min = first(detail, 2), max = first(detail, 3);
	const low = min ? exactNumber(min, found, canonicalize) : null;
	const high = max ? exactNumber(max, found, canonicalize) : null;
	if ((!min && max) || (low !== null && high !== null && low > high)) found.add('invalid_dose_range');
	if (low !== null && (!max || high !== null)) {
		const unit = preferred(detail, 4);
		const dose = quantity(low, min, unit, found, canonicalize);
		const doseAndRate = max ? {doseRange: {low: dose, high: quantity(high, max, unit, found, canonicalize)}} : {doseQuantity: dose};
		resource.dosageInstruction = [{doseAndRate: [doseAndRate]}];
	}
	return resource;
}

const resourceId = (digest, index, type, {canonicalize, sha256Hex}) => sha256Hex(canonicalize([digest, index, type]));
const fullUrl = (id, type) => 'urn:presencis:' + (type === 'Patient' ? 'pseudo:' : 'sha256:') + id;
const allergyStatus = {extension: [{url: 'http://hl7.org/fhir/StructureDefinition/data-absent-reason', valueCode: 'unknown'}]};
const messageHeader = (code, subject) => ({
	eventCoding: {system: hl7CodeSystem('v2-0003'), code}, source: {endpoint: 'urn:presencis:hl7-to-fhir'}, focus: [subject],
});

function project(frame, knownSegments, unknown, header, grammar, body, found, helpers) {
	const {canonicalize} = helpers;
	const {patient, visit, identifiers, groups} = grammar;
	const {hl7_sha256: digest, bundle_type: type, privacy_mode: privacy, profile} = body;
	const resourceTypeFor = { PID: 'Patient', PV1: 'Encounter', AL1: 'AllergyIntolerance', OBX: 'Observation',
		OBR: header.family === 'ORM' ? 'ServiceRequest' : 'DiagnosticReport', RXO: 'MedicationRequest' };
	const sources = knownSegments.filter(segment => Object.hasOwn(resourceTypeFor, segment.id));
	const bareResource = (index, resourceType) => ({resourceType, id: resourceId(digest, index, resourceType, helpers)});
	const resources = new Map(sources.map(segment => [segment, bareResource(segment.index, resourceTypeFor[segment.id])]));
	const toRef = segment => {
		const {id, resourceType} = resources.get(segment);
		return ref(fullUrl(id, resourceType));
	};
	const context = {subject: toRef(patient), ...(visit && {encounter: toRef(visit)})};
	const details = new Map(header.family === 'ORM' ? [...groups].map(([order, [detail]]) => [detail, order]) : []);
	const payloads = sources.map(segment => {
		switch (segment.id) {
			case 'PID': return privacy === 'preserve_for_ehr' ? preservePatient(segment, identifiers, frame.delimiters[4]) : {};
			case 'PV1': return mapEncounter(segment, header.trigger, context.subject, found);
			case 'AL1': return mapAllergy(segment, context, found);
			case 'OBX': return mapObservation(segment, context, found, canonicalize);
			case 'OBR': return header.family === 'ORU'
				? mapReport(segment, context, groups.get(segment).map(toRef), found)
				: mapOrder(details.get(segment), segment, context, found, canonicalize);
			case 'RXO': return mapOrder(details.get(segment), segment, context, found, canonicalize);
		}
	});
	if (findingsAt(10, found).length) return null;
	if (sources.length + Number(type === 'message') > MAX_RESOURCES) {
		found.add('resource_limit_exceeded');
		return null;
	}
	const entry = sources.map((segment, i) => bundleEntry({...resources.get(segment), ...payloads[i]}, type, profile));
	if (type === 'message') entry.unshift(bundleEntry({ ...bareResource(0, 'MessageHeader'),
		...messageHeader(header.trigger, context.subject) }, type, profile));

	const time = frame.segments[0].times[7];
	const extension = [];
	if (time.dateOnly) extension.push({url: hl7Extension('msh-7'), valueDate: time.value});
	for (const {id, index} of unknown) {
		extension.push({id: String(index), url: hl7Extension('uninterpreted-segment'), valueCode: id});
	}
	return {
		...bareResource(0, 'Bundle'), type, entry,
		...(!time.dateOnly && {timestamp: time.value}),
		...(extension.length && {meta: {extension}}),
	};
}

function receiptBody(doc = {}, doc_sha256, hl7_sha256) {
	const pin = doc.expected_hl7_sha256;
	return {
		kind, schema, doc_sha256, hl7_sha256, verdict: null, finding_codes: [],
		patient_identifier_sha256: null, fhir_bundle_sha256: null, input_digest_matched: pin === undefined ? null : pin === hl7_sha256,
		privacy_mode: doc.privacy_mode ?? privacyModes[0], profile: doc.profile ?? profiles[0],
		bundle_type: doc.bundle_type ?? bundleTypes[0], strict_unknown_segments: doc.strict_unknown_segments ?? false,
		message_type: null, hl7_version: null, segment_count: 0, uninterpreted_segment_count: 0,
		uninterpreted_segment_ids_sha256: null, unmapped_field_count: 0, resource_count: 0,
		resource_counts: emptyCounts(), fhir_bundle_bytes: 0, nhs_number_valid: null,
		clinical_interpretation: false, ehr_writeback: false, honesty_boundary: HONESTY_BOUNDARY,
	};
}

function replay(doc, canonicalBody, helpers) {
	const {canonicalize, sha256Hex} = helpers;
	const message = doc.hl7_message;
	const hash = value => sha256Hex(canonicalize(value));
	const found = new Set();
	const body = receiptBody(doc, sha256Hex(canonicalBody), sha256Hex(message));
	const stop = stage => ({
		...body, verdict: stages[stage - 1][0], finding_codes: findingsAt(stage, found),
	});

	if (body.input_digest_matched === false) {
		found.add('input_digest_mismatch');
		return stop(1);
	}
	const framed = frame(message, found);
	if (!framed) return stop(2);
	if (!found.has('segment_limit_exceeded')) splitSegments(framed, found);
	if (findingsAt(3, found).length) return stop(3);
	const header = inspectWire(framed, found);
	if (findingsAt(4, found).length) return stop(4);

	const {segments} = framed;
	const knownSegments = segments.filter(segment => known.has(segment.id));
	const unknown = segments.filter(segment => !known.has(segment.id));
	body.hl7_version = header.version;
	body.segment_count = segments.length;
	body.uninterpreted_segment_count = unknown.length;
	body.uninterpreted_segment_ids_sha256 = hash(unknown.map(segment => segment.id));
	if (!messageTypes.includes(header.messageType)) {
		found.add('unsupported_message_type');
		return stop(5);
	}
	body.message_type = header.messageType;
	if (knownSegments.filter(segment => segment.id === 'PID').length > 1) found.add('multiple_patients_in_message');
	if (knownSegments.filter(segment => segment.id === 'PV1').length > 1) found.add('multiple_encounters_in_message');
	if (findingsAt(6, found).length) return stop(6);

	const grammar = inspectGrammar(knownSegments, header.family, found);
	if (findingsAt(7, found).length) return stop(7);
	checkOrder(knownSegments, header.family, grammar, found);
	if (body.profile === 'uk_core_r4') body.nhs_number_valid = checkNhs(grammar.identifiers, found);
	if (body.nhs_number_valid !== false && !found.has('conflicting_nhs_numbers')) {
		body.patient_identifier_sha256 = hash(grammar.identifiers);
	}
	const start = grammar.visit?.times[44], end = grammar.visit?.times[45];
	if (end && ((start && start.ms > end.ms) || ['A01', 'A02'].includes(header.trigger))) found.add('invalid_encounter_period');
	if (findingsAt(8, found).length) return stop(8);

	if (unknown.length) {
		found.add('uninterpreted_segment_present');
		if (body.strict_unknown_segments) return stop(9);
	}
	body.unmapped_field_count = countUnmappedFields(knownSegments, header.family, found);
	const bundle = project(framed, knownSegments, unknown, header, grammar, body, found, helpers);
	if (findingsAt(10, found).length) return stop(10);
	if (findingsAt(11, found).length) return stop(11);
	const bundleJson = canonicalize(bundle);
	const bytes = byteLength(bundleJson);
	if (bytes > MAX_BUNDLE_BYTES) {
		found.add('bundle_size_exceeded');
		return stop(11);
	}
	body.fhir_bundle_bytes = bytes;
	body.fhir_bundle_sha256 = sha256Hex(bundleJson);
	body.resource_count = bundle.entry.length;
	for (const {resource} of bundle.entry) body.resource_counts[resource.resourceType]++;
	return stop(findingsAt(12, found).length ? 12 : 13);
}

const closed = (properties, required = Object.keys(properties)) => ({
	type: 'object', properties, required, additionalProperties: false,
});
const array = (items, maxItems = 32) => ({type: 'array', items, minItems: 1, maxItems});
const enumeration = values => ({type: 'string', enum: values});
const pattern = pattern => ({type: 'string', pattern});
const token = {type: 'string', minLength: 1};
const text = {...token, description: 'Allows HL7 line breaks.'};
const bool = {type: 'boolean'};
const hash = pattern(SHA256_PATTERN);
const date = {type: 'string', format: 'date'};
const instant = {type: 'string', format: 'date-time'};
const dateOrInstant = {anyOf: [date, instant]};
const withDefault = values => ({...enumeration(values), default: values[0]});
const wireText = { ...pattern('^[^\\u0000\\uD800-\\uDFFF]+$'), minLength: 1, maxLength: MAX_MESSAGE_BYTES,
	description: 'At most 262,144 UTF-8 bytes and Unicode scalar values. NUL is forbidden.' };
const input = closed({
	conversion_id: {...pattern(IDENTIFIER_PATTERN), minLength: 1, maxLength: 128}, hl7_message: wireText,
	privacy_mode: withDefault(privacyModes),
	bundle_type: withDefault(bundleTypes),
	profile: withDefault(profiles),
	strict_unknown_segments: {...bool, default: false},
	expected_hl7_sha256: hash,
}, ['conversion_id', 'hl7_message']);

const reference = closed({reference: pattern('^urn:presencis:(?:pseudo|sha256):[a-f0-9]{64}$')});
const mshDate = closed({url: {const: hl7Extension('msh-7')}, valueDate: date});
const unknownSegment = closed({
	id: pattern('^[1-9][0-9]{0,2}$'),
	url: {const: hl7Extension('uninterpreted-segment')}, valueCode: pattern(segmentId.source),
});
const numericLexeme = closed({ url: {const: hl7Extension('nm-lexeme')},
	valueString: {...pattern(nmPattern.source), maxLength: 32} });
const allergySeverity = closed({url: {const: hl7Extension('al1-4')}, valueCode: enumeration([...allergySeverities.keys()])});
const absentStatus = closed({ url: {const: 'http://hl7.org/fhir/StructureDefinition/data-absent-reason'},
	valueCode: {const: 'unknown'} });
const coding = closed({code: token, system: enumeration([...new Set(systems.values())]), display: text}, ['code']);
const conceptSchema = { oneOf: [
	closed({coding: array(coding, 2)}),
	closed({text, coding: array(coding, 1)}, ['text']), // Text can accompany only the alternate coding.
] };
const quantitySchema = closed({
	value: {type: 'number'}, unit: token, system: {const: UCUM_SYSTEM}, code: token, extension: array(numericLexeme, 1),
}, ['value']);
const encounterReference = {encounter: reference};
const nonempty = properties => ({...closed(properties, []), minProperties: 1});
const orderIntent = {const: 'order'};
const resource = (type, required, optional) => closed({
	resourceType: {const: type}, id: hash,
	...(clinicalTypes.has(type) && {meta: closed({profile: array({const: ukProfile(type)}, 1)})}),
	...required, ...optional,
}, ['resourceType', 'id', ...Object.keys(required)]);

const resourceSchemas = [
	resource('Patient', {}, {
		identifier: array(closed({value: token, system: {const: NHS_SYSTEM}, assigner: closed({display: token})}, ['value'])),
		name: array(nonempty({family: text, given: array(text, 2), prefix: array(text, 1), suffix: array(text, 1)})),
		birthDate: date, gender: enumeration([...new Set(sexes.values())]),
		address: array(nonempty({line: array(text, 2), city: text, state: text, postalCode: text, country: text})),
		telecom: array(closed({system: {const: 'phone'}, value: token, use: enumeration(['home', 'work'])}), 64),
	}),
	resource('Encounter', {
		subject: reference, status: enumeration(['in-progress', 'finished']),
		class: closed({system: {const: hl7CodeSystem('v3-ActCode')}, code: enumeration([...encounterClasses.values()])}),
	}, {
		period: nonempty({start: dateOrInstant, end: dateOrInstant}),
		location: array(closed({ location: closed({display: text}),
			physicalType: closed({text: enumeration(locationTypes)}) }), 3),
	}),
	resource('DiagnosticReport', {
		subject: reference, status: enumeration(['unknown', ...reportStatuses.values()]), code: conceptSchema,
		result: array(reference, MAX_RESOURCES),
	}, {...encounterReference, effectiveDateTime: dateOrInstant}),
	{
		...resource('Observation', {
			subject: reference, status: enumeration([...new Set(observationStatuses.values())]), code: conceptSchema,
		}, {
			...encounterReference, effectiveDateTime: dateOrInstant,
			interpretation: array(closed({coding: array(closed({system: {const: hl7CodeSystem('v2-0078')}, code: token}), 1)})),
			valueQuantity: quantitySchema, valueString: text, valueCodeableConcept: conceptSchema,
		}),
		oneOf: ['valueQuantity', 'valueString', 'valueCodeableConcept'].map(key => ({required: [key]})),
	},
	resource('AllergyIntolerance', {
		patient: reference, clinicalStatus: closed({extension: array(absentStatus, 1)}), code: conceptSchema,
	}, {
		...encounterReference, category: array(enumeration([...allergyCategories.values()]), 1),
		extension: array(allergySeverity, 1), reaction: array(closed({
			manifestation: array(closed({text})), severity: enumeration([...allergySeverities.values()]),
		}, ['manifestation']), 1),
	}),
	resource('ServiceRequest', {
		subject: reference, status: enumeration(['unknown', ...orderStatuses.values()]), intent: orderIntent, code: conceptSchema,
	}, encounterReference),
	resource('MedicationRequest', {
		subject: reference, status: enumeration(['unknown', 'active', 'on-hold', 'completed', 'cancelled']),
		intent: orderIntent, medicationCodeableConcept: conceptSchema,
	}, {
		...encounterReference,
		dosageInstruction: array(closed({ doseAndRate: array({ oneOf: [
			closed({doseQuantity: quantitySchema}),
			closed({doseRange: closed({low: quantitySchema, high: quantitySchema})}),
		] }, 1) }), 1),
	}),
	resource('MessageHeader', {
		eventCoding: closed({ system: {const: hl7CodeSystem('v2-0003')},
			code: enumeration([...adtTriggers, 'R01', 'O01']) }),
		source: closed({endpoint: {const: 'urn:presencis:hl7-to-fhir'}}), focus: array(reference, 1),
	}),
];

const FHIR_BUNDLE_SCHEMA = closed({
	resourceType: {const: 'Bundle'}, id: hash, type: enumeration(bundleTypes), timestamp: instant,
	meta: closed({extension: array({oneOf: [mshDate, unknownSegment]}, MAX_SEGMENTS)}),
	entry: array(closed({
		fullUrl: reference.properties.reference, resource: {oneOf: resourceSchemas},
		request: closed({method: {const: 'POST'}, url: enumeration(resourceTypes)}),
	}, ['fullUrl', 'resource']), MAX_RESOURCES),
}, ['resourceType', 'id', 'type', 'entry']);

function freezeTree(value) {
	if (value !== null && ['object', 'function'].includes(typeof value) && !Object.isFrozen(value)) {
		Object.values(value).forEach(freezeTree);
		Object.freeze(value);
	}
	return value;
}

export const G1 = freezeTree({
	conversion_id: 'G1',
	hl7_message: 'MSH|^~\\&|SYN|LAB|SYN|TEST|20261228123000+0000||ORU^R01|G1|T|2.5.1\r' +
		'PID|1||SYN-001^^^SYN^MR\rOBR|1|||85353-1^Vital signs^LN\rOBX|1|NM|8867-4^Heart rate^LN||72|bpm||H|||F\r',
	privacy_mode: 'pseudonymize',
});
export const G2 = freezeTree({
	conversion_id: 'G2',
	hl7_message: 'MSH|^~\\&|SYN|ADT|SYN|TEST|20261228003000+0100||ADT^A01|G2|T|2.5.1\r' +
		'PID|1||9990000018^^^NHS^NH||SYNTHETIC^FIXTURE||20000229|U\rPV1|1|I|W1^R2^B3\r' +
		'AL1|1|DA|723^Amoxicillin^RXNORM|SV|Rash\rZQA|SYNTHETIC\r',
	profile: 'uk_core_r4',
});
export const BAD_NHS_SAMPLE = freezeTree({...G2, hl7_message: G2.hl7_message.replace('9990000018', '9990000019')});

const hasOwn = Object.hasOwn;
const fieldSet = (value, required, allowed, {isPlainObject}) => isPlainObject(value) &&
	required.every(key => hasOwn(value, key)) && Object.keys(value).every(key => allowed.includes(key));
const closedShape = (value, fields, helpers) => fieldSet(value, fields, fields, helpers);
const isInteger = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
const sameList = (actual, expected) => Array.isArray(actual) && actual.length === expected.length &&
	expected.every((value, i) => actual[i] === value);

const INVALID_BINDING = 'Signed HL7v2 receipt cannot bind to an invalid request.';
const BINDING_MISMATCH = 'Signed HL7v2 receipt disagrees with the submitted request.';

function bind(document, canonicalBody, helpers) {
	const {canonicalize, parseJsonStrict, maxBodyBytes} = helpers;
	const invalid = () => INVALID_BINDING;
	let expected;
	try {
		if (typeof canonicalBody !== 'string' || byteLength(canonicalBody) > maxBodyBytes ||
				canonicalize(document) !== canonicalBody) return invalid;
		const parsed = parseJsonStrict(canonicalBody, {exactNumbers: true});
		if (!fits(parsed, input, helpers)) return invalid;
		expected = canonicalize(replay(parsed, canonicalBody, helpers));
	} catch { return invalid; }
	return receipt => {
		try {
			const actual = Object.fromEntries(BODY_FIELDS.filter(key => hasOwn(receipt, key)).map(key => [key, receipt[key]]));
			return canonicalize(actual) === expected ? null : BINDING_MISMATCH;
		} catch { return BINDING_MISMATCH; }
	};
}

const SIGNATURE_FIELDS = ['ed25519', 'ml_dsa_65'];
const BODY_FIELDS = Object.keys(receiptBody());
const RECEIPT_FIELDS = [...BODY_FIELDS.filter(key => key !== 'fhir_bundle_sha256'), 'observed_at', 'attestation_tier', 'production_audit_eligible',
	'key_id', 'receipt_sha256', 'signatures'];
const RECEIPT_MEMBERS = [...RECEIPT_FIELDS, 'fhir_bundle_sha256', 'tenant_id'];
const MANAGED_TENANT = /^dev_[A-Za-z0-9_.-]{1,120}$/u;
const STANDALONE_TENANT = /^(?!dev_|pub[_:])[A-Za-z0-9_.-]{1,128}$/u;
const UTC_TIME = /^(\d{4})-(\d{2})-(\d{2})T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?Z$/u;
const due = receipt => receipt.verdict === 'converted' || receipt.verdict === 'converted_with_warnings';

function validDate(value) {
	if (!matches(value, /^\d{4}-\d{2}-\d{2}$/u)) return false;
	return parseTimestamp(value.replaceAll('-', ''), true, new Set()) !== null;
}

function validInstant(value, fractions = false) {
	return matches(value, UTC_TIME) && (fractions || value.length === 20) && validDate(value.slice(0, 10));
}

function consistentGrade(receipt) {
	const {attestation_tier: tier, tenant_id: tenant, production_audit_eligible: audit} = receipt;
	if (audit !== (tier === 'licensed_tier1')) return false;
	switch (tier) {
		case 'public_sandbox': return !hasOwn(receipt, 'tenant_id');
		case 'sandbox_key':
		case 'test_billing_sandbox': return matches(tenant, MANAGED_TENANT);
		case 'licensed_tier1': return matches(tenant, MANAGED_TENANT) || matches(tenant, STANDALONE_TENANT);
		default: return false;
	}
}

function receiptHeader(receipt, helpers) {
	if (!fieldSet(receipt, RECEIPT_FIELDS, RECEIPT_MEMBERS, helpers)) return false;
	const {isLowerHex} = helpers;
	return receipt.kind === kind && receipt.schema === schema &&
		consistentGrade(receipt) && validInstant(receipt.observed_at, true) &&
		[receipt.doc_sha256, receipt.hl7_sha256, receipt.key_id, receipt.receipt_sha256].every(value => isLowerHex(value, 64)) &&
		closedShape(receipt.signatures, SIGNATURE_FIELDS, helpers) &&
		isLowerHex(receipt.signatures.ed25519, 128) && isLowerHex(receipt.signatures.ml_dsa_65, 6618);
}

function receiptChoices(receipt, {isLowerHex}) {
	const { privacy_mode, profile, bundle_type, strict_unknown_segments, input_digest_matched,
		patient_identifier_sha256, nhs_number_valid, verdict } = receipt;
	return privacyModes.includes(privacy_mode) && profiles.includes(profile) && bundleTypes.includes(bundle_type) &&
		typeof strict_unknown_segments === 'boolean' &&
		[null, true, false].includes(input_digest_matched) &&
		(input_digest_matched === false) === (verdict === 'refuse_input_digest_mismatch') &&
		(patient_identifier_sha256 === null || isLowerHex(patient_identifier_sha256, 64)) &&
		(profile === 'fhir_r4' ? nhs_number_valid === null : [null, true, false].includes(nhs_number_valid));
}

function receiptDecision(receipt, {sha256Hex, isLowerHex}) {
	const { verdict, finding_codes: codes, segment_count, uninterpreted_segment_count: unknown,
		uninterpreted_segment_ids_sha256: unknownHash, unmapped_field_count: unmapped, strict_unknown_segments: strict,
		message_type, hl7_version, nhs_number_valid: nhs, patient_identifier_sha256: patient } = receipt;
	if (!Array.isArray(codes) || codes.length > 12) return false;
	const stage = stages.findIndex(([candidate, allowed]) => candidate === verdict &&
		(codes.length > 0 || allowed.length === 0) && sameList(codes, allowed.filter(code => codes.includes(code)))) + 1;
	if (stage === 0) return false;
	const has = code => codes.includes(code);
	if (stage <= 4) {
		if (stage === 2 && singleFrameFindings.includes(codes[0]) && codes.length > 1) return false;
		if (stage === 3 && has('segment_limit_exceeded') && codes.length > 1) return false;
		return segment_count === 0 && unknown === 0 && unknownHash === null && unmapped === 0 &&
			message_type === null && hl7_version === null && patient === null && nhs === null;
	}
	if (segment_count < 1 || unknown >= segment_count || !versions.includes(hl7_version) ||
			(unknown === 0 ? unknownHash !== sha256Hex('[]') : !isLowerHex(unknownHash, 64) || unknownHash === sha256Hex('[]'))) {
		return false;
	}
	const early = patient === null && nhs === null && unmapped === 0;
	if (stage === 5) return early && message_type === null;
	if (!messageTypes.includes(message_type)) return false;
	const known = segment_count - unknown;
	const family = message_type.slice(0, 3);
	const required = familyRequirements[family];
	if (stage === 6) return early && known >= 1 + 2 * codes.length;
	if (stage === 7) {
		return early && !(has('pid_missing') && has('patient_identifier_missing')) &&
			codes.every(code => code === 'pid_missing' || code === 'patient_identifier_missing' || required.includes(code)) &&
			known >= 1 + ['pid_missing', ...required].filter(code => !has(code)).length;
	}
	const minimum = 2 + required.length;
	if (known < minimum) return false;
	if (stage === 8) {
		const invalid = has('invalid_nhs_number_check_digit');
		const conflict = has('conflicting_nhs_numbers');
		const extra = Number(has('unexpected_clinical_segment')) + Number(family !== 'ADT' && has('invalid_encounter_period'));
		return known >= minimum + extra && unmapped === 0 && (nhs === false) === invalid && (!conflict || nhs !== null) &&
			(patient === null) === (invalid || conflict);
	}
	if (patient === null || nhs === false) return false;
	if (stage === 9) return strict && unknown > 0 && unmapped === 0;
	if (strict && unknown > 0) return false;
	if (stage === 10) {
		if (family !== 'ADT' && has('unsupported_allergy_severity')) return false;
		if (family !== 'ORU' && codes.some(code => /^unsupported_(observation|report)_/.test(code))) return false;
		if (family !== 'ORM' && (has('invalid_dose_range') || codes.some(code => code.startsWith('unsupported_order_')))) return false;
		if (family === 'ADT') {
			// A bad class fills PV1-2, so a simultaneous missing field needs AL1.
			const allergy = has('unsupported_allergy_severity') || has('unsupported_component') ||
				(has('unsupported_patient_class') && has('required_field_missing'));
			return !has('invalid_numeric_value') && known >= minimum + Number(allergy);
		}
		if (family === 'ORM' && has('unsupported_patient_class')) return known >= 5 && known % 2 === 1;
		return known >= minimum + Number(has('unsupported_patient_class')) + Number(family === 'ORU' && needsTwoObx(codes));
	}
	// At most 255 non-MSH segments plus one MessageHeader.
	if (stage === 11) return !has('resource_limit_exceeded') && maximumBundleBytes(family, known, unknown, receipt) > MAX_BUNDLE_BYTES;
	return has('uninterpreted_segment_present') === (unknown > 0) && has('unmapped_field_present') === (unmapped > 0);
}

// A bad type and an NM parse failure require separate OBXs.
const needsTwoObx = codes => codes.includes('unsupported_observation_type') && codes.includes('invalid_numeric_value');

function unmappedFieldLimit(receipt, bundle) {
	const {segment_count, uninterpreted_segment_count, message_type, finding_codes: codes, resource_counts} = receipt;
	const known = segment_count - uninterpreted_segment_count;
	if (known === 0) return 0;
	let limit = known * MAX_FIELDS - 4; // MSH-1/2 are synthetic, and wire validation excludes extras in MSH-9/18.
	// OBX-5/8 and RXO-2/3 refuse extras. Other mapped fields can count them.
	if (message_type === 'ORU^R01') {
		const observations = due(receipt) ? resource_counts.Observation :
			Math.max(1 + Number(needsTwoObx(codes)), Math.ceil((known - 3) / 2));
		limit -= 2 * observations;
	} else if (message_type === 'ORM^O01') {
		limit -= 2 * (due(receipt) ? resource_counts.MedicationRequest :
			Number(codes.includes('invalid_numeric_value') || codes.includes('invalid_dose_range')));
	}
	for (const {resource} of bundle?.entry ?? []) {
		// An occupied timestamp here must parse and be emitted. It may still carry extras.
		const {resourceType, birthDate, period, effectiveDateTime} = resource;
		switch (resourceType) {
			case 'Patient': limit -= Number(receipt.privacy_mode === 'preserve_for_ehr' && !birthDate); break;
			case 'Encounter': limit -= Number(!period?.start) + Number(!period?.end); break;
			case 'DiagnosticReport': case 'Observation': limit -= Number(!effectiveDateTime); break;
		}
	}
	return limit;
}

function bundleEntry(resource, type, profile) {
	const {id, resourceType} = resource;
	if (profile === 'uk_core_r4' && clinicalTypes.has(resourceType)) resource.meta = {profile: [ukProfile(resourceType)]};
	return { fullUrl: fullUrl(id, resourceType), resource,
		...(type === 'transaction' && {request: {method: 'POST', url: resourceType}}) };
}

function minimumBundleBytes(receipt) {
	const {bundle_type: type, profile, resource_counts: counts, resource_count: total, privacy_mode} = receipt;
	const id = '0'.repeat(64);
	const jsonBytes = value => JSON.stringify(value).length;
	const referenceBytes = jsonBytes(ref(fullUrl(id, 'Patient')));
	const subject = 11 + referenceBytes; // "subject" and "patient" keys cost the same.
	const context = subject + counts.Encounter * (13 + referenceBytes);
	const result = 1 + referenceBytes;
	// Canonical member bytes, including commas, with the shortest status, one-byte text and no optional source fields.
	const payloadBytes = {
		Patient: privacy_mode === 'preserve_for_ehr' ? 29 : 0, // identifier with one value
		Encounter: subject + 102, // status and class
		DiagnosticReport: context + 48 + result, // status, code and first result
		Observation: context + 55, // status, code and valueString
		AllergyIntolerance: context + 144, // code and clinicalStatus
		ServiceRequest: context + 55, // status, intent and code
		MedicationRequest: context + 76, // status, intent and medicationCodeableConcept
		MessageHeader: jsonBytes(messageHeader('A01', ref(fullUrl(id, 'Patient')))) - 1,
	};
	// A date-only extension costs more than a timestamp.
	const shell = {resourceType: 'Bundle', id, type, entry: [], timestamp: '2000-01-01T00:00:00Z'};
	const unknown = receipt.uninterpreted_segment_count;
	const extensions = unknown ? 23 + 79 * unknown : 0; // meta.extension plus one-digit entries and commas
	return jsonBytes(shell) + extensions + total - 1 + (counts.Observation - counts.DiagnosticReport) * result +
		resourceTypes.reduce((size, resourceType) => size + counts[resourceType] *
			(jsonBytes(bundleEntry({resourceType, id}, type, profile)) + payloadBytes[resourceType]), 0);
}

function maximumBundleBytes(family, known, unknown, {privacy_mode}) {
	// JSON can double wire bytes. Budget 4 KiB markup per entry, including flags and result refs, 16 KiB for PID.
	const entry = 4096 + 2 * MAX_SEGMENT_BYTES;
	const patient = privacy_mode === 'pseudonymize' ? 4096 : entry + 12_288;
	const encounter = 4096 + 2 * MAX_FIELD_BYTES; // Only PV1-3 supplies variable text.
	const fixed = 1024 + 100 * unknown + patient; // Includes Bundle, MessageHeader and unknown IDs.
	if (family === 'ADT') return fixed + encounter + (known - 3) * entry;
	if (family === 'ORU') return fixed + encounter + (known - 2) * entry;
	// Order pairs emit one entry. RXO-4 units can appear twice.
	return fixed + (known % 2) * encounter + Math.floor((known - 2) / 2) * (entry + 2 * MAX_FIELD_BYTES);
}

function receiptCounts(receipt, helpers) {
	const { resource_counts: counts, resource_count: total, fhir_bundle_bytes: bytes, message_type, finding_codes: codes,
		segment_count: segments, uninterpreted_segment_count: unknown } = receipt;
	if (!closedShape(counts, resourceTypes, helpers)) return false;
	if (!due(receipt)) {
		return hasOwn(receipt, 'fhir_bundle_sha256') && receipt.fhir_bundle_sha256 === null &&
			bytes === 0 && total === 0 && resourceTypes.every(type => counts[type] === 0);
	}
	const { Patient, MessageHeader, Encounter, DiagnosticReport, Observation, AllergyIntolerance,
		ServiceRequest, MedicationRequest } = counts;
	if (Patient !== 1 || MessageHeader !== Number(receipt.bundle_type === 'message') || Encounter > 1 ||
			!isInteger(total, 1, MAX_RESOURCES) || !isInteger(bytes, minimumBundleBytes(receipt), MAX_BUNDLE_BYTES) ||
			total !== resourceTypes.reduce((sum, type) => sum + counts[type], 0)) return false;
	const clinicalCount = total - MessageHeader;
	const knownCount = segments - unknown;
	const orders = ServiceRequest + MedicationRequest;
	if ((codes.includes('unit_unmapped') && Observation + MedicationRequest < 1) ||
			(codes.includes('coding_unmapped') && AllergyIntolerance + DiagnosticReport + Observation + orders < 1)) return false;
	switch (message_type?.slice(0, 3)) {
		case 'ADT': return Encounter === 1 && DiagnosticReport === 0 && Observation === 0 && orders === 0 &&
			(knownCount === clinicalCount + 1 || knownCount === clinicalCount + 2);
		case 'ORU': return DiagnosticReport >= 1 && Observation >= DiagnosticReport && AllergyIntolerance === 0 &&
			orders === 0 && knownCount === clinicalCount + 1;
		case 'ORM': return orders >= 1 && DiagnosticReport === 0 && Observation === 0 && AllergyIntolerance === 0 &&
			knownCount === clinicalCount + orders + 1;
		default: return false;
	}
}

function fits(value, shape, helpers) {
	const { type, properties, required = [], const: constant, enum: choices, pattern: regex, format,
		minLength = 0, maxLength = Infinity, minProperties = 0, minItems, maxItems, items, oneOf, anyOf } = shape;
	if (typeof value === 'string' && (shape === wireText ? byteLength(value) > MAX_MESSAGE_BYTES :
		byteLength(value) > MAX_FIELD_BYTES || (shape === text ? FORBIDDEN_TEXT : FORBIDDEN_NON_TEXT).test(value))) return false;
	if (hasOwn(shape, 'const') && value !== constant) return false;
	if (choices && !choices.includes(value)) return false;
	if (type === 'object' && (!helpers.isPlainObject(value) || Object.keys(value).length < minProperties ||
			!Object.entries(value).every(([key, item]) => hasOwn(properties, key) && fits(item, properties[key], helpers)))) return false;
	if (required.length && (!helpers.isPlainObject(value) || !required.every(key => hasOwn(value, key)))) return false;
	if (type === 'array' && (!Array.isArray(value) || value.length < minItems || value.length > maxItems ||
			!value.every(item => fits(item, items, helpers)))) return false;
	if (type === 'string' && (typeof value !== 'string' || value.length < minLength || value.length > maxLength ||
			(regex && !matches(value, new RegExp(regex, 'u'))) ||
			(format === 'date' && !validDate(value)) || (format === 'date-time' && !validInstant(value)))) return false;
	if (type === 'number' && !Number.isFinite(value)) return false;
	if (type === 'boolean' && typeof value !== 'boolean') return false;
	return (!oneOf || oneOf.filter(branch => fits(value, branch, helpers)).length === 1) &&
		(!anyOf || anyOf.some(branch => fits(value, branch, helpers)));
}

function sourceFieldFits(rows) {
	// Only trailing empty components can be omitted. Escapes can increase wire length.
	const shortest = rows.map(row => row.slice(0, row.findLastIndex(Boolean) + 1).join('^')).join('~');
	return byteLength(shortest) <= MAX_FIELD_BYTES;
}

const shortestSystem = new Map([...systems].sort(([a], [b]) => b.length - a.length).map(([name, url]) => [url, name]));

function conceptFits({coding = [], text}) {
	const parts = ({code, display, system}, alternate) => [code, display, shortestSystem.get(system) ?? (alternate ? 'x' : '')];
	// Text uses component 2 and can accompany only the alternate coding. A lone coding fits earliest in component 1.
	const primary = text ? ['', text, ''] : parts(coding[0], false);
	const alternate = coding[text ? 0 : 1];
	return sourceFieldFits([[...primary, ...(alternate ? parts(alternate, true) : [])]]);
}

function validQuantity({value, unit, system, code, extension}, {canonicalize}) {
	const normalized = canonicalize(value);
	const raw = extension?.[0].valueString ?? normalized;
	const found = new Set();
	return exactNumber(raw, found, canonicalize) === value && (!extension || raw !== normalized) &&
		sourceFieldFits([[unit, '', !system && units.has(unit) ? 'x' : '']]) &&
		((system === undefined && code === undefined) || (system === UCUM_SYSTEM && code !== undefined && units.get(unit) === code));
}

function validMappingWarnings(bundle, codes) {
	let coding = false, unmappedUnit = false, unitless = false;
	for (const {resource} of bundle.entry) {
		coding ||= [resource.code, resource.valueCodeableConcept, resource.medicationCodeableConcept].some(concept =>
			concept?.text || concept?.coding?.some(item => item.system === undefined));
		const dose = resource.dosageInstruction?.[0].doseAndRate[0];
		const quantity = resource.valueQuantity ?? dose?.doseQuantity ?? dose?.doseRange?.low;
		if (quantity && quantity.system === undefined) {
			unmappedUnit ||= quantity.unit !== undefined;
			unitless ||= quantity.unit === undefined;
		}
	}
	// A unitless Quantity can hide a declaration from OBX-6 or RXO-4.
	return codes.includes('coding_unmapped') === coding &&
		(codes.includes('unit_unmapped') ? unmappedUnit || unitless : !unmappedUnit);
}

function validPatient(patient, receipt) {
	if (receipt.privacy_mode === 'pseudonymize') return Object.keys(patient).every(key => ['id', 'resourceType', 'meta'].includes(key));
	const {identifier, name = [], address = [], telecom = []} = patient;
	if (!identifier) return false;
	const nhs = identifier.filter(item => item.system === NHS_SYSTEM);
	return sourceFieldFits(identifier.map(({value, assigner, system}) => [value, '', '', system ? 'nhs' : assigner?.display])) &&
		sourceFieldFits(name.map(({family, given, suffix, prefix}) => [family, given?.[0], given?.[1], suffix?.[0], prefix?.[0]])) &&
		sourceFieldFits(address.map(({line, city, state, postalCode, country}) => [line?.[0], line?.[1], city, state, postalCode, country])) &&
		['home', 'work'].every(use => {
			const rows = telecom.filter(item => item.use === use).map(({value}) => [value]);
			return rows.length <= 32 && sourceFieldFits(rows);
		}) && nhs.every(identifier => !identifier.assigner && !identifier.value.includes(' ')) &&
		(receipt.profile !== 'uk_core_r4' || (nhs.length === 0 ? receipt.nhs_number_valid === null :
			receipt.nhs_number_valid === true && new Set(nhs.map(({value}) => value)).size === 1 && nhs.every(({value}) => nhsNumberValid(value)))) &&
		telecom.every(({use}, i, list) => i === 0 || use === 'work' || list[i - 1].use === 'home');
}

function validPayload(resource, receipt, helpers) {
	const {resourceType: type} = resource;
	if (type === 'Patient') return validPatient(resource, receipt);
	if (type === 'Encounter') {
		const {period, location = [], status} = resource;
		const {start, end} = period ?? {};
		const trigger = receipt.message_type.slice(4);
		const displays = new Map(location.map(({physicalType, location}) => [physicalType.text, location.display]));
		const startMs = start === undefined ? -Infinity : Date.parse(start);
		return sameList(location.map(item => item.physicalType.text), locationTypes.filter(text => displays.has(text))) &&
			sourceFieldFits([locationTypes.map(text => displays.get(text))]) &&
			(end === undefined || (!['A01', 'A02'].includes(trigger) && startMs <= Date.parse(end))) &&
			status === encounterStatus(trigger, end);
	}
	if (![resource.code, resource.valueCodeableConcept, resource.medicationCodeableConcept].every(item => !item || conceptFits(item))) return false;
	if (type === 'AllergyIntolerance') return !(resource.reaction && resource.extension) &&
		sourceFieldFits((resource.reaction?.[0].manifestation ?? []).map(({text}) => [text]));
	if (type === 'Observation' && !sourceFieldFits((resource.interpretation ?? []).map(({coding}) => [coding[0].code]))) return false;
	if (resource.valueQuantity) return validQuantity(resource.valueQuantity, helpers);
	const dose = resource.dosageInstruction?.[0].doseAndRate[0];
	if (!dose) return true;
	if (dose.doseQuantity) return validQuantity(dose.doseQuantity, helpers);
	const {low, high} = dose.doseRange;
	return low.value <= high.value && ['unit', 'system', 'code'].every(key => low[key] === high[key]) &&
		validQuantity(low, helpers) && validQuantity(high, helpers);
}

function knownWireIndexes(bundle, receipt, helpers) {
	const extensions = bundle.meta?.extension ?? [];
	const dateOnly = extensions[0]?.url === hl7Extension('msh-7');
	if (dateOnly === hasOwn(bundle, 'timestamp')) return null;
	const unknown = dateOnly ? extensions.slice(1) : extensions;
	if (unknown.length !== receipt.uninterpreted_segment_count) return null;
	const excluded = new Set();
	let previous = 0;
	for (const {id, valueCode, url} of unknown) {
		const index = Number(id);
		if (url !== hl7Extension('uninterpreted-segment') || index <= previous || index >= receipt.segment_count ||
				known.has(valueCode) || wrappers.has(valueCode)) return null;
		excluded.add(index);
		previous = index;
	}
	if (helpers.sha256Hex(helpers.canonicalize(unknown.map(({valueCode}) => valueCode))) !==
			receipt.uninterpreted_segment_ids_sha256) return null;
	return Array.from({length: receipt.segment_count - 1}, (_, i) => i + 1).filter(index => !excluded.has(index));
}

function validEntryOrder(types, family) {
	if (types[0] !== 'Patient') return false;
	const hasVisit = types[1] === 'Encounter';
	const detail = types.slice(hasVisit ? 2 : 1);
	if (family === 'ADT') return hasVisit && detail.every(type => type === 'AllergyIntolerance');
	if (family === 'ORM') return detail.every(type => type === 'ServiceRequest' || type === 'MedicationRequest');
	return detail[0] === 'DiagnosticReport' && detail.at(-1) === 'Observation' &&
		detail.every((type, i) => type === 'Observation' || (type === 'DiagnosticReport' && detail[i + 1] === 'Observation'));
}

function validBundleShape(bundle, receipt, helpers) {
	if (!fits(bundle, FHIR_BUNDLE_SCHEMA, helpers) || bundle.type !== receipt.bundle_type ||
			bundle.entry.length !== receipt.resource_count) return false;
	const idFor = (index, type) => resourceId(receipt.hl7_sha256, index, type, helpers);
	if (bundle.id !== idFor(0, 'Bundle')) return false;
	const indexes = knownWireIndexes(bundle, receipt, helpers);
	if (!indexes) return false;
	const message = bundle.type === 'message';
	const clinical = bundle.entry.slice(Number(message));
	const family = receipt.message_type.slice(0, 3);
	const types = clinical.map(({resource}) => resource.resourceType);
	if (!validEntryOrder(types, family) || (message && bundle.entry[0].resource.resourceType !== 'MessageHeader')) return false;

	const counts = emptyCounts();
	const ids = new Set([bundle.id]);
	const patient = clinical[0].fullUrl;
	const encounter = types[1] === 'Encounter' ? clinical[1].fullUrl : undefined;
	// Skip MSH, EVN and ORC, which emit no clinical entries.
	let wire = family === 'ADT' ? indexes.length - clinical.length : 0;
	for (const [i, {fullUrl: url, resource, request}] of bundle.entry.entries()) {
		const {id, resourceType: type} = resource;
		counts[type]++;
		if (type === 'ServiceRequest' || type === 'MedicationRequest') wire++;
		const index = type === 'MessageHeader' ? 0 : indexes[wire++];
		if (index === undefined || id !== idFor(index, type) || ids.has(id) || url !== fullUrl(id, type) ||
				(bundle.type === 'transaction' ? request?.url !== type : request !== undefined) ||
				hasOwn(resource, 'meta') !== (type !== 'MessageHeader' && receipt.profile === 'uk_core_r4') ||
				!validPayload(resource, receipt, helpers)) return false;
		ids.add(id);
		if (type === 'MessageHeader') {
			if (resource.focus[0].reference !== patient || resource.eventCoding.code !== receipt.message_type.slice(4)) return false;
		} else if (type !== 'Patient') {
			const subject = type === 'AllergyIntolerance' ? resource.patient : resource.subject;
			if (subject.reference !== patient || resource.encounter?.reference !== (type === 'Encounter' ? undefined : encounter)) return false;
		}
		if (type === 'DiagnosticReport') {
			const expected = [];
			for (let j = i + 1; bundle.entry[j]?.resource.resourceType === 'Observation'; j++) expected.push(bundle.entry[j].fullUrl);
			if (!sameList(resource.result.map(item => item.reference), expected)) return false;
		}
	}
	return wire === indexes.length && resourceTypes.every(type => counts[type] === receipt.resource_counts[type]) &&
		validMappingWarnings(bundle, receipt.finding_codes);
}

function artifactMatches(receipt, {fhir_bundle: bundle}, helpers) {
	if (!validBundleShape(bundle, receipt, helpers) || receipt.unmapped_field_count > unmappedFieldLimit(receipt, bundle)) return false;
	const text = helpers.canonicalize(bundle);
	return byteLength(text) === receipt.fhir_bundle_bytes && helpers.sha256Hex(text) === receipt.fhir_bundle_sha256;
}

const domain = 'Clinical & Healthcare Safety';
const scopeNote = 'Convert one HL7v2 ER7 message into a schema-checked FHIR R4 Bundle with explicit privacy and profile choices.';
const fixedStatements = ['clinical_interpretation', 'ehr_writeback'];

export default freezeTree({
	type: 'stateless', api: kind, units: 3,
	catalog: {
		name: 'HL7v2 to FHIR R4 Conversion', domain, note: scopeNote,
		limit: '256 segments, 256 resources, 245,760-byte Bundle, 262,144-byte HL7, 524,288 UTF-8 bytes',
	},
	release: {
		keywords: ['hl7', 'hl7v2', 'fhir', 'fhir-r4', 'uk-core', 'clinical-interoperability'],
		scopeNote, capabilityDomain: domain,
	},
	operations: [{
		path: '/v1/clinical/hl7-to-fhir', kind, schema, method: 'convertHl7ToFhir', tool: 'convert_hl7_to_fhir',
		command: 'convert-hl7-to-fhir', label: 'Clinical HL7v2 to FHIR R4 conversion',
		parse: {exactNumbers: true, exactIntCode: invalidRequest, receiptExactNumbers: true},
		echoes: [], optionalEchoes: [], openObjects: [],
		documentSchema: {...input, examples: [G1, BAD_NHS_SAMPLE]},
		toolDescription: scopeNote,
		documentDescription: 'One bounded HL7v2 ER7 message and its conversion options.',
		cli: {help: 'convert-hl7-to-fhir <file|->'},
		release: {exampleFile: 'clinical-hl7-to-fhir.json', fixedStatements, boundary: HONESTY_BOUNDARY},
		bind,
		verifier: {
			graded: true, alwaysFalse: fixedStatements,
			invariants: [
				{description: 'use the closed HL7v2 receipt shape and a consistent grade', holds: receiptHeader},
				{description: 'use valid conversion choices and input commitments', holds: receiptChoices},
				{description: 'use the ordered findings and metadata of one conversion stage', holds: receiptDecision},
				{description: 'use a consistent output commitment and resource counts', holds: receiptCounts},
				{description: 'state the exact conversion boundary', holds: receipt => receipt.honesty_boundary === HONESTY_BOUNDARY},
			],
			integers: [
				{ description: 'use whole segment counts within the wire bounds',
					holds: receipt => isInteger(receipt.segment_count, 0, MAX_SEGMENTS) &&
						isInteger(receipt.uninterpreted_segment_count, 0, receipt.segment_count) },
				{ description: 'use whole resource counts within the output bounds',
					holds: receipt => isInteger(receipt.resource_count, 0, MAX_RESOURCES) &&
						resourceTypes.every(type => isInteger(receipt.resource_counts[type], 0, MAX_RESOURCES)) },
				{ description: 'use a whole unmapped field count within the parsed field bounds',
					holds: receipt => isInteger(receipt.unmapped_field_count, 0, unmappedFieldLimit(receipt)) },
				{ description: 'use a whole canonical Bundle byte count within the output bound',
					holds: receipt => isInteger(receipt.fhir_bundle_bytes, 0, MAX_BUNDLE_BYTES) },
			],
			artifacts: [{fields: {fhir_bundle: FHIR_BUNDLE_SCHEMA}, digestField: 'fhir_bundle_sha256', due, matches: artifactMatches}],
		},
	}],
});
