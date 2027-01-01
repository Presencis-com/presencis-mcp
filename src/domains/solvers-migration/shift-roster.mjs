const kind = 'shift_roster';
const schema = 'presencis-shift-roster-v1';
const path = '/v1/compute/shift-roster';
const exactIntCode = 'invalid_shift_roster_request';
const boundary = 'Exact for the submitted UTC horizon, qualifications, availability, pay rates and scheduling limits. Optimal results require complete bounded search. Relief estimates assume fully qualified additional staff under the submitted global limits. No duties outside the horizon, statutory compliance beyond the supplied rules, or staffing changes are attested.';
const description = 'Find the lowest-cost roster subject to submitted skills, rest and hour limits, or prove a shortage and calculate relief. ' + boundary;
const day = 1440, week = 10080, minuteMs = 60000;
const maxMoney = 1_000_000_000_000;
const maxBytes = 524288, maxShifts = 42, maxSeats = 84, maxNodes = 4096, maxProbes = 8192, maxDepth = 127;
const idPattern = '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$(?![\\s\\S])';
const problemPattern = '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$(?![\\s\\S])';
const datePattern = '^20[0-9]{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])$(?![\\s\\S])';
const managedPattern = '^dev_[A-Za-z0-9_.-]{1,120}$(?![\\s\\S])';
const standalonePattern = '^(?!pub[_:]|dev_)[A-Za-z0-9_.-]{1,128}$(?![\\s\\S])';
const amountPattern = '^(?:0|[1-9][0-9]{0,17})$(?![\\s\\S])';

const integer = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const text = (pattern, minLength, maxLength) => ({ type: 'string', pattern, minLength, maxLength });
const list = (items, maxItems, minItems = 0, unique = false) => ({
  type: 'array', items, maxItems, minItems, ...(unique && { uniqueItems: true }),
});
const record = (properties, optional = []) => ({
  type: 'object', properties, required: Object.keys(properties).filter(key => !optional.includes(key)),
  additionalProperties: false,
});
const literal = value => ({ const: value });
const choices = (...values) => ({ type: 'string', enum: values });
const nullable = shape => ({ anyOf: [shape, { type: 'null' }] });
const flag = { type: 'boolean' };
const id = text(idPattern, 1, 64);
const problemId = text(problemPattern, 1, 128);
const minutes = integer(0, 2 * week);
const amount = text(amountPattern, 1, 18);
const staffing = integer(1, 8);
const money = integer(0, maxMoney);
const limits = record({
  min_rest_minutes: integer(0, week),
  max_minutes: minutes,
  max_weekly_minutes: integer(0, week),
  max_shifts: integer(0, 42),
  max_consecutive_days: integer(1, 14),
  max_consecutive_nights: integer(0, 42),
});
const interval = { start_minute: minutes, end_minute: minutes };
const windowShape = record(interval);
const staffShape = record({
  staff_id: id, skills: list(id, 16, 0, true), unavailable: list(windowShape, 16), limits,
  regular_weekly_minutes: integer(0, week), base_minor_per_minute: money, overtime_extra_minor_per_minute: money,
}, ['limits']);
const shiftShape = record({
  shift_id: id, ...interval, is_night: flag, min_staff: staffing, max_staff: staffing,
  required_skills: list(id, 8, 0, true), locked: { ...flag, default: false },
}, ['locked']);
const pair = { staff_id: id, shift_id: id };
const requestShape = record({
  problem_id: problemId, horizon_start: { ...text(datePattern, 10, 10), format: 'date' },
  weeks: integer(1, 2), limits, staff: list(staffShape, 16, 1), shifts: list(shiftShape, maxShifts, 1),
  pins: { ...list(record(pair), maxSeats), default: [] },
  preferences: {
    ...list(record({ ...pair, prefer_assigned: flag, penalty_minor_units: integer(1, maxMoney) }), 128), default: [],
  },
  fairness: record({ spread_minor_per_minute: money, weekend_spread_minor_per_minute: money }),
}, ['problem_id', 'pins', 'preferences']);
const sample = {
  problem_id: 'rota-01', horizon_start: '2026-12-28', weeks: 1,
  limits: {
    min_rest_minutes: 660, max_minutes: 2880, max_weekly_minutes: 2880, max_shifts: 6,
    max_consecutive_days: 6, max_consecutive_nights: 3,
  },
  staff: [ ['a', 360, 2], ['b', 480, 3] ].map(([staff_id, regular_weekly_minutes, base_minor_per_minute]) => ({
    staff_id, skills: ['care'], unavailable: [], regular_weekly_minutes,
    base_minor_per_minute, overtime_extra_minor_per_minute: 2,
  })),
  shifts: [ ['s1', 480], ['s2', 1920] ].map(([shift_id, start_minute]) => ({
    shift_id, start_minute, end_minute: start_minute + 480, is_night: false,
    min_staff: 1, max_staff: 1, required_skills: ['care'],
  })),
  pins: [{ staff_id: 'a', shift_id: 's1' }],
  preferences: [{ staff_id: 'b', shift_id: 's2', prefer_assigned: true, penalty_minor_units: 100 }],
  fairness: { spread_minor_per_minute: 1, weekend_spread_minor_per_minute: 1 },
};
const caughtSample = {
  ...sample, shifts: [sample.shifts[0], { ...sample.shifts[1], required_skills: ['critical'] }],
};
const input = { ...requestShape, description, examples: [sample, caughtSample] };

const reasons = [
  'pin_conflict', 'shift_limit_conflict', 'skill_coverage_shortfall', 'shift_coverage_shortfall',
  'horizon_hours_shortfall', 'joint_capacity_shortfall',
];
const rules = [
  'missing_skill', 'unavailable', 'overlap', 'rest', 'max_minutes',
  'max_weekly_minutes', 'max_shifts', 'max_consecutive_days', 'max_consecutive_nights',
];
const requiredMinutes = integer(1, maxSeats * day);
const assignedMinutes = integer(0, maxSeats * day);
const conflict = record({
  rule: choices(...rules), staff_id: id, shift_ids: list(id, maxShifts, 1, true),
  actual: integer(0, maxShifts * day), limit: minutes, week_index: nullable(integer(0, 1)), skill: nullable(id),
});
const globalLimitsWitness = record({
  ...conflict.properties, staff_id: literal(null), skill: literal(null), shift_ids: list(id, 1, 1), actual: minutes,
  rule: choices('max_minutes', 'max_weekly_minutes', 'max_shifts', 'max_consecutive_days', 'max_consecutive_nights'),
});
const shiftPinConflict = record({ ...globalLimitsWitness.properties,
  rule: choices('locked_underfill', 'pin_overflow'), week_index: literal(null) });
const coverage = record({
  shift_id: id, required_skills: list(id, 8, 0, true), required_staff: staffing,
  eligible_staff_ids: list(id, 16, 0, true), available_staff: integer(0, 16), deficit_staff: staffing,
});
const hours = record({ required_minutes: requiredMinutes, capacity_minutes: integer(0, 16 * 2 * week),
  deficit_minutes: requiredMinutes });
const joint = record({ required_minutes: requiredMinutes, maximum_real_minutes: assignedMinutes,
  deficit_minutes: requiredMinutes, affected_shift_ids: list(id, 42, 1, true) });
const witnesses = [{ oneOf: [conflict, shiftPinConflict] }, globalLimitsWitness, coverage, coverage, hours, joint];
const repair = record({
  relief_minutes: requiredMinutes, relief_headcount: integer(1, maxSeats),
  coverage: list(record({
    shift_id: id, staff_ids: list(id, 8, 0, true), relief_ids: list(integer(1, maxSeats), 8, 0, true),
  }), 42, 1),
});
const directProof = record({ method: literal('direct_v1') });
const searchProof = record({
  method: literal('complete_search_v1'), primary_nodes: integer(0, maxNodes), primary_probes: integer(0, maxProbes),
  repair_nodes: integer(0, maxNodes), repair_probes: integer(0, maxProbes),
});
const costFields = {
  base_minor_units: amount, overtime_premium_minor_units: amount, preference_minor_units: amount,
};
const instant = {
  ...text('^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z$(?![\\s\\S])', 24, 24),
  format: 'date-time',
};
const weekendMinutes = integer(0, 5760);
const optimalProperties = {
  assignments: list(record({ ...pair, start_at: instant, end_at: instant, is_night: flag, pinned: flag }), maxSeats, 1),
  staff_summaries: list(record({
    staff_id: id, shift_count: integer(0, 42), total_minutes: minutes, weekly_minutes: list(integer(0, week), 2, 1),
    regular_minutes: minutes, overtime_minutes: minutes, weekend_minutes: weekendMinutes,
    min_rest_gap_minutes: nullable(minutes), max_consecutive_days: integer(0, 14), max_consecutive_nights: integer(0, 42),
    preference_count: integer(0, 128), preferences_met: integer(0, 128), ...costFields,
    pay_minor_units: amount, cost_minor_units: amount,
  }), 16, 1),
  shift_summaries: list(record({
    shift_id: id, min_staff: staffing, max_staff: staffing, assigned_staff: staffing, pinned_staff: integer(0, 8),
    locked: flag, skill_mix: list(record({ skill: id, qualified_staff: integer(0, 8) }), 32),
  }), 42, 1),
  objective: record({
    ...costFields, spread_minutes: minutes, weekend_spread_minutes: weekendMinutes,
    fairness_minor_units: amount, total_minor_units: amount,
  }),
};
const receiptProblem = nullable(problemId);
const repairsShape = record({ assumption: literal('fully_qualified_global_limits'), least_minutes: repair, least_people: repair });
const optimalFields = Object.keys(optimalProperties);
const fieldsForReason = index => ['infeasibility_reason', 'witness', ...(index >= 2 ? ['repairs'] : [])];
const managed = text(managedPattern, 5, 124);
const standalone = text(standalonePattern, 1, 128);
const grades = ['public_sandbox', 'sandbox_key', 'test_billing_sandbox', 'licensed_tier1'];

const has = Object.hasOwn;
const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const indices = count => Array.from({ length: count }, (_, index) => index);
const tables = count => indices(count).map(() => []);
const total = values => values.reduce((sum, value) => sum + value, 0);
const difference = values => Math.max(...values) - Math.min(...values);
const intervalOrder = (a, b) => a.start_minute - b.start_minute || a.end_minute - b.end_minute;
const shiftOrder = (a, b) => intervalOrder(a, b) || compare(a.shift_id, b.shift_id);
const plain = value => value !== null && typeof value === 'object' &&
  (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
const patterns = new Map([id, problemId, requestShape.properties.horizon_start, managed, standalone, amount, instant]
  .map(shape => [shape.pattern, new RegExp(shape.pattern, 'u')]));

function matches(value, shape) {
  if (has(shape, 'const')) return value === shape.const;
  if (shape.anyOf) return shape.anyOf.some(option => matches(value, option));
  if (shape.oneOf) return shape.oneOf.filter(option => matches(value, option)).length === 1;
  switch (shape.type) {
    case 'object':
      return plain(value) && shape.required.every(key => has(value, key)) &&
        Object.keys(value).every(key => has(shape.properties, key) && matches(value[key], shape.properties[key]));
    case 'array':
      if (!Array.isArray(value) || value.length < shape.minItems || value.length > shape.maxItems ||
          Object.keys(value).length !== value.length) return false;
      for (let i = 0; i < value.length; i++) if (!has(value, i) || !matches(value[i], shape.items)) return false;
      return !shape.uniqueItems || new Set(value).size === value.length;
    case 'integer': return Number.isSafeInteger(value) && value >= shape.minimum && value <= shape.maximum;
    case 'string': return typeof value === 'string' && (shape.enum ? shape.enum.includes(value) :
      value.length >= shape.minLength && value.length <= shape.maxLength && patterns.get(shape.pattern).test(value));
    case 'boolean': return typeof value === 'boolean';
    case 'null': return value === null;
    default: return false;
  }
}

function validateDocument(doc) {
  if (!matches(doc, requestShape)) return false;
  const [y, m, d] = doc.horizon_start.split('-').map(Number);
  const monday = new Date(Date.UTC(y, m - 1, d));
  if (monday.getUTCDay() !== 1 || monday.toISOString().slice(0, 10) !== doc.horizon_start) return false;
  const staff = new Set(), shifts = new Set(), skills = new Set();
  const validSpan = ({ start_minute: start, end_minute: end }) => start < end && end <= doc.weeks * week;
  for (const person of doc.staff) {
    if (staff.has(person.staff_id) || person.unavailable.some(window => !validSpan(window))) return false;
    staff.add(person.staff_id);
    for (const skill of person.skills) skills.add(skill);
    if (person.limits) {
      for (const [key, global] of Object.entries(doc.limits)) {
        const local = person.limits[key];
        if (key === 'min_rest_minutes' ? local < global : local > global) return false;
      }
    }
  }
  let seats = 0;
  for (const duty of doc.shifts) {
    if (shifts.has(duty.shift_id) || !validSpan(duty) ||
        duty.end_minute - duty.start_minute > day || duty.max_staff < duty.min_staff) return false;
    shifts.add(duty.shift_id);
    seats += duty.max_staff;
    for (const skill of duty.required_skills) skills.add(skill);
  }
  if (skills.size > 32 || seats > maxSeats) return false;
  const referencesValid = rows => {
    const found = new Set();
    for (const { staff_id, shift_id } of rows ?? []) {
      if (!staff.has(staff_id) || !shifts.has(shift_id)) return false;
      const pair = JSON.stringify([shift_id, staff_id]);
      if (found.has(pair)) return false;
      found.add(pair);
    }
    return true;
  };
  return referencesValid(doc.pins) && referencesValid(doc.preferences);
}

const commonKeys = ['kind', 'schema', 'doc_sha256', 'request', 'problem_id', 'honesty_boundary', 'verdict', 'proof'];
const digestShape = /^[0-9a-f]{64}$(?![\s\S])/u;
function domainShape(value) {
  if (!plain(value) || value.kind !== kind || value.schema !== schema ||
      typeof value.doc_sha256 !== 'string' || !digestShape.test(value.doc_sha256) ||
      !matches(value.problem_id, receiptProblem) || value.honesty_boundary !== boundary) return false;
  const index = reasons.indexOf(value.infeasibility_reason);
  if (value.verdict === 'optimal') {
    return optimalFields.every(key => matches(value[key], optimalProperties[key])) &&
      matches(value.proof, searchProof) && value.proof.primary_nodes > 0 &&
      value.proof.repair_nodes === 0 && value.proof.repair_probes === 0;
  }
  if (value.verdict !== 'infeasible' || index < 0 || !matches(value.witness, witnesses[index])) return false;
  if (index < 2) return matches(value.proof, directProof);
  return matches(value.repairs, repairsShape) && matches(value.proof, searchProof) &&
    value.proof.repair_nodes > 0 && (index === 5 ? value.proof.primary_nodes > 0 :
      value.proof.primary_nodes === 0 && value.proof.primary_probes === 0);
}

function domainKeys(value) {
  return [...commonKeys, ...(value.verdict === 'optimal' ? optimalFields : fieldsForReason(reasons.indexOf(value.infeasibility_reason)))];
}

function exactFields(value, required) {
  return Object.keys(value).length === required.length && required.every(key => has(value, key));
}

function gradeMatches(value) {
  const grade = grades.indexOf(value.attestation_tier);
  if (grade < 0 || value.production_audit_eligible !== (grade === 3)) return false;
  if (grade === 0) return !has(value, 'tenant_id');
  return matches(value.tenant_id, managed) || grade === 3 && matches(value.tenant_id, standalone);
}

function same(left, right) {
  if (left === right) return true;
  return left !== null && right !== null && typeof left === 'object' && typeof right === 'object' &&
    Array.isArray(left) === Array.isArray(right) && Object.keys(left).length === Object.keys(right).length &&
    Object.keys(left).every(key => has(right, key) && same(left[key], right[key]));
}

function requireProof(condition) {
  if (!condition) throw new Error('Invalid shift roster certificate.');
}

function rosterFacts(doc) {
  const [year, month, date] = doc.horizon_start.split('-').map(Number);
  const epoch = Date.UTC(year, month - 1, date);
  const staff = doc.staff.slice().sort((a, b) => compare(a.staff_id, b.staff_id));
  const shifts = doc.shifts.slice().sort(shiftOrder).map(row => {
    const first = Math.floor(row.start_minute / day);
    const last = Math.floor((row.end_minute - 1) / day);
    const segments = [];
    for (let date = first; date <= last; date++) {
      const from = date === first ? row.start_minute % day : 0;
      const to = date === last ? (row.end_minute - 1) % day + 1 : day;
      const weekday = new Date(epoch + date * day * minuteMs).getUTCDay();
      segments.push({ date, week: Math.floor(date / 7), length: to - from, weekend: weekday === 0 || weekday === 6 });
    }
    return { ...row, segments, length: row.end_minute - row.start_minute, locked: Boolean(row.locked) };
  });
  const people = new Map(staff.map((person, i) => [person.staff_id, i]));
  const duties = new Map(shifts.map((shift, j) => [shift.shift_id, j]));
  const fixed = tables(shifts.length), schedules = tables(staff.length), preferences = tables(staff.length);
  for (const pin of doc.pins ?? []) fixed[duties.get(pin.shift_id)].push(people.get(pin.staff_id));
  fixed.forEach((row, j) => {
    row.sort((a, b) => a - b);
    for (const i of row) schedules[i].push(j);
  });
  for (const p of doc.preferences ?? []) preferences[people.get(p.staff_id)].push(p);
  const seats = shifts.map((shift, j) => Math.max(shift.min_staff, fixed[j].length));
  return { doc, epoch, staff, shifts, people, duties, fixed, schedules, preferences, seats };
}

const containsSkills = (person, duty) => duty.required_skills.every(skill => person.skills.includes(skill));
const overlaps = (a, b) => a.start_minute < b.end_minute && b.start_minute < a.end_minute;
const freeFor = (person, duty) => !person.unavailable.some(window => overlaps(duty, window));

function measureSchedule(roster, ranks) {
  const weekly = Array(roster.doc.weeks).fill(0), active = new Set(), nights = new Map(), gaps = [];
  let paid = 0, weekend = 0;
  for (const [index, rank] of ranks.entries()) {
    const duty = roster.shifts[rank];
    paid += duty.length;
    for (const slice of duty.segments) {
      active.add(slice.date);
      weekly[slice.week] += slice.length;
      if (slice.weekend) weekend += slice.length;
    }
    if (duty.is_night) {
      const date = duty.segments[0].date;
      nights.set(date, (nights.get(date) ?? 0) + 1);
    }
    if (index > 0) gaps.push(duty.start_minute - roster.shifts[ranks[index - 1]].end_minute);
  }
  return { weekly, paid, weekend, gaps,
    days: streaks(new Map([...active].sort((a, b) => a - b).map(date => [date, 1]))), nights: streaks(nights) };
}

function streaks(counts) {
  const runs = [];
  let last = -2;
  for (const [date, count] of counts) {
    if (date !== last + 1) runs.push({ start: date, end: date, count: 0 });
    const current = runs.at(-1);
    current.end = date;
    current.count += count;
    last = date;
  }
  return runs;
}

function allowed(facts, count, cap) {
  return count <= cap.max_shifts && facts.paid <= cap.max_minutes &&
    facts.weekly.every(value => value <= cap.max_weekly_minutes) &&
    facts.gaps.every(gap => gap >= cap.min_rest_minutes) &&
    facts.days.every(run => run.count <= cap.max_consecutive_days) &&
    facts.nights.every(run => run.count <= cap.max_consecutive_nights);
}

function scheduleWith(roster, ranks, j, cap) {
  const inserted = [...ranks, j].sort((a, b) => a - b);
  const facts = measureSchedule(roster, inserted);
  return allowed(facts, inserted.length, cap) ? { ranks: inserted, facts } : null;
}

function leaveIntersection(person, shift) {
  const windows = person.unavailable.filter(window => overlaps(shift, window));
  const edges = new Set([shift.start_minute, shift.end_minute]);
  for (const window of windows) {
    edges.add(Math.max(shift.start_minute, window.start_minute));
    edges.add(Math.min(shift.end_minute, window.end_minute));
  }
  const points = [...edges].sort((a, b) => a - b);
  let minutes = 0;
  for (let k = 1; k < points.length; k++) {
    const start = points[k - 1], end = points[k];
    if (windows.some(window => window.start_minute <= start && window.end_minute >= end)) minutes += end - start;
  }
  return minutes;
}

function dutyViolation(roster, ranks, person) {
  const cap = person?.limits ?? roster.doc.limits;
  const { shifts } = roster;
  const facts = measureSchedule(roster, ranks);
  let first = null;
  function candidate(rule, affected, actual, limit, week_index = null, skill = null) {
    if (first && (affected[0] > first.rank ||
        affected[0] === first.rank && rules.indexOf(rule) >= rules.indexOf(first.witness.rule))) return;
    first = { rank: affected[0], witness: { rule, staff_id: person?.staff_id ?? null,
      shift_ids: affected.map(j => shifts[j].shift_id), actual, limit, week_index, skill } };
  }
  if (person) {
    for (const j of ranks) {
      const missing = shifts[j].required_skills.slice().sort().find(skill => !person.skills.includes(skill));
      if (missing !== undefined) candidate('missing_skill', [j], 0, 1, null, missing);
      const blocked = freeFor(person, shifts[j]) ? 0 : leaveIntersection(person, shifts[j]);
      if (blocked > 0) candidate('unavailable', [j], blocked, 0);
    }
  }
  for (const [i, gap] of facts.gaps.entries()) {
    const pair = ranks.slice(i, i + 2);
    if (gap < 0) candidate('overlap', pair, Math.min(-gap, shifts[pair[1]].length), 0);
    else if (gap < cap.min_rest_minutes) candidate('rest', pair, gap, cap.min_rest_minutes);
  }
  if (facts.paid > cap.max_minutes) candidate('max_minutes', ranks, facts.paid, cap.max_minutes);
  for (const [w, value] of facts.weekly.entries()) {
    if (value > cap.max_weekly_minutes) {
      candidate('max_weekly_minutes', ranks.filter(j => shifts[j].segments.some(s => s.week === w)),
        value, cap.max_weekly_minutes, w);
    }
  }
  if (ranks.length > cap.max_shifts) candidate('max_shifts', ranks, ranks.length, cap.max_shifts);
  const dayRun = facts.days.find(run => run.count > cap.max_consecutive_days);
  if (dayRun) {
    candidate('max_consecutive_days', ranks.filter(j => shifts[j].segments.some(s =>
      s.date >= dayRun.start && s.date <= dayRun.end)), dayRun.count, cap.max_consecutive_days);
  }
  const nightRun = facts.nights.find(run => run.count > cap.max_consecutive_nights);
  if (nightRun) {
    candidate('max_consecutive_nights', ranks.filter(j => {
      const shift = shifts[j], date = shift.segments[0].date;
      return shift.is_night && date >= nightRun.start && date <= nightRun.end;
    }), nightRun.count, cap.max_consecutive_nights);
  }
  return first;
}

function directContradiction(roster) {
  const firstByShift = new Map();
  for (const [i, person] of roster.staff.entries()) {
    const conflict = dutyViolation(roster, roster.schedules[i], person);
    if (conflict && !firstByShift.has(conflict.rank)) firstByShift.set(conflict.rank, conflict.witness);
  }
  for (const [j, duty] of roster.shifts.entries()) {
    const count = roster.fixed[j].length;
    if (count > duty.max_staff || duty.locked && count < duty.min_staff) {
      const overflow = count > duty.max_staff;
      return { reason: reasons[0], witness: { rule: overflow ? 'pin_overflow' : 'locked_underfill',
        staff_id: null, shift_ids: [duty.shift_id], skill: null, week_index: null,
        actual: count, limit: overflow ? duty.max_staff : duty.min_staff } };
    }
    if (firstByShift.has(j)) return { reason: reasons[0], witness: firstByShift.get(j) };
  }
  for (const j of roster.shifts.keys()) {
    const conflict = dutyViolation(roster, [j]);
    if (conflict) return { reason: reasons[1], witness: conflict.witness };
  }
  return null;
}

function eligibility(roster) {
  const { doc, staff, shifts, fixed, schedules } = roster;
  const caps = staff.map(person => person.limits ?? doc.limits);
  const skilled = tables(shifts.length), optional = tables(shifts.length), available = tables(shifts.length);
  for (const [j, shift] of shifts.entries()) {
    for (const [i, person] of staff.entries()) {
      if (!containsSkills(person, shift)) continue;
      skilled[j].push(i);
      if (fixed[j].includes(i)) available[j].push(i);
      else if (!shift.locked && freeFor(person, shift) && scheduleWith(roster, schedules[i], j, caps[i])) {
        optional[j].push(i);
        available[j].push(i);
      }
    }
  }
  const demand = shifts.reduce((sum, shift, j) => sum + shift.length * roster.seats[j], 0);
  return { caps, skilled, optional, available, demand };
}

function capacityContradiction(roster, inputs) {
  const { staff, shifts, doc } = roster;
  for (const [offset, table] of [inputs.skilled, inputs.available].entries()) {
    for (const [j, shift] of shifts.entries()) {
      const eligible = table[j];
      const deficit = shift.min_staff - eligible.length;
      if (deficit <= 0) continue;
      return { reason: reasons[2 + offset], witness: {
        shift_id: shift.shift_id, required_skills: shift.required_skills.slice().sort(),
        required_staff: shift.min_staff, eligible_staff_ids: eligible.map(i => staff[i].staff_id),
        available_staff: eligible.length, deficit_staff: deficit,
      } };
    }
  }
  const supply = total(inputs.caps.map(cap => Math.min(cap.max_weekly_minutes * doc.weeks, cap.max_minutes)));
  return supply < inputs.demand ? { reason: reasons[4], witness: {
    required_minutes: inputs.demand, capacity_minutes: supply, deficit_minutes: inputs.demand - supply,
  } } : null;
}

function checkCoverage(roster, chosen, j, extra) {
  const duty = roster.shifts[j], must = roster.fixed[j];
  const seats = chosen.length + extra;
  requireProof(seats >= duty.min_staff && seats <= duty.max_staff &&
    must.every(i => chosen.includes(i)) && (!duty.locked || seats === must.length));
  for (const i of chosen) {
    requireProof(containsSkills(roster.staff[i], duty) && freeFor(roster.staff[i], duty));
  }
}

const overtimeMinutes = (person, facts) => total(facts.weekly.map(paid => Math.max(0, paid - person.regular_weekly_minutes)));
const overtimePay = (person, facts) => BigInt(overtimeMinutes(person, facts)) * BigInt(person.overtime_extra_minor_per_minute);
const longest = runs => Math.max(0, ...runs.map(run => run.count));

function fairness(roster, facts) {
  const spread = difference(facts.map(row => row.paid));
  const weekendSpread = difference(facts.map(row => row.weekend));
  const { spread_minor_per_minute: rate, weekend_spread_minor_per_minute: weekendRate } = roster.doc.fairness;
  return { spread, weekendSpread, charge: BigInt(rate) * BigInt(spread) + BigInt(weekendRate) * BigInt(weekendSpread) };
}

function readRoster(roster, receipt) {
  const { staff, shifts, epoch, fixed } = roster;
  const assigned = tables(staff.length), chosen = tables(shifts.length);
  const iso = offset => new Date(epoch + offset * minuteMs).toISOString();
  let previous = -1;
  for (const row of receipt.assignments) {
    const i = roster.people.get(row.staff_id), j = roster.duties.get(row.shift_id);
    const duty = shifts[j], position = j * staff.length + i;
    requireProof(duty && i !== undefined && position > previous && row.is_night === duty.is_night &&
      row.pinned === fixed[j].includes(i) && row.start_at === iso(duty.start_minute) && row.end_at === iso(duty.end_minute));
    previous = position;
    assigned[i].push(j);
    chosen[j].push(i);
  }
  requireProof(receipt.shift_summaries.length === shifts.length && receipt.staff_summaries.length === staff.length);
  for (const [j, duty] of shifts.entries()) {
    const row = chosen[j];
    checkCoverage(roster, row, j, 0);
    const present = row.map(i => staff[i]);
    const skills = [...new Set(duty.required_skills.concat(present.flatMap(person => person.skills)))].sort();
    const mix = skills.map(skill => ({
      skill, qualified_staff: present.reduce((count, person) => count + Number(person.skills.includes(skill)), 0),
    }));
    requireProof(same(receipt.shift_summaries[j], { shift_id: duty.shift_id, locked: duty.locked,
      min_staff: duty.min_staff, max_staff: duty.max_staff, pinned_staff: fixed[j].length,
      assigned_staff: present.length, skill_mix: mix }));
  }
  const facts = [];
  let payroll = 0n, supplements = 0n, penalties = 0n;
  for (const [i, person] of staff.entries()) {
    const ranks = assigned[i];
    const actual = measureSchedule(roster, ranks);
    requireProof(allowed(actual, ranks.length, person.limits ?? roster.doc.limits));
    facts.push(actual);
    const missed = roster.preferences[i].filter(p => p.prefer_assigned !== ranks.includes(roster.duties.get(p.shift_id)));
    const penalty = missed.reduce((sum, p) => sum + BigInt(p.penalty_minor_units), 0n);
    const overtime = overtimeMinutes(person, actual);
    const base = BigInt(person.base_minor_per_minute) * BigInt(actual.paid);
    const extra = overtimePay(person, actual);
    payroll += base;
    supplements += extra;
    penalties += penalty;
    requireProof(same(receipt.staff_summaries[i], {
      staff_id: person.staff_id, total_minutes: actual.paid, shift_count: ranks.length, weekly_minutes: actual.weekly,
      regular_minutes: actual.paid - overtime, overtime_minutes: overtime, weekend_minutes: actual.weekend,
      min_rest_gap_minutes: actual.gaps.length ? Math.min(...actual.gaps) : null,
      max_consecutive_days: longest(actual.days), max_consecutive_nights: longest(actual.nights),
      preference_count: roster.preferences[i].length, preferences_met: roster.preferences[i].length - missed.length,
      base_minor_units: base.toString(), overtime_premium_minor_units: extra.toString(),
      preference_minor_units: penalty.toString(), pay_minor_units: (base + extra).toString(),
      cost_minor_units: (base + extra + penalty).toString(),
    }));
  }
  const fair = fairness(roster, facts);
  const cost = payroll + supplements + penalties + fair.charge;
  requireProof(same(receipt.objective, { total_minor_units: cost.toString(), base_minor_units: payroll.toString(),
    overtime_premium_minor_units: supplements.toString(), preference_minor_units: penalties.toString(),
    fairness_minor_units: fair.charge.toString(), spread_minutes: fair.spread, weekend_spread_minutes: fair.weekendSpread }));
  return { chosen, cost };
}

function verifyRelief(roster, repair) {
  const { shifts, staff, doc } = roster;
  const real = tables(staff.length), relief = [];
  let minutes = 0;
  requireProof(repair.coverage.length === shifts.length);
  for (const [j, row] of repair.coverage.entries()) {
    const duty = shifts[j], chosen = row.staff_ids.map(id => roster.people.get(id));
    requireProof(row.shift_id === duty.shift_id && chosen.length + row.relief_ids.length === roster.seats[j] &&
      chosen.every((i, k) => i !== undefined && (k === 0 || i > chosen[k - 1])));
    checkCoverage(roster, chosen, j, row.relief_ids.length);
    for (const i of chosen) real[i].push(j);
    let previous = 0;
    for (const id of row.relief_ids) {
      requireProof(id > previous && id <= relief.length + 1);
      if (id > relief.length) relief.push([]);
      relief[id - 1].push(j);
      previous = id;
      minutes += duty.length;
    }
  }
  requireProof(minutes === repair.relief_minutes && relief.length === repair.relief_headcount);
  for (const [i, ranks] of real.entries()) {
    requireProof(allowed(measureSchedule(roster, ranks), ranks.length, staff[i].limits ?? doc.limits));
  }
  for (const ranks of relief) {
    requireProof(allowed(measureSchedule(roster, ranks), ranks.length, doc.limits));
  }
}

function proveOptimal(roster, inputs, stats) {
  const { shifts, staff, fixed, preferences } = roster;
  const assigned = roster.schedules.map(ranks => ({ ranks, facts: measureSchedule(roster, ranks) }));
  const picked = fixed.map(row => row.slice());
  const deltas = shifts.map(duty => staff.map((person, i) => {
    const p = preferences[i].find(pref => pref.shift_id === duty.shift_id);
    const net = p ? BigInt(p.penalty_minor_units) * (p.prefer_assigned ? -1n : 1n) : 0n;
    return BigInt(duty.length) * BigInt(person.base_minor_per_minute) + net;
  }));
  let startingCost = 0n;
  for (const [i, person] of staff.entries()) {
    startingCost += overtimePay(person, assigned[i].facts);
    for (const j of assigned[i].ranks) startingCost += deltas[j][i];
    for (const p of preferences[i]) {
      if (p.prefer_assigned) startingCost += BigInt(p.penalty_minor_units);
    }
  }
  const options = inputs.optional.map((ranks, j) => ranks.slice().sort((a, b) =>
    compare(deltas[j][a], deltas[j][b]) || a - b));
  function floor(j, cursor, count) {
    const min = Math.max(0, shifts[j].min_staff - count);
    const max = Math.min(shifts[j].max_staff - count, options[j].length - cursor);
    if (min > max) return null;
    let cost = 0n;
    for (let k = 0; k < max; k++) {
      const delta = deltas[j][options[j][cursor + k]];
      if (k >= min && delta >= 0n) break;
      cost += delta;
    }
    return cost;
  }
  const tail = Array(shifts.length + 1).fill(0n);
  for (let j = shifts.length - 1; j >= 0; j--) {
    const local = floor(j, 0, fixed[j].length);
    requireProof(local !== null);
    tail[j] = local + tail[j + 1];
  }

  let best = null;
  function search(j, cursor, cost, depth) {
    requireProof(++stats.primary_nodes <= maxNodes && depth <= maxDepth);
    if (j === shifts.length) {
      const total = cost + fairness(roster, assigned.map(row => row.facts)).charge;
      if (best === null || total < best.cost) {
        best = { cost: total, chosen: picked.map(row => row.slice().sort((a, b) => a - b)) };
      }
      return;
    }
    const count = picked[j].length;
    const canBeat = next => {
      const remainder = floor(j, next, count);
      return remainder !== null && (best === null || cost + remainder + tail[j + 1] < best.cost);
    };
    if (!canBeat(cursor)) return;
    const shift = shifts[j];
    if (count >= shift.min_staff) search(j + 1, 0, cost, depth + 1);
    if (count >= shift.max_staff) return;
    for (let k = cursor; k < options[j].length; k++) {
      if (!canBeat(k)) break;
      requireProof(++stats.primary_probes <= maxProbes);
      const i = options[j][k], before = assigned[i];
      const proposed = scheduleWith(roster, before.ranks, j, inputs.caps[i]);
      if (proposed === null) continue;
      const person = staff[i];
      assigned[i] = proposed;
      picked[j].push(i);
      search(j, k + 1, cost + deltas[j][i] + overtimePay(person, proposed.facts) - overtimePay(person, before.facts), depth + 1);
      picked[j].pop();
      assigned[i] = before;
    }
  }
  search(0, 0, startingCost, 1);
  return best;
}

function proveRepairs(roster, inputs, stats) {
  const { shifts, doc, staff, seats } = roster;
  const real = roster.schedules.slice(), relief = [];
  const picked = roster.fixed.map(row => row.slice()), extra = tables(shifts.length);
  let leastMinutes = null, leastPeople = null;
  function improves(best, minutes, byPeople) {
    if (best === null) return true;
    const time = minutes - best.relief_minutes;
    const people = relief.length - best.relief_headcount;
    return (byPeople ? people || time : time || people) < 0;
  }
  const competitive = minutes => improves(leastMinutes, minutes, false) || improves(leastPeople, minutes, true);
  function search(j, from, minutes, depth) {
    requireProof(++stats.repair_nodes <= maxNodes && depth <= maxDepth);
    if (!competitive(minutes)) return;
    if (j === shifts.length) {
      const outcome = { relief_minutes: minutes, relief_headcount: relief.length,
        coverage: shifts.map((duty, k) => ({ shift_id: duty.shift_id,
          staff_ids: picked[k].map(i => staff[i].staff_id).sort(), relief_ids: extra[k].slice() })) };
      if (improves(leastMinutes, minutes, false)) leastMinutes = outcome;
      if (improves(leastPeople, minutes, true)) leastPeople = outcome;
      return;
    }
    const eligible = inputs.optional[j];
    if (picked[j].length + extra[j].length === seats[j]) {
      search(j + 1, 0, minutes, depth + 1);
      return;
    }
    for (let k = from; k <= eligible.length + relief.length && competitive(minutes); k++) {
      requireProof(++stats.repair_probes <= maxProbes);
      const hypothetical = k >= eligible.length;
      const i = hypothetical ? k - eligible.length : eligible[k];
      const schedules = hypothetical ? relief : real;
      const fresh = i === schedules.length;
      if (fresh && relief.length === maxSeats) break;
      const old = schedules[i];
      const next = scheduleWith(roster, old ?? [], j, hypothetical ? doc.limits : inputs.caps[i]);
      if (next === null) continue;
      schedules[i] = next.ranks;
      const row = hypothetical ? extra[j] : picked[j];
      row.push(hypothetical ? i + 1 : i);
      search(j, k + 1, minutes + (hypothetical ? shifts[j].length : 0), depth + 1);
      row.pop();
      if (fresh) schedules.pop();
      else schedules[i] = old;
    }
  }
  search(0, 0, 0, 1);
  return { leastMinutes, leastPeople };
}

function verifyMath(doc, receipt) {
  const roster = rosterFacts(doc);
  const direct = directContradiction(roster);
  if (direct) {
    requireProof(receipt.verdict === 'infeasible' && receipt.infeasibility_reason === direct.reason &&
      same(receipt.witness, direct.witness) && receipt.proof.method === 'direct_v1');
    return;
  }
  const inputs = eligibility(roster);
  const capacity = capacityContradiction(roster, inputs);
  const stats = { method: 'complete_search_v1', primary_nodes: 0, primary_probes: 0, repair_nodes: 0, repair_probes: 0 };
  if (receipt.verdict === 'optimal') {
    requireProof(capacity === null);
    const claimed = readRoster(roster, receipt);
    const proved = proveOptimal(roster, inputs, stats);
    requireProof(proved !== null && claimed.cost === proved.cost && same(claimed.chosen, proved.chosen));
  } else {
    const repairs = receipt.repairs;
    requireProof(repairs && receipt.infeasibility_reason === (capacity?.reason ?? reasons[5]));
    verifyRelief(roster, repairs.least_minutes);
    verifyRelief(roster, repairs.least_people);
    if (capacity === null) requireProof(proveOptimal(roster, inputs, stats) === null);
    const proved = proveRepairs(roster, inputs, stats);
    requireProof(same(repairs.least_minutes, proved.leastMinutes) && same(repairs.least_people, proved.leastPeople));
    const minutes = proved.leastMinutes.relief_minutes;
    const expected = capacity?.witness ?? { required_minutes: inputs.demand, deficit_minutes: minutes,
      maximum_real_minutes: inputs.demand - minutes,
      affected_shift_ids: proved.leastMinutes.coverage.filter(row => row.relief_ids.length > 0).map(row => row.shift_id) };
    requireProof(same(receipt.witness, expected));
  }
  requireProof(same(receipt.proof, stats));
}

const encoder = new TextEncoder();
const instantExpression = new RegExp(instant.pattern, 'u');
const hex = (value, size) => typeof value === 'string' && value.length === size && /^[0-9a-f]+$/u.test(value);
function receiptEnvelope(receipt) {
  const envelope = ['attestation_tier', 'production_audit_eligible', 'observed_at', 'key_id', 'receipt_sha256', 'signatures'];
  if (receipt.attestation_tier !== 'public_sandbox') envelope.push('tenant_id');
  const signatures = receipt.signatures;
  return gradeMatches(receipt) && exactFields(receipt, [...domainKeys(receipt), ...envelope]) &&
    typeof receipt.observed_at === 'string' && instantExpression.test(receipt.observed_at) &&
    new Date(receipt.observed_at).toISOString() === receipt.observed_at &&
    hex(receipt.key_id, 64) && hex(receipt.receipt_sha256, 64) &&
    plain(signatures) && exactFields(signatures, ['ed25519', 'ml_dsa_65']) &&
    hex(signatures.ed25519, 128) && hex(signatures.ml_dsa_65, 6618);
}

export function checkShiftRosterReceipt(receipt, helpers) {
  try {
    requireProof(domainShape(receipt) && receiptEnvelope(receipt) && validateDocument(receipt.request));
    const request = helpers.canonicalize(receipt.request);
    requireProof(encoder.encode(request).length <= maxBytes && helpers.sha256Hex(request) === receipt.doc_sha256);
    requireProof(receipt.problem_id === (receipt.request.problem_id ?? null));
    verifyMath(receipt.request, receipt);
    return true;
  } catch {
    return false;
  }
}

export function verifyShiftRosterBinding(doc, receipt, body, helpers) {
  try {
    if (!validateDocument(doc)) return false;
    if (body !== undefined && encoder.encode(body).length > maxBytes) return false;
    const expected = helpers.canonicalize(doc);
    return (body === undefined || expected === body) && encoder.encode(expected).length <= maxBytes &&
      checkShiftRosterReceipt(receipt, helpers) && helpers.sha256Hex(expected) === receipt.doc_sha256 &&
      expected === helpers.canonicalize(receipt.request) && receipt.problem_id === (doc.problem_id ?? null);
  } catch {
    return false;
  }
}

export function bindShiftRoster(doc, body, helpers) {
  return receipt => verifyShiftRosterBinding(doc, receipt, body, helpers) ? null :
    'The shift roster certificate must match the submitted scheduling document.';
}

function checkIntegerFields(receipt) {
  return domainShape(receipt) && matches(receipt.request, requestShape);
}

const help = 'Build an exact shift roster and verify staffing, rest, costs and relief within the submitted UTC horizon.';
const limit = 'Up to two UTC weeks, 16 staff, 42 shifts and 84 seats. Search can refuse when its proof budget is exhausted.';
export default {
  type: 'stateless', api: kind, units: 3,
  catalog: { name: 'Shift Roster API', domain: 'Operations planning', note: help, limit },
  release: { keywords: ['shift-roster'], scopeNote: boundary, capabilityDomain: 'Operations planning' },
  operations: [{
    path, kind, schema, method: 'buildShiftRoster', tool: 'build_shift_roster', command: 'build-shift-roster',
    label: 'Shift roster', parse: { exactNumbers: true, exactIntCode, responseExactNumbers: true },
    toolDescription: help, documentDescription: input.description, documentSchema: input,
    optionalEchoes: ['problem_id'], bind: bindShiftRoster,
    verifier: {
      graded: true, alwaysFalse: [], artifacts: [],
      invariants: [{
        description: 'carry a complete valid roster or proven staffing shortfall', holds: checkShiftRosterReceipt,
      }],
      integers: [{
        description: 'carry exact bounded scheduling counts, minutes and amounts', holds: checkIntegerFields,
      }],
    },
    cli: { help },
    release: { exampleFile: 'shift-roster.json', boundary },
  }],
};
