const accounts = new WeakMap();
const reservations = new WeakMap();
const headerNames = new Set(['x-presencis-credits-charged', 'x-presencis-credits-used']);

export class CreditBudget {
  constructor(maxCredits = null) {
    if (maxCredits !== null && (!Number.isSafeInteger(maxCredits) || maxCredits < 0)) {
      throw new TypeError('Invalid credit cap.');
    }
    accounts.set(this, { max: maxCredits, committed: 0, reserved: 0, uncertain: 0, blocked: false });
    Object.freeze(this);
  }

  get remaining() {
    const { max, committed, reserved } = accounts.get(this);
    return max === null ? null : max - committed - reserved;
  }

  snapshot() {
    return budgetStateSnapshot(this);
  }
}

export function isCreditBudget(value) {
  return accounts.has(value);
}

export function budgetStateSnapshot(budget) {
  const { max, committed, reserved, uncertain, blocked } = accounts.get(budget);
  const remaining = max === null ? null : max - committed - reserved;
  return Object.freeze({ max_credits: max, committed, reserved, uncertain, remaining, blocked });
}

export function reserveCredits(budget, required, operation, existingToken) {
  const state = accounts.get(budget);
  if (!Number.isSafeInteger(required) || required <= 0) return { ok: false, code: 'pricing_unavailable', operation };
  if (state.blocked) return { ok: false, code: 'credit_accounting_conflict', operation };
  if (existingToken !== undefined) {
    const existing = reservations.get(existingToken);
    if (existing?.state !== state || required > existing.amount) return { ok: false, code: 'pricing_unavailable', operation };
    state.reserved -= existing.amount - required;
    existing.amount = required;
    return { ok: true, token: existingToken };
  }
  const available = (state.max ?? Number.MAX_SAFE_INTEGER) - state.committed - state.reserved;
  if (required > available) {
    return { ok: false, code: 'credit_budget_exceeded', required, remaining: state.max === null ? null : available,
      max_credits: state.max, operation };
  }
  const token = Object.freeze({});
  reservations.set(token, { state, amount: required });
  state.reserved += required;
  return { ok: true, token };
}

export function settleCredits(token, outcome) {
  const entry = reservations.get(token);
  if (!entry) return false;
  reservations.delete(token);
  const { state, amount } = entry;
  state.reserved -= amount;
  if (outcome === 'verified' || outcome === 'uncertain') state.committed += amount;
  if (outcome === 'uncertain') state.uncertain += amount;
  return true;
}

// Fetch may normalize whitespace. Raw transport tuples retain it and separate duplicate fields.
function creditTuples(response) {
  if (response.rawHeaders) {
    if (Array.isArray(response.rawHeaders[0])) return response.rawHeaders;
    if (Array.isArray(response.rawHeaders)) {
      const flat = response.rawHeaders;
      return Array.from({ length: Math.ceil(flat.length / 2) }, (_, i) => [flat[i * 2], flat[i * 2 + 1]]);
    }
  }
  const headers = response.headers;
  if (typeof headers?.raw === 'function') {
    return Object.entries(headers.raw()).flatMap(([name, values]) => values.map(value => [name, value]));
  }
  if (typeof headers?.[Symbol.iterator] === 'function') return headers;
  if (typeof headers?.get === 'function') return [...headerNames].flatMap(name => {
    const value = headers.get(name);
    return value == null ? [] : [[name, value]];
  });
  return Object.entries(headers ?? {});
}

export function observeCredits(token, response) {
  const entry = reservations.get(token);
  if (!entry) return { ok: false, code: 'credit_accounting_conflict' };
  const seen = new Set(), reported = [];
  let conflict = false, amount;
  try {
    for (const [key, value] of creditTuples(response)) {
      const name = key.toLowerCase();
      if (!headerNames.has(name)) continue;
      if (seen.has(name)) conflict = true;
      seen.add(name);
      if (typeof value !== 'string' || !/^(?:0|[1-9][0-9]*)$/.test(value) || /\s/.test(value)) {
        conflict = true;
        continue;
      }
      const number = value.length <= 16 ? Number(value) : Infinity;
      const safe = Number.isSafeInteger(number);
      if (reported.length < 4) reported.push(safe ? number : value.slice(0, 64));
      if (!safe || number > entry.amount || (amount !== undefined && amount !== number)) conflict = true;
      amount = number;
    }
  } catch {
    conflict = true;
  }
  if (!conflict) return { ok: true, ...(amount !== undefined && { credits_reported: amount }) };
  entry.state.blocked = true;
  return { ok: false, code: 'credit_accounting_conflict', credits_accounted: entry.amount,
    ...(reported.length > 0 && { credits_reported: reported.length === 1 ? reported[0] : Object.freeze(reported) }) };
}
