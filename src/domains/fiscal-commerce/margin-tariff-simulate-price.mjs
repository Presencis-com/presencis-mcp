import { MAX_WORK } from './margin-tariff-simulate-schema.mjs';
import { requireValid } from './margin-tariff-simulate-input.mjs';
import { SCALE } from './margin-tariff-simulate-cost.mjs';

const { min } = Math;

// Binary search is on this monotone predicate or on existence within a
// ceiling. Individual price feasibility can change in both directions.
function firstTrue(low, high, holds) {
  if (low > high || !holds(high)) return null;
  while (low < high) {
    const mid = (low + high) / 2n;
    if (holds(mid)) high = mid;
    else low = mid + 1n;
  }
  return low;
}

export function terminalWidth(fees, floor) {
  const slope = SCALE - fees - BigInt(floor);
  return fees === 0n ? 1n : (SCALE + slope - 1n) / slope;
}

function terminals(model, low, high) {
  const key = low + ':' + high;
  if (model.menus.has(key)) return model.menus.get(key);
  const menu = [];
  if (low <= high) {
    const peak = model.sale.revenue(high);
    // Outside this window the positive slack slope offsets even the full
    // fee rounding swing. The ceiling revenue can replace any earlier one.
    let target = peak - model.width + 1n;
    if (target < 1n) target = 1n;
    while (target <= peak) {
      const price = firstTrue(low, high, price => model.sale.revenue(price) >= target);
      const revenue = model.sale.revenue(price);
      const fee = model.sale.postedFee(revenue);
      menu.push({ price, revenue, fee,
        score: (SCALE - BigInt(model.strongest)) * revenue - SCALE * fee });
      low = price + 1n;
      target = revenue + 1n;
    }
  }
  // Walk down from the ceiling. The best larger score determines dominance.
  const retained = [];
  for (let index = menu.length - 1; index >= 0; index--) {
    const entry = menu[index];
    if (retained.length === 0 || entry.score > retained.at(-1).score) retained.push(entry);
  }
  model.menus.set(key, retained);
  return retained;
}

export function admitCases(books) {
  let work = 0;
  for (const book of books) {
    book.full = book.lines.map(row => terminals(row, row.submitted, row.cap));
    let tail = 1;
    for (let index = book.lines.length - 1; index >= 0; index--) {
      work += (Number(book.lines[index].width) + 1) * tail;
      requireValid(work <= MAX_WORK);
      tail = min(MAX_WORK + 1, tail * Math.max(1, book.full[index].length));
    }
  }
}

function holds(scope, lines, chosen) {
  let revenue = 0n;
  let gross = 0n;
  let contribution = 0n;
  for (const index of scope.positions) {
    const model = lines[index];
    const row = chosen[index];
    revenue += row.revenue;
    gross += row.revenue - model.landed;
    contribution += row.revenue - model.landed - row.fee - model.variable;
  }
  return revenue > 0n && gross * SCALE >= revenue * BigInt(scope.floor.gross_bps) &&
    contribution * SCALE >= revenue * BigInt(scope.floor.contribution_bps);
}

export function scopeFeasible({ lines, full }, scope) {
  const chosen = [];
  function complete(offset) {
    if (offset === scope.positions.length) return holds(scope, lines, chosen);
    const index = scope.positions[offset];
    const model = lines[index];
    const check = row => {
      chosen[index] = row;
      return complete(offset + 1);
    };
    const rows = full[index];
    return rows.some(check) || ((rows[0]?.revenue ?? 0n) < model.width &&
      model.sale.revenue(model.submitted) === 0n && check({ revenue: 0n, fee: 0n }));
  }
  return complete(0);
}

function localExists(model, low, high, floor) {
  return terminals(model, low, high).some(row =>
    row.revenue * (SCALE - BigInt(floor.gross_bps)) >= model.landed * SCALE &&
    row.revenue * (SCALE - BigInt(floor.contribution_bps)) >= (model.landed + row.fee + model.variable) * SCALE);
}

export function proveLocals(model) {
  const { submitted, cap, line } = model;
  const minimum = low => {
    const exists = high => localExists(model, low, high, line.floor);
    const price = firstTrue(low, cap, exists);
    if (price !== null) {
      requireValid(!exists(price - 1n));
      // With a minimum ceiling, the witness must use the ceiling itself.
      requireValid(localExists(model, price, price, line.floor));
    }
    return price;
  };
  const absolute = minimum(1n);
  return [absolute, absolute === null || absolute >= submitted ? absolute : minimum(submitted)];
}

export function proveJoint(book) {
  const { lines, scopes, full } = book;
  if (full.some(menu => menu.length === 0)) return null;
  const fixed = [];
  const choices = Array(lines.length);
  // A scope can be checked as soon as its last member has been assigned.
  const closedAt = lines.map((_, index) => scopes.filter(scope => scope.positions.at(-1) === index));

  function complete(index, restricted, ceiling) {
    if (index === lines.length) return true;
    const model = lines[index];
    const menu = index === restricted ? terminals(model, model.submitted, ceiling)
      : index < fixed.length ? [fixed[index]] : full[index];
    for (const entry of menu) {
      choices[index] = entry;
      if (closedAt[index].every(scope => holds(scope, lines, choices)) && complete(index + 1, restricted, ceiling)) return true;
    }
    return false;
  }

  if (!complete(0, -1, 0n)) return null;
  for (const [position, model] of lines.entries()) {
    const feasible = ceiling => complete(0, position, ceiling);
    const selected = firstTrue(model.submitted, model.cap, feasible);
    requireValid(selected !== null && !feasible(selected - 1n));
    const revenue = model.sale.revenue(selected);
    fixed.push({ price: selected, revenue, fee: model.sale.postedFee(revenue) });
  }
  requireValid(complete(0, -1, 0n));
  return fixed.map(row => row.price);
}
