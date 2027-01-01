import {
  ACTION_FIELDS, ACTION_NUMBERS, DISPOSITIONS, LIMIT, RESOURCE_FIELDS, ROOT_FIELDS,
  ROOT_NUMBERS, SET_LIMITS, identifierForm,
} from './multi-agent-arbitrate-contract.mjs';

const encoder = new TextEncoder();
export const byteLength = text => encoder.encode(text).length;

export function exactObject(value, keys, allowExtra = false) {
  if (value === null || typeof value !== 'object' ||
      ![Object.prototype, null].includes(Object.getPrototypeOf(value))) return false;
  const slots = Object.getOwnPropertyDescriptors(value);
  return (allowExtra || Reflect.ownKeys(slots).length === keys.length) && keys.every(key =>
    Object.hasOwn(slots, key) && slots[key].enumerable && Object.hasOwn(slots[key], 'value'));
}

export function listWithin(values, min, max) {
  if (!Array.isArray(values) || values.length < min || values.length > max ||
      Reflect.ownKeys(values).length !== values.length + 1) return false;
  return Array.from({ length: values.length }, (_, index) => Object.getOwnPropertyDescriptor(values, index))
    .every(slot => slot?.enumerable && Object.hasOwn(slot, 'value'));
}

export function boundedInteger(value, min, max) {
  return Number.isSafeInteger(value) && !Object.is(value, -0) && value >= min && value <= max;
}

export const identifier = (value, size = 24) => typeof value === 'string' &&
  value.length <= size && identifierForm(value);

const validateNumbers = (data, limits) => Object.keys(limits).every(key => boundedInteger(data[key], 1, limits[key]));

export function validatedModel(document, { allowExtra = false } = {}) {
  if (!exactObject(document, ROOT_FIELDS, allowExtra) || !identifier(document.batch_id) ||
      !validateNumbers(document, ROOT_NUMBERS) || !listWithin(document.actions, 1, LIMIT.actions)) return null;
  const table = new Map();
  for (const original of document.actions) {
    if (!exactObject(original, ACTION_FIELDS, allowExtra) ||
        !identifier(original.action_id) || !identifier(original.agent_id) || table.has(original.action_id) ||
        !validateNumbers(original, ACTION_NUMBERS) ||
        !(typeof original.idempotent === 'boolean' && typeof original.compensable === 'boolean') ||
        !DISPOSITIONS.includes(original.disposition)) return null;
    const lists = Object.create(null);
    for (const [key, max] of Object.entries(SET_LIMITS)) {
      const source = original[key];
      const length = RESOURCE_FIELDS.includes(key) ? 32 : 24;
      if (!listWithin(source, 0, max) || !source.every(value => identifier(value, length)) ||
          new Set(source).size !== source.length) return null;
      lists[key] = [...source].sort();
    }
    table.set(original.action_id, { ...original, ...lists });
  }

  const owns = new Map();
  const actions = [...table.keys()].sort().map(id => table.get(id));
  for (const entry of actions) {
    const held = entry.held_locks;
    if (entry.disposition === 'deferrable' && held.length) return null;
    if (entry.disposition === 'preemptible' && !(held.length && entry.idempotent && entry.compensable)) return null;
    for (const key of held) {
      if (owns.has(key) || entry.locks.includes(key)) return null;
      owns.set(key, entry.action_id);
    }
    const links = entry.requires.concat(entry.excludes);
    if (links.some(target => target === entry.action_id || !table.has(target))) return null;
  }
  return { ...document, actions };
}

export function normalizeArbitration(document, canonicalize) {
  const model = validatedModel(document);
  if (!model) return null;
  const originalWire = canonicalize(document);
  if (byteLength(originalWire) > LIMIT.request) return null;
  return { originalWire, model };
}
