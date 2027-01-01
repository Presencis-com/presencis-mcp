import { LIMIT, BOUNDS, label, requireAirlock, size, unicode } from './airlock-contract.mjs';

const covert = /[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/u;
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const pair = /^[0-9a-f]{2}$/i;
const hexish = /^[0-9a-z]$/i;
const marker = /\[\[AIRLOCK(?::([A-Z][A-Z0-9_]*):([0-9a-f]{32})|_MASK:([A-Z][A-Z0-9_]*))\]\]/y;
const markerWord = String.raw`a\s*i\s*r\s*l\s*o\s*c\s*k`;
const reserved = new RegExp(
  String.raw`\[\s*(?:\[\s*${markerWord}|${markerWord}(?=[\s_:[\]]|$))|\bairlock\s*(?:_?\s*mask\b|:)`, 'giu',
);

export function normalize(source, { bounds = BOUNDS, encoding = 'ambiguous_airlock_encoding' } = {}) {
  const removed = new Map();
  function strip(parts, starts, ends, char, start, end) {
    if (covert.test(char)) {
      requireAirlock(removed.has(start) || removed.size < LIMIT.covert, bounds);
      const prior = removed.get(start);
      requireAirlock(!prior || prior.end === end, encoding);
      removed.set(start, { start, end, value: '' });
    } else {
      parts.push(char);
      for (let j = 0; j < char.length; j++) {
        starts.push(start);
        ends.push(end);
      }
    }
  }
  const parts = [], starts = [], ends = [];
  let at = 0;
  for (const char of source) {
    strip(parts, starts, ends, char, at, at + char.length);
    at += char.length;
  }
  const views = [{ text: parts.join(''), starts, ends }];
  for (let pass = 0; pass < 2; pass++) {
    const previous = views.at(-1);
    const { text } = previous;
    if (!text.includes('%')) break;
    const next = [], first = [], last = [];
    let changed = false;
    for (let i = 0; i < text.length;) {
      const start = i;
      let char = String.fromCodePoint(text.codePointAt(i));
      if (char === '%' && pair.test(text.slice(i + 1, i + 3))) {
        changed = true;
        const lead = Number.parseInt(text.slice(i + 1, i + 3), 16);
        const length = lead < 128 ? 1 : lead < 224 ? 2 : lead < 240 ? 3 : 4;
        const bytes = new Uint8Array(length);
        for (let j = 0; j < length; j++, i += 3) {
          const digits = text.slice(i + 1, i + 3);
          requireAirlock(text[i] === '%' && pair.test(digits), encoding);
          bytes[j] = Number.parseInt(digits, 16);
        }
        try { char = decoder.decode(bytes); } catch { requireAirlock(false, encoding); }
        requireAirlock([...char].length === 1, encoding);
      } else {
        requireAirlock(char !== '%' || !hexish.test(text[i + 1] ?? ''), encoding);
        i += char.length;
      }
      strip(next, first, last, char, previous.starts[start], previous.ends[i - 1]);
    }
    if (!changed) break;
    views.push({ text: next.join(''), starts: first, ends: last });
  }
  requireAirlock(!/%[0-9a-z]/i.test(views.at(-1).text), encoding);
  const ranges = [];
  for (let i = 0; i < source.length; i++) {
    const range = removed.get(i);
    if (!range) continue;
    requireAirlock(!ranges.length || ranges.at(-1).end <= i, encoding);
    ranges.push(range);
  }
  return { views, removed: ranges };
}

export const normalizedLabel = text => label(
  text.includes('%') ? normalize(text).views.at(-1).text : text,
);

export function hasReserved(text) {
  reserved.lastIndex = 0;
  return reserved.test(text);
}

export function markerSequence(text, limit = LIMIT.spans) {
  const hits = [];
  reserved.lastIndex = 0;
  for (let prefix; (prefix = reserved.exec(text));) {
    marker.lastIndex = prefix.index;
    const parsed = marker.exec(text);
    requireAirlock(parsed, 'malformed_airlock_token');
    let left = prefix.index, right = marker.lastIndex;
    while (text[left - 1] === '[' && text[right] === ']') {
      left--;
      right++;
    }
    requireAirlock(text[left - 1] !== '[' && text[right] !== ']', 'malformed_airlock_token');
    requireAirlock(hits.length < limit, 'airlock_restore_bounds_exceeded');
    hits.push({
      start: prefix.index, end: marker.lastIndex, token: parsed[0],
      category: (parsed[1] ?? parsed[3]).toLowerCase(), id: parsed[2],
    });
    reserved.lastIndex = marker.lastIndex;
  }
  return hits;
}

export function checkedMarkers(text) {
  const normalized = normalize(text, { bounds: 'airlock_restore_bounds_exceeded', encoding: 'covert_airlock_output' });
  requireAirlock(normalized.removed.length === 0, 'covert_airlock_output');
  const hits = markerSequence(text);
  for (const view of normalized.views.slice(1)) {
    for (const hit of markerSequence(view.text)) {
      requireAirlock(text.slice(view.starts[hit.start], view.ends[hit.end - 1]) === hit.token, 'malformed_airlock_token');
    }
  }
  return hits;
}

export function customLiterals(literals) {
  requireAirlock(Array.isArray(literals) && literals.length > 0 && literals.length <= 8);
  const seen = new Set();
  const patterns = new Set();
  let bytes = 0;
  for (const text of literals) {
    requireAirlock(unicode(text) && text.length <= 96);
    const length = size(text);
    requireAirlock(length >= 3 && length <= 96 && !seen.has(text));
    requireAirlock((bytes += length) <= LIMIT.custom, BOUNDS);
    seen.add(text);
    const { views } = normalize(text);
    requireAirlock(!views.some(v => hasReserved(v.text)), 'reserved_airlock_marker');
    const value = views.at(-1).text;
    requireAirlock(value);
    patterns.add(value);
  }
  return patterns;
}
