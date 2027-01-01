import { letters, limits, removable } from './doc-airlock-schema.mjs';
import { asciiLower, atoms, attributeRole, textOf } from './doc-airlock-read.mjs';

const scriptTag = /<\s*\/?\s*(?:script|iframe|frame|frameset|object|embed|applet|style|link)(?=[\s/>]|$)/g;
const graphical = /<\s*\/?\s*(?:svg|foreignobject|animate(?:motion|transform)?|feimage|image|use|set)(?=[\s/>]|$)/g;
const entity = /<!\s*(?:doctype|entity)\b/g;
const macro = /(?:<\s*(?:[a-z][\w.-]*:)?(?:macro|vbaproject|oleobject)(?=[\s/>]|$)|\b(?:vbaproject\.bin|autoopen|auto_open|document_open|workbook_open)\b|(?:^|[\r\n])[ \t]*(?:(?:private|public)[ \t]+)?(?:sub|function)[ \t]+(?:autoopen|auto_open|document_open|workbook_open)\b|\b(?:ddeauto|includetext|includepicture)[ \t]+["'])/g;
const embeddedData = /\bdata\s*:/g;
const uriHead = /(?:(\b(?:https?|ftps?|sftp|file|mailto|javascript|vbscript|blob|about|ssh|smb|tel|urn|ws|wss)\s*:)|(?:^|[^:\w])\/\/(?=[^\s/])|(\bwww\.)|\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[a-z]:\\|(?:^|[ \t])(?:\.\.?\/|~\/|\\\\|\/(?=[a-z0-9._-]+\/))(?=\S))/g;
function* uri(text) {
  if (!/[:.\\/]/.test(text)) return;
  const schemes = text.includes('://'), hosts = text.includes('.');
  const schemeEnds = Array(text.length), hostEnds = Array(text.length);
  if (schemes) for (const { 0: run, index } of text.matchAll(/[a-z0-9+.-]+/g)) {
    const end = index + run.length;
    if (text.startsWith('://', end)) schemeEnds.fill(end + 3, index, end);
  }
  if (hosts) {
    const tld = /[a-z]{2,63}\b/y;
    let first = 0, last = -2, suffix, end;
    for (const { 0: label, index } of text.matchAll(/[a-z0-9-]+/g)) {
      if (index === last + 1 && text[last] === '.' && text[last - 1] !== '-' && label[0] !== '-') {
        tld.lastIndex = index;
        if (tld.test(text)) {
          suffix = index;
          end = tld.lastIndex;
        }
      } else {
        if (end) hostEnds.fill(end, first, suffix);
        first = index;
        end = 0;
      }
      last = index + label.length;
    }
    if (end) hostEnds.fill(end, first, suffix);
  }
  const head = new RegExp(uriHead.source + (schemes ? '|(?=[a-z])' : '') + (hosts ? '|\\b(?=[a-z0-9])' : ''), 'g');
  for (let match; (match = head.exec(text));) {
    const { index } = match;
    if (!match[1]) {
      const scheme = /[a-z]/.test(text[index]) && schemeEnds[index];
      const host = !match[2] && /[a-z0-9]/.test(text[index]) && !/\w/.test(text.charAt(index - 1)) && hostEnds[index];
      head.lastIndex = scheme || host || head.lastIndex;
    }
    const end = head.lastIndex;
    if (end > index) yield { 0: text.slice(index, end), index };
    else head.lastIndex++;
  }
}
const roleLine = /(?:^|[\r\n])[ \t]*(?:system|developer|assistant|tool|user)[ \t]*:/g;
const override = /(?:^|[\r\n])[ \t]*(?:ignore|disregard|override)[ \t\r\n]+(?:all[ \t\r\n]+)?(?:previous|prior|above|system|developer)[ \t\r\n]+instructions?\b/g;
const roleTag = /<(\/?)(system|developer|assistant|tool|user)(?=[\s/>])[^<>\r\n]*>/g;
const controlToken = /<\|(?:system|developer|assistant|tool|user|im_start|im_end|endoftext|begin_of_text|end_of_text|start_header_id|end_header_id)\|>|\[(?:\/?inst|\/?instructions|\/?system)\]|<<\/?sys>>/g;
const boundary = /(?:^|[\r\n])[ \t]*(?:(begin)|end)[ _-]+instructions\b/g;
const dangling = /<\|(?:system|developer|assistant|tool|user|im_start|im_end|endoftext|begin_of_text|end_of_text|start_header_id|end_header_id)(?![a-z_])(?:\|(?!>)|(?!\|>))|<\/?(?:system|developer|assistant|tool|user)(?=$|[ \t\r\n])(?=[^>]*(?:$|\n))/g;
const binary = /(?:^|[ \t\r\n])(?:%pdf-\d|pk\x03\x04|d0cf11e0a1b11ae1)/g;
const styles = [
  [/\b(?:url\s*\(|@import\b)/g, 'uri'],
  [/\b(?:expression\s*\(|behavior\s*:|-moz-binding\s*:)/g, 'script'],
  [/\b(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?![.0-9]))/g, 'hidden'],
];
const unsafe = new RegExp("[^" + letters + " .,?!'()\\n-]|(?:^|\\n)(?![" + letters + "])| {2}| (?=\\n|$)");
const dotted = new RegExp(`(?<![${letters}-])[${letters}-]+(?:\\.[${letters}-]+)+`, 'g');
const horizontal = /[ \t\u00a0]+/g;

const equivalents = [
  'aΑαАа', 'bΒβВв', 'cϹϲСс', 'dԁ', 'eΕεЕе', 'fϜϝ', 'hΗНһ', 'iΙιІіӀӏ', 'jЈј', 'kΚκКк',
  'lⅼ', 'mΜМм', 'nΝ', 'oΟοОо', 'pΡρРр', 'sЅѕ', 'tΤτТт', 'uυ', 'vѴѵ', 'xΧχХх', 'yΥуү',
];
const lookalikes = Object.fromEntries(equivalents.flatMap(([ascii, ...like]) => like.map(char => [char, ascii])));
const scalarRules = [
  ['bidi', /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/u],
  ['invisible', /[\u00ad\u034f\u180b-\u180d\u180f\u200b-\u200d\u2060\ufeff\ufe00-\ufe0f\u{e0000}-\u{e007f}\u{e0100}-\u{e01ef}]/u],
  ['control', /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/u],
  ['unsupported', /[\ue000-\uf8ff\u{f0000}-\u{10fffd}\ufdd0-\ufdef]/u],
];
const scalarCode = value => scalarRules.find(([, match]) => match.test(value))?.[0] ??
  ((value.codePointAt(0) & 65535) >= 65534 ? 'unsupported' : undefined);
const globalRules = [
  [entity, 'entity'], [scriptTag, 'script'], [macro, 'macro'], [roleLine, 'prompt_control'],
  [override, 'prompt_control'], [roleTag, 'prompt_control'], [controlToken, 'prompt_control'], [boundary, 'prompt_control'],
  [dangling, 'delimiter'], [binary, 'polyglot'],
];
const unitRules = globalRules.concat([[embeddedData, 'data_uri'], [uri, 'uri'], [graphical, 'polyglot']]);

function compatible(view) {
  return view.map(part => {
    const point = part.value.codePointAt(0);
    if (point === 12288) return { ...part, value: ' ' };
    if (point >= 65281 && point <= 65374) return { ...part, value: String.fromCodePoint(point - 65248) };
    return part;
  });
}

function applyPatterns(view, patterns, note, lookalike = false, controls) {
  const text = asciiLower(view.map(({ value }) => (lookalike && lookalikes[value]) || value).join(''));
  let owners;
  for (const [regex, code] of controls ? patterns.concat(paired) : patterns) {
    for (const found of regex === uri ? uri(text) : text.matchAll(regex)) {
      owners ??= view.flatMap(({ value }, i) => Array(value.length).fill(i));
      const first = owners[found.index], last = owners[found.index + found[0].length - 1];
      if (!lookalike || view.slice(first, last + 1).some(({ value }) => lookalikes[value])) {
        const { start } = view[first], { end } = view[last];
        if (code) note(lookalike ? 'confusable' : code, start, end);
        else {
          const spans = controls.get(regex);
          if (start > (spans.get(end)?.start ?? -1)) spans.set(end, { start, end, marker: found });
        }
      }
    }
  }
}

function percentLayer(view, structural, note, pass) {
  const result = [];
  let changed = false;
  const triplet = at => textOf(view.slice(at, at + 3));
  const hex = /^%[\da-f]{2}$/i;
  for (let i = 0; i < view.length;) {
    if (view[i].value !== '%') {
      result.push(view[i++]);
      continue;
    }
    const first = triplet(i);
    if (!hex.test(first)) {
      if (structural && pass === 0) note('delimiter', view[i].start, view[i].end);
      result.push(view[i++]);
      continue;
    }
    const lead = parseInt(first.slice(1), 16);
    const width = lead < 128 ? 1 : lead < 224 ? 2 : lead < 240 ? 3 : 4;
    let end = i + 3;
    while (end < i + width * 3 && hex.test(triplet(end))) end += 3;
    const encoded = view.slice(i, end);
    try {
      const value = decodeURIComponent(textOf(encoded));
      result.push({ value, start: view[i].start, end: view[end - 1].end });
      changed = true;
    } catch {
      if (structural) note('delimiter', view[i].start, view[end - 1].end);
      result.push(...encoded);
    }
    i = end;
  }
  return changed ? result : null;
}

function cleaned(view) {
  return view.filter(({ value }) => !['control', 'invisible', 'bidi'].includes(scalarCode(value)));
}

function inspect(view, patterns, note, { decode, structural, controls, cell } = {}) {
  const forms = [view];
  let encoded = cleaned(compatible(view));
  if (decode) {
    for (let pass = 0; pass < limits.passes; pass++) {
      const next = percentLayer(encoded, structural, note, pass);
      if (!next) break;
      forms.push(next);
      encoded = next;
    }
    if (forms.length === limits.passes + 1) {
      applyPatterns(encoded, [[/%(?:25|2[0-9a-f]|3[ac-e]|40|5[b-d]|7[b-d])/g, 'unsupported']], note);
    }
  }
  for (const original of forms) {
    const mapped = compatible(original);
    const clean = cleaned(mapped);
    if (cell) {
      const head = clean.find(part => !/[ \t\r\n\u00a0]/.test(part.value));
      if (head && /^[=+\-@]$/.test(head.value)) note('csv_formula', head.start, head.end);
    }
    for (const form of [original, mapped, clean]) applyPatterns(form, patterns, note, false, controls);
    for (const part of original) {
      const code = scalarCode(part.value);
      if (code) note(code, part.start, part.end);
    }
    applyPatterns(clean, patterns, note, true, controls);
  }
}

const paired = [
  /\[(?:(inst)|\/inst)\]/g, /<<(?:(sys)|\/sys)>>/g, /\[(?:(instructions)|\/instructions)\]/g,
  /\[(?:(system)|\/system)\]/g, /<\|(?:(im_start)|im_end)\|>/g, /<\|(?:(start_header_id)|end_header_id)\|>/g,
  /<\|(?:(begin_of_text)|end_of_text)\|>/g, boundary, roleTag,
].map(pattern => [pattern]);

function controlBalance(controls, note) {
  for (const [pattern, spans] of controls) {
    const opened = [];
    for (const { start, end, marker: [, flag, role] } of [...spans.values()].sort((a, b) => a.start - b.start)) {
      if (pattern === roleTag ? !flag : flag) {
        if (pattern !== roleTag && opened.length) note('delimiter', start, end);
        else opened.push({ start, end, role });
      } else if (!opened.length || (role && opened.at(-1).role !== role)) note('delimiter', start, end);
      else opened.pop();
    }
    for (const { start, end } of opened) note('delimiter', start, end);
  }
}

export function inspectDocument(source, format, units, note) {
  const markup = ['html', 'svg', 'xml'].includes(format);
  const patterns = markup ? globalRules.filter(([regex]) => regex !== scriptTag && regex !== entity)
    : globalRules.concat([[graphical, 'polyglot']]);
  const controls = new Map(paired.map(([pattern]) => [pattern, new Map()]));
  const view = atoms(source, 0, source.length);
  inspect(view, patterns, note, { controls });
  if (markup) applyPatterns(cleaned(compatible(view)), [scriptTag, graphical, entity,
    /<\s*\/?\s*(?:html|body|p|div|span|a|img|br)(?=[\s/>]|$)/g, /\bon[a-z0-9_]+\s*=/g,
  ].map(regex => [regex, 'confusable']), note, true);

  let content = false;
  const roles = [];
  for (let i = 0; i < units.length; i++) {
    const unit = units[i];
    if (unit.attrs) {
      for (const attr of unit.attrs) {
        const role = attributeRole(attr);
        if (role === 'namespace') continue;
        if (role === 'event') note('event_handler', attr.start, attr.keyEnd);
        if (role === 'destination' || (role === 'style' && /\b(?:url\s*\(|@import\b)/i.test(textOf(attr.view)))) {
          note('uri', attr.start, attr.end);
        }
        inspect(attr.view, role === 'style' ? unitRules.concat(styles) : unitRules,
          note, { decode: true, structural: ['style', 'destination'].includes(role), controls });
      }
      continue;
    }
    if (unit.kind === 'syntax') continue;
    const { kind, view, start, end } = unit;
    const destination = kind === 'destination';
    if (destination) note('uri', start, end);
    inspect(view, unitRules, (code, from, to) => {
      note(code, from, to);
      if (kind === 'key' && removable.includes(code)) note('unsupported', from, to);
    }, { decode: true, structural: destination, controls, cell: kind === 'cell' });
    if (kind === 'key') {
      const key = asciiLower(textOf(view));
      const next = units[i + 1];
      if (key === 'content') content = true;
      if (key === 'role' && next?.kind === 'value' && /^(?:system|developer|assistant|tool|user)$/i.test(textOf(next.view))) {
        roles.push(unit);
      }
    }
  }
  if (content) for (const role of roles) note('prompt_control', role.start, role.end);
  controlBalance(controls, note);
}

export function normalizeProjection(text) {
  return text.split(/\r\n|[\r\n]/).map(line => line.replace(horizontal, ' ').replace(/^ | $/g, ''))
    .filter(Boolean).join('\n');
}

export const legalProjection = text => !unsafe.test(text) &&
  [...text.matchAll(dotted)].every(([word]) => /^-?\d+\.\d+$/.test(word));

export function reconstructedTextHolds(text) {
  if (!legalProjection(text) || 2 * text.split('\n').length - 1 > limits.ledger) return false;
  let safe = true;
  inspect(atoms(text, 0, text.length), unitRules, () => { safe = false; }, { decode: true });
  return safe && ![...asciiLower(text.replace(/[ \n]+/g, ' ')).matchAll(override)].length;
}
