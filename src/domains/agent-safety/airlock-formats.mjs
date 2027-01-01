import {
  BOUNDS, ID_PATTERN, INVALID, LIMIT, ROLES, closed, patchText, plain, requireAirlock, unicode,
} from './airlock-contract.mjs';
import { embeddedStringEdits, jsonBudget, parseAirlockJson, walkJson } from './airlock-json.mjs';
import { normalizedLabel } from './airlock-normalize.mjs';
import { quoted, sourceEdits, walkSql } from './airlock-sql.mjs';

const identifier = new RegExp(ID_PATTERN);

function walkChat(input, visit, bounds, argumentBytes) {
  const code = 'invalid_airlock_chat';
  const budget = jsonBudget(bounds);
  requireAirlock(Array.isArray(input), code);
  requireAirlock(input.length <= LIMIT.messages, bounds);
  budget.take(0);
  let calls = 0;
  function structural(value) {
    requireAirlock(typeof value === 'string', code);
    visit(value, '', 'structural');
    requireAirlock(identifier.test(value), code);
  }
  return Array.from(input, message => {
    requireAirlock(closed(message, ['role', 'content'], ['tool_calls', 'tool_name']) && ROLES.includes(message.role), code);
    budget.take(1);
    for (const key of Object.keys(message)) budget.take(2);
    budget.take(2);
    budget.take(2);
    const hasCalls = Object.hasOwn(message, 'tool_calls');
    requireAirlock(!hasCalls || Array.isArray(message.tool_calls), code);
    requireAirlock(unicode(message.content) || (message.content === null && message.role === 'assistant' &&
      hasCalls && message.tool_calls.length > 0), code);
    const content = message.content === null ? null : patchText(message.content, visit(message.content, ''));
    const result = { role: message.role, content };
    if (Object.hasOwn(message, 'tool_name')) {
      budget.take(2);
      structural(message.tool_name);
      result.tool_name = message.tool_name;
    }
    if (hasCalls) {
      budget.take(2);
      calls += message.tool_calls.length;
      requireAirlock(calls <= LIMIT.calls && message.tool_calls.length <= LIMIT.callsEach, bounds);
      result.tool_calls = Array.from(message.tool_calls, call => {
        requireAirlock(closed(call, ['id', 'type', 'function']) && call.type === 'function' &&
          closed(call.function, ['name', 'arguments']), code);
        budget.take(3);
        for (let j = 0; j < 6; j++) budget.take(4);
        for (let j = 0; j < 3; j++) budget.take(5);
        structural(call.id);
        structural(call.function.name);
        const args = call.function.arguments;
        let rendered;
        if (typeof args === 'string') {
          budget.take(5);
          const root = parseAirlockJson(args, { budget, depth: 6, maxBytes: argumentBytes, bounds });
          requireAirlock(root.members !== undefined, 'invalid_airlock_json');
          const patches = [];
          function visitNode(node, context = '') {
            if (node.members) {
              for (const key of [...node.members.keys()].sort()) {
                visit(key, '', 'structural');
                visitNode(node.members.get(key), normalizedLabel(key));
              }
            } else if (node.items) {
              for (const child of node.items) visitNode(child, context);
            } else if (typeof node.value === 'string') {
              patches.push(...embeddedStringEdits(args, node, visit(node.value, context)));
            } else if (typeof node.value === 'number') visit(String(node.value), context, 'numeric');
          }
          visitNode(root);
          patches.sort((a, b) => a.start - b.start);
          rendered = patchText(args, patches);
        } else {
          requireAirlock(plain(args), code);
          rendered = walkJson(args, visit, budget, 5);
        }
        return { id: call.id, type: call.type, function: { name: call.function.name, arguments: rendered } };
      });
    }
    return result;
  });
}

function walkCsv(source, visit, bounds) {
  const code = 'invalid_airlock_csv';
  let i = 0;
  let rows = 0;
  let cells = 0;
  let separator;
  const headers = [];
  const patches = [];
  do {
    requireAirlock(++rows <= LIMIT.rows, bounds);
    let column = 0;
    do {
      requireAirlock(++cells <= LIMIT.cells && column < LIMIT.columns, bounds);
      const start = i;
      const quote = source[i] === '"' ? '"' : null;
      let segment;
      if (quote) {
        segment = quoted(source, i, quote, code);
        i = segment.next;
      } else {
        while (i < source.length && !/[,\r\n"]/.test(source[i])) i++;
        segment = { start, end: i, text: source.slice(start, i) };
      }
      requireAirlock(i === source.length || /[,\r\n]/.test(source[i]), code);
      if (rows === 1) {
        visit(segment.text, '', 'structural');
        const header = normalizedLabel(segment.text.trim());
        requireAirlock(header.length > 0 && !headers.includes(header), code);
        headers.push(header);
      } else {
        requireAirlock(column < headers.length, code);
        const edits = visit(segment.text, headers[column]);
        if (!quote && edits.some(edit => /[,\r\n"]/.test(edit.value))) {
          const rendered = patchText(segment.text, edits);
          patches.push({ start, end: i, value: '"' + rendered.replaceAll('"', '""') + '"' });
        } else patches.push(...sourceEdits(segment, edits, quote));
      }
      column++;
      if (source[i] !== ',') break;
      i++;
    } while (true);
    requireAirlock(column === headers.length, code);
    if (i === source.length) break;
    const next = source[i] === '\r' ? '\r\n' : '\n';
    requireAirlock(source.startsWith(next, i) && (!separator || separator === next), code);
    separator = next;
    i += next.length;
  } while (i < source.length);
  return patchText(source, patches);
}

export function walkFormat(format, payload, visit, bounds = BOUNDS, argumentBytes = LIMIT.artifact) {
  if (format === 'json_document') {
    requireAirlock(plain(payload) || Array.isArray(payload), INVALID);
    return walkJson(payload, visit, jsonBudget(bounds));
  }
  if (format === 'chat_messages') return walkChat(payload, visit, bounds, argumentBytes);
  requireAirlock(unicode(payload), INVALID);
  if (format === 'csv_table') return walkCsv(payload, visit, bounds);
  if (format === 'sql_statement') return walkSql(payload, visit, bounds);
  requireAirlock(format === 'plain_text', INVALID);
  return patchText(payload, visit(payload, ''));
}

const dob = new Set(['dob', 'birthdate', 'dateofbirth', 'patientbirthdate']);
const mrn = new Set(['mrn', 'medicalrecordnumber', 'patientid', 'medicalrecordid']);
const cvv = new Set(['cvv', 'cvv2', 'cvc', 'cvc2', 'cardsecuritycode']);
const secret = new Set(['apikey', 'accesstoken', 'refreshtoken', 'authtoken', 'clientsecret', 'secret', 'password',
  'passwd', 'authorization', 'privatekey', 'credential', 'credentials', 'secretaccesskey', 'sessiontoken', 'apitoken', 'bearertoken', 'accesskey', 'passphrase']);
const ssnLabel = new Set(['ssn', 'socialsecuritynumber']);

export function ssn(digits) {
  const area = Number(digits.slice(0, 3));
  return area > 0 && area !== 666 && area < 900 && digits.slice(3, 5) !== '00' && digits.slice(5) !== '0000';
}

function birthDate(text) {
  const standard = /^([0-9]{4})-?([0-9]{2})-?([0-9]{2})$/.exec(text);
  const regional = /^([0-9]{2})\/([0-9]{2})\/([0-9]{4})$/.exec(text);
  if ((!standard || ![8, 10].includes(text.length)) && !regional) return false;
  const [year, month, day] = (regional ? [regional[3], regional[2], regional[1]] : standard.slice(1)).map(Number);
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  return year > 0 && month > 0 && month <= 12 && day > 0 &&
    day <= [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
}

const record = /^[!-~]{1,64}$/;

export const taggedLabel = name => dob.has(name) || mrn.has(name) || cvv.has(name) || ssnLabel.has(name) || secret.has(name);
export const secretLabel = name => secret.has(name);
export const medicalLabel = name => mrn.has(name);
export function tagged(name, text, start, end, add) {
  if (start >= end) return;
  if (secret.has(name)) return add('provider_secret', start, end);
  if (end - start > 64) return;
  const value = text.slice(start, end);
  if (cvv.has(name) && /^[0-9]{3,4}$/.test(value)) add('cvv', start, end);
  else if ((dob.has(name) && birthDate(value)) || (mrn.has(name) && record.test(value))) add('dob_tagged', start, end);
  else if (ssnLabel.has(name) && /^[0-9]{9}$/.test(value) && ssn(value)) add('us_ssn', start, end);
}

export function stripRanges(source, start, end, removed) {
  return patchText(source.slice(start, end), removed.map(range => ({ start: range.start - start, end: range.end - start, value: '' })));
}
