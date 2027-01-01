import { CATEGORIES, FORMATS, HEX_PATTERN, ID_PATTERN, LIMIT, PROFILES, ROLES, VAULT_SCHEMA } from './airlock-contract.mjs';

const integer = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const string = maxLength => ({ type: 'string', maxLength });
const array = (items, maxItems, minItems = 0) => ({ type: 'array', items, minItems, maxItems });
const record = (properties, required = Object.keys(properties)) =>
  ({ type: 'object', properties, required, additionalProperties: false });

const exactInteger = integer(Number.MIN_SAFE_INTEGER, Number.MAX_SAFE_INTEGER);
const jsonDeep = { anyOf: [
  string(LIMIT.artifact), exactInteger, { type: ['boolean', 'null'] },
  { type: 'object', maxProperties: LIMIT.properties },
  { type: 'array', maxItems: LIMIT.array },
] };
const jsonNode = d => {
  if (d === 0) return jsonDeep;
  const child = jsonNode(d - 1);
  return { anyOf: [
    string(LIMIT.artifact), exactInteger, { type: ['boolean', 'null'] },
    { type: 'object', maxProperties: LIMIT.properties, additionalProperties: child },
    array(child, LIMIT.array),
  ] };
};
const jsonObject = { type: 'object', maxProperties: LIMIT.properties, additionalProperties: jsonNode(4) };
const jsonArray = array(jsonNode(4), LIMIT.array);
const jsonContainer = { oneOf: [jsonObject, jsonArray] };
const jsonValue = { oneOf: [jsonObject, jsonArray, string(LIMIT.artifact)] };
const identifier = { ...string(128), pattern: ID_PATTERN };
const hex = { ...string(64), pattern: HEX_PATTERN };
const call = record({
  id: identifier, type: { const: 'function' },
  function: record({ name: identifier, arguments: { oneOf: [jsonObject, string(LIMIT.payload)] } }),
});
const toolCalls = array(call, LIMIT.callsEach);
const chat = array({ oneOf: [
  record({ role: { enum: ROLES }, content: string(LIMIT.payload), tool_calls: toolCalls, tool_name: identifier },
    ['role', 'content']),
  record({ role: { const: 'assistant' }, content: { type: 'null' },
    tool_calls: { ...toolCalls, minItems: 1 }, tool_name: identifier }, ['role', 'content', 'tool_calls']),
] }, LIMIT.messages);
const payloads = {
  plain_text: string(LIMIT.payload), json_document: { ...jsonContainer, description: 'Nested values use safe integers and are limited to depth 12.' }, chat_messages: chat,
  csv_table: { ...string(LIMIT.payload), description: 'Header and rows with consistent CRLF or LF separators.' },
  sql_statement: { ...string(LIMIT.payload), description: 'One supported statement with literals or equality predicates.' },
};
const requestFields = ['format', 'payload', 'policy_profile', 'consent_to_remote'];
const literal = { anyOf: [
  { ...string(96), minLength: 3 },
  { ...string(2), minLength: 2, pattern: String.raw`[^\u0000-\u007F]` },
  { ...string(1), minLength: 1, pattern: String.raw`[^\u0000-\u07FF]` },
] };
const sample = { format: 'plain_text', payload: 'Meeting starts at noon.', policy_profile: 'gdpr_eu', consent_to_remote: true };
const caughtSample = {
  ...sample, payload: 'Contact pat@example.invalid. Card: 4111 1111 1111 1111',
  include_vault: true, vault_key_hex: '7'.repeat(64),
};
export const documentSchema = {
  type: 'object', examples: [sample, caughtSample],
  oneOf: FORMATS.map(format => record({
    format: { const: format }, payload: payloads[format], policy_profile: { enum: PROFILES },
    consent_to_remote: { const: true }, include_vault: { type: 'boolean', default: false },
    vault_key_hex: hex,
    custom_literals: { ...array(literal, 8, 1), uniqueItems: true },
  }, requestFields)),
};

export const outputSchema = { ...jsonValue,
  description: 'Sanitized payload in the submitted format.' };
export const vaultSchema = record({
  schema: { const: VAULT_SCHEMA }, doc_sha256: hex, airlock_output_sha256: hex,
  policy_profile: { enum: PROFILES }, format: { enum: FORMATS },
  entries: array(record({
    index: integer(0, LIMIT.spans - 1), category: { enum: CATEGORIES },
    token: { type: 'string', pattern: '^\\[\\[AIRLOCK:[A-Z_0-9]+:[0-9a-f]{32}\\]\\](?![\\s\\S])' },
    value: { ...string(LIMIT.payload), minLength: 1 },
  }), LIMIT.spans, 1),
});

const flag = (name, type, description) => Object.freeze({ name: '--' + name, type, description });
export const airlockFlags = Object.freeze([
  flag('offline', 'boolean', 'Local processing.'),
  flag('rehydrate', 'boolean', 'Restore tokens offline.'),
  flag('submit-raw', 'boolean', 'Submit raw payload with explicit consent.'),
  flag('out', 'string', 'Output file.'),
  flag('vault', 'string', 'Restoration vault.'),
  flag('expected-vault-sha256', 'string', 'Trusted vault digest.'),
  flag('vault-out', 'string', 'Vault output.'),
  flag('receipt-out', 'string', 'Receipt output.'),
]);
