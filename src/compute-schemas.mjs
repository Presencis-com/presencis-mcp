import { DOMAIN_WRITES } from './domains/index.mjs';

// The request contract of each commerce and agent API, as JSON Schema 2020-12. An MCP client reads it as the schema of the
// document member of the tool, so it can build a valid request without a trial call.
//
// These are the contracts that https://api.presencis.dev/v1/openapi.json publishes, member by member and with the same names,
// limits and descriptions. The package tests compare the two, so a change of one without the other fails.

// Shared
const MAX_IDENTIFIER_CHARS = 128;
const IDENTIFIER_PATTERN = '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$';
const BPS_SCALE = 10_000;
const SHA256_PATTERN = '^[a-f0-9]{64}$';
const NO_CONTROL_PATTERN = '^[^\\u0000-\\u001f\\u007f]+$';
const MAX_INSTANT_CHARS = 24;
const INSTANT_PATTERN = '^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\\.[0-9]{1,3})?Z$';

// Commerce margin
const SUPPORTED_CURRENCIES = [
  'AED', 'AUD', 'BHD', 'BRL', 'CAD', 'CHF', 'CLP', 'CZK', 'DKK', 'EUR', 'GBP', 'HKD', 'HUF', 'ILS', 'INR', 'ISK', 'JPY',
  'KRW', 'KWD', 'MXN', 'MYR', 'NOK', 'NZD', 'OMR', 'PLN', 'RON', 'SAR', 'SEK', 'SGD', 'TRY', 'USD', 'VND', 'ZAR',
];
const TAX_MODES = ['vat_inclusive', 'tax_exclusive'];
const MAX_LINE_QUANTITY = 1_000_000;
const MAX_ORDER_TOTAL_MINOR = 900_000_000_000;
const MAX_VAT_RATE_BPS = 5_000;
const MAX_BUNDLE_COMPONENTS = 12;
const MAX_ORDER_LINES = 50;
const MAX_DISCOUNT_BPS = 10_000;
const MAX_TENDER_MINOR = 2_000_000_000_000;
const PROMO_DEPENDENCIES = {
  free_shipping_threshold_minor: ['shipping_cost_minor', 'shipping_fee_charged_minor'],
  shipping_fee_charged_minor: ['shipping_cost_minor'],
};

// Decimal migration
const MAX_MIGRATION_SCALE = 8;
const MIGRATION_ROUNDING_MODES = ['half_up', 'half_even', 'truncate'];
const MIGRATION_OPERATIONS = ['add', 'sub', 'mul', 'div', 'rate_bps', 'tax_extract'];
const OPERAND_PATTERN = '^-?(?:0|[1-9][0-9]{0,17})(?:\\.[0-9]{1,12})?$';
const OUTPUT_PATTERN = '^-?(?:0|[1-9][0-9]{0,39})(?:\\.[0-9]{1,20})?$';
const ZERO_OPERAND_PATTERN = '^-?0(?:\\.0+)?$';
const SIGNED_OPERAND_PATTERN = '^-';
const MAX_MIGRATION_RECORDS = 200;

// Agent shield
const MAX_BINARY_CHARS = 256;
const BINARY_PATTERN = '^/?[A-Za-z0-9_+.-]+(?:/[A-Za-z0-9_+.-]+)*$';
const MAX_ALLOWLIST_ENTRIES = 64;
const MAX_ROOT_CHARS = 512;
const WORKSPACE_ROOT_PATTERN = '^(?:/(?!\\.{1,2}(?:/|$))[^/\\\\\\u0000-\\u001f\\u007f]+)+$';
const MAX_EGRESS_HOST_CHARS = 253;
const EGRESS_HOST_PATTERN = '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$';
const MAX_SHIELD_ACTIONS = 64;
const MAX_ARG_CHARS = 4_096;
const MAX_ARGV = 64;
const MAX_URL_CHARS = 2_048;
const MAX_PAYLOAD_CHARS = 65_536;
const MAX_ENV_ENTRIES = 64;
const ENV_NAME_PATTERN = '^[A-Za-z_][A-Za-z0-9_]{0,127}$';
const MAX_ENV_VALUE_CHARS = 4_096;
const MAX_STEP_DEPENDENCIES = 16;

// Causal undo
const MAX_UNDO_ACTIONS = 200;
const MAX_RESOURCE_CHARS = 512;
const RESOURCE_PATTERN = '^(?!/{2})(?!(?:[^#]*/)?\\.{1,2}(?:[/#]|$))(?![^#]*[^:/#]/{2})(?![^#]*/{3})(?![^#]*/(?:#|$))[^#\\u0000-\\u001f\\u007f]+(?:#[A-Za-z0-9_$-]+(?:\\.[A-Za-z0-9_$-]+)*)?$';
const REVERSIBILITIES = ['reversible', 'compensatable', 'irreversible'];
const MAX_ACTION_DEPENDENCIES = 32;
const MAX_DERIVED_OUTPUTS = 16;

// Decision arbiter
const MAX_SEALED_TEXT_CHARS = 65_536;
const MAX_SEALED_SPANS = 128;
const MAX_SEALED_DOCUMENTS = 16;
const MAX_QUOTE_CHARS = 8_192;
const MAX_ARBITER_CITATIONS = 128;
const MAX_SCORE_BPS = 10_000;
const MAX_CRITIQUES = 128;
const MAX_TASK_DECISIONS = 8;
const MAX_BLOCKED_TASKS = 64;

// Token diet
const ESCALATION_TARGETS = ['local', 'sovereign', 'external_frontier'];
const MAX_DIET_PATH_CHARS = 512;
const SEGMENT = '(?!\\.{1,2}(?:/|$))[^/\\\\\\u0000-\\u001f\\u007f]+';
const FORWARD_PREFIX_PATTERN = `^/?${SEGMENT}(?:/${SEGMENT})*/?$`;
const MAX_FORWARD_PREFIXES = 32;
const MAX_CONTEXT_BYTES = 1_000_000_000_000;
const MAX_AGE_TURNS = 100_000;
const DEFAULT_STALE_THRESHOLD = 10;
const MAX_ITEM_BYTES = 1_000_000_000;
const MAX_DIET_TOOLS = 128;
const MESSAGE_ROLES = ['system', 'user', 'assistant', 'tool'];
const MAX_DIET_MESSAGES = 512;
const SENSITIVITIES = ['public', 'internal', 'confidential', 'restricted'];
const MAX_DIET_ATTACHMENTS = 128;

// Licence verification
const PUBLIC_KEY_PATTERN = '^[a-f0-9]{64}$';
const MAX_LICENCE_TEXT_CHARS = 160;
const MAX_LICENCE_FEATURES = 64;
const LICENCE_SIGNATURE_PATTERN = '^[a-f0-9]{128}$';

// Policy replay
const MAX_REPLAY_EVENTS = 250;
const MAX_RULE_PRIORITY = 1_000_000;
const POLICY_EFFECTS = ['allow', 'deny'];
const ATTRIBUTE_NAME_PATTERN = '^[A-Za-z_][A-Za-z0-9_.-]{0,127}$';
const EQUALITY_OPERATORS = ['eq', 'neq'];
const MAX_ATTRIBUTE_CHARS = 1_024;
const ORDER_OPERATORS = ['gt', 'gte', 'lt', 'lte'];
const MAX_MEMBERSHIP_VALUES = 64;
const MAX_RULE_CONDITIONS = 16;
const MAX_POLICY_RULES = 64;
const MAX_EVENT_ATTRIBUTES = 64;

const record = (properties, required = Object.keys(properties)) => ({
  type: 'object', properties, required, additionalProperties: false,
});
const identifierText = { type: 'string', minLength: 1, maxLength: MAX_IDENTIFIER_CHARS, pattern: IDENTIFIER_PATTERN };
const enumOf = (values) => ({ enum: [...values] });
const currencyCode = enumOf(SUPPORTED_CURRENCIES);
const basisPoints = { type: 'integer', minimum: 0, maximum: BPS_SCALE };
const listOf = (items, maxItems, minItems = 0) => ({ type: 'array', minItems, maxItems, items });
const integerIn = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const lineQuantity = integerIn(1, MAX_LINE_QUANTITY);
const orderAmount = integerIn(0, MAX_ORDER_TOTAL_MINOR);
const nullableIn = (minimum, maximum) => ({ type: ['integer', 'null'], minimum, maximum });
const nullableOrderAmount = nullableIn(0, MAX_ORDER_TOTAL_MINOR);
const landedUnitCost = {
  ...nullableOrderAmount, description: 'What one unit costs once it is in the warehouse. Null or left out means not known, which ends the audit and is never read as zero.',
};
const vatRate = integerIn(0, MAX_VAT_RATE_BPS);
const discountPoint = integerIn(0, MAX_DISCOUNT_BPS);
const tenderAmount = integerIn(0, MAX_TENDER_MINOR);
const migrationOperand = { type: 'string', pattern: OPERAND_PATTERN };
const migrationOutput = { type: 'string', pattern: OUTPUT_PATTERN };
const operandRule = (operation_name, pattern) => ({
  if: { properties: { operation: { const: operation_name } } }, then: { properties: { b: { not: { pattern } } } },
});
const shieldId = { ...identifierText, description: 'Refused when it holds a credential, or repeats one found anywhere in the request, because the receipt repeats it.' };
const shieldAction = (kind, properties, required = Object.keys(properties)) =>
  record({ action_id: shieldId, kind: { const: kind }, ...properties }, ['action_id', 'kind', ...required]);
const sha256Hex = { type: 'string', pattern: SHA256_PATTERN };
const actionIds = (maxItems, minItems = 0) => ({ ...listOf(identifierText, maxItems, minItems), uniqueItems: true });
const money = { type: 'integer', minimum: 0, maximum: Number.MAX_SAFE_INTEGER };
const undoResource = { type: 'string', minLength: 1, maxLength: MAX_RESOURCE_CHARS, pattern: RESOURCE_PATTERN };
const byteOffset = integerIn(0, Number.MAX_SAFE_INTEGER);
const sealedBytes = { byte_start: byteOffset, byte_end: { ...byteOffset, description: 'The first byte after the span, counted in UTF-8.' } };
const scoreInBps = integerIn(0, MAX_SCORE_BPS);
const flag = { type: 'boolean' };
const dietBytes = integerIn(0, MAX_ITEM_BYTES);
const lineOf = (maxLength) => ({ type: 'string', minLength: 1, maxLength, pattern: NO_CONTROL_PATTERN });
const dietPath = lineOf(MAX_DIET_PATH_CHARS);
const utcInstant = {
  type: 'string', format: 'date-time', maxLength: MAX_INSTANT_CHARS, pattern: INSTANT_PATTERN,
  description: 'A UTC instant ending in Z with at most three fraction digits. The day must exist: 30 February is refused rather than read as a day in March.',
};
const licenceText = lineOf(MAX_LICENCE_TEXT_CHARS);
const licenceFeatures = { ...listOf(identifierText, MAX_LICENCE_FEATURES), uniqueItems: true };
const eventCount = integerIn(0, MAX_REPLAY_EVENTS);
const policyEffect = enumOf(POLICY_EFFECTS);
const attributeText = { type: 'string', pattern: ATTRIBUTE_NAME_PATTERN };
const ruleCondition = (op, value) => record({ field: attributeText, op, value });
const signedInteger = integerIn(Number.MIN_SAFE_INTEGER, Number.MAX_SAFE_INTEGER);
const attributeValue = { ...signedInteger, type: ['null', 'boolean', 'integer', 'string'], maxLength: MAX_ATTRIBUTE_CHARS };

const conceptSctid = {
  type: 'string', pattern: '^[1-9][0-9]{5,17}$',
  allOf: [{ pattern: '(?:00|10)[0-9]$' }],
  description: 'Concept identifier with a valid Verhoeff check digit.',
};
const snomedDate = { type: 'string', pattern: '^[0-9]{8}$', description: 'Gregorian YYYYMMDD, years 0001 through 9999.' };
const rf2Text = (header, rows) => ({
  type: 'string', minLength: 1, maxLength: 393216, pattern: '^[\\t\\r\\n\\x20-\\x7e]+$',
  description: `Exact tab-separated header ${JSON.stringify(header)}. ${rows} data rows. LF or CRLF, with at most one terminal line ending.`,
});

// Tool name -> the schema of its request document.
export const COMPUTE_DOCUMENT_SCHEMAS = Object.freeze({
  audit_commerce_margin: record({
    order_id: identifierText,
    currency: currencyCode,
    tax_mode: enumOf(TAX_MODES),
    margin_floor_bps: basisPoints,
    lines: listOf({
      ...record({
        sku: identifierText,
        quantity: lineQuantity,
        unit_price_minor: { ...orderAmount, description: 'With tax in it under vat_inclusive, and without under tax_exclusive.' },
        unit_landed_cost_minor: landedUnitCost,
        vat_rate_bps: vatRate,
        bundle_components: {
          ...listOf(record({ sku: identifierText, quantity: lineQuantity, unit_landed_cost_minor: landedUnitCost }, ['sku', 'quantity']),
            MAX_BUNDLE_COMPONENTS, 1),
          description: 'What one unit of the bundle is made of. The cost of the line is worked out from these.',
        },
      }, ['sku', 'quantity', 'unit_price_minor', 'vat_rate_bps']),
      // The cost of a bundle comes from its components and from nowhere else.
      not: { required: ['bundle_components', 'unit_landed_cost_minor'] },
    }, MAX_ORDER_LINES, 1),
    promo: {
      ...record({
        percent_off_bps: discountPoint,
        fixed_off_minor: { ...orderAmount, description: 'Taken off after percent_off_bps. The discount never exceeds the list total.' },
        free_shipping_threshold_minor: { ...orderAmount, description: 'Delivery is free from this merchandise total on, after discount and in the price basis of the order.' },
        shipping_cost_minor: { ...orderAmount, description: 'What delivery costs the shop, whoever pays for it.' },
        shipping_fee_charged_minor: { ...orderAmount, description: 'What the buyer pays for delivery where it is not free, in the price basis of the order.' },
        gift_card_tender_minor: { ...tenderAmount, description: 'Paid with a gift card. It changes who pays and neither revenue nor margin.' },
      }, []),
      dependentRequired: Object.fromEntries(Object.entries(PROMO_DEPENDENCIES).map(([name, needed]) => [name, [...needed]])),
    },
    prior_refunds_minor: { ...tenderAmount, description: 'What has been refunded already. Refunds are checked against what the buyer paid, and none of them changes the margin.' },
    requested_refund_minor: { ...tenderAmount, description: 'The refund asked for now. It is added to prior_refunds_minor.' },
  }, ['order_id', 'currency', 'tax_mode', 'margin_floor_bps', 'lines']),
  check_decimal_migration: {
    ...record({
      migration_id: identifierText,
      currency: currencyCode,
      scale: { ...integerIn(0, MAX_MIGRATION_SCALE), description: 'Decimal places of a result, for figures that are not in a listed currency.' },
      rounding_mode: enumOf(MIGRATION_ROUNDING_MODES),
      records: {
        ...listOf({
          ...record({
            record_id: identifierText, operation: enumOf(MIGRATION_OPERATIONS), a: migrationOperand, b: migrationOperand,
            legacy_output: migrationOutput, candidate_output: migrationOutput,
          }),
          allOf: [operandRule('div', ZERO_OPERAND_PATTERN), operandRule('tax_extract', SIGNED_OPERAND_PATTERN)],
        }, MAX_MIGRATION_RECORDS, 1),
        description: 'Each record_id is given once. Values are decimal strings, so no digit is lost on the way.',
      },
    }, ['migration_id', 'rounding_mode', 'records']),
    oneOf: [{ required: ['currency'] }, { required: ['scale'] }],
  },
  check_agent_shield: record({
    session_id: shieldId,
    policy: record({
      allowed_binaries: {
        ...listOf({ type: 'string', minLength: 1, maxLength: MAX_BINARY_CHARS, pattern: BINARY_PATTERN }, MAX_ALLOWLIST_ENTRIES), uniqueItems: true,
        description: 'Compared with the first argument exactly as written, so git does not allow /tmp/git.',
      },
      workspace_root: { type: 'string', minLength: 1, maxLength: MAX_ROOT_CHARS, pattern: WORKSPACE_ROOT_PATTERN },
      allowed_egress_hosts: {
        ...listOf({ type: 'string', minLength: 1, maxLength: MAX_EGRESS_HOST_CHARS, pattern: EGRESS_HOST_PATTERN }, MAX_ALLOWLIST_ENTRIES),
        uniqueItems: true, description: 'Compared exactly. A subdomain has to be listed itself.',
      },
      max_repeat_calls: { ...integerIn(1, MAX_SHIELD_ACTIONS), description: 'How often one tool may be called with the same arguments.' },
      max_cascade_depth: { ...integerIn(1, MAX_SHIELD_ACTIONS), description: 'How many calls a chain of dependencies may have.' },
      allow_insecure_http: { type: 'boolean', default: false },
    }, ['allowed_binaries', 'workspace_root', 'allowed_egress_hosts', 'max_repeat_calls', 'max_cascade_depth']),
    proposed_actions: {
      ...listOf({ oneOf: [
        shieldAction('command', { argv: listOf({ type: 'string', maxLength: MAX_ARG_CHARS }, MAX_ARGV, 1) }),
        shieldAction('egress', { url: { type: 'string', minLength: 1, maxLength: MAX_URL_CHARS } }),
        {
          ...shieldAction('payload', {
            text: { type: 'string', maxLength: MAX_PAYLOAD_CHARS },
            env: {
              type: 'object', maxProperties: MAX_ENV_ENTRIES, propertyNames: { pattern: ENV_NAME_PATTERN },
              additionalProperties: { type: 'string', maxLength: MAX_ENV_VALUE_CHARS },
            },
          }, []),
          anyOf: [{ required: ['text'] }, { required: ['env'] }],
        },
        shieldAction('call_step', {
          tool: identifierText,
          arguments_sha256: sha256Hex,
          depends_on: { ...listOf(identifierText, MAX_STEP_DEPENDENCIES), uniqueItems: true, description: 'Other call_step actions of this request, in any order.' },
        }, ['tool', 'arguments_sha256']),
      ] }, MAX_SHIELD_ACTIONS, 1),
      description: 'Each action_id is given once.',
    },
  }),
  plan_causal_undo: record({
    session_id: identifierText,
    target_agent_id: { ...identifierText, description: 'Must be the agent of at least one action.' },
    target_action_ids: { ...actionIds(MAX_UNDO_ACTIONS, 1), description: 'Some of the actions of that agent. Left out, all of them are targets.' },
    actions: {
      ...listOf(record({
        action_id: identifierText,
        agent_id: identifierText,
        seq: { ...money, description: 'Greater than that of the action before it.' },
        resource: { ...undoResource, description: 'A path, or a path and one field in it: src/plan.json#budget.total.' },
        reversibility: enumOf(REVERSIBILITIES),
        depends_on: { ...actionIds(MAX_ACTION_DEPENDENCIES), description: 'Actions earlier in the log that this one was built on.' },
        derived_outputs: { ...actionIds(MAX_DERIVED_OUTPUTS), description: 'Artifacts produced from this action.' },
      }, ['action_id', 'agent_id', 'seq', 'resource', 'reversibility', 'depends_on']), MAX_UNDO_ACTIONS, 1),
      description: 'The log in the order it was written, each action_id once.',
    },
  }, ['session_id', 'target_agent_id', 'actions']),
  arbitrate_decision: record({
    review_id: identifierText,
    sealed_documents: {
      ...listOf({
        ...record({
          doc_id: identifierText,
          text: { type: 'string', minLength: 1, maxLength: MAX_SEALED_TEXT_CHARS },
          span_hashes: {
            ...listOf(record({ span_id: identifierText, ...sealedBytes, sha256: sha256Hex }), MAX_SEALED_SPANS, 1),
            description: 'For a text that is not to be sent. byte_end is greater than byte_start.',
          },
        }, ['doc_id']),
        oneOf: [{ required: ['text'] }, { required: ['span_hashes'] }],
      }, MAX_SEALED_DOCUMENTS),
      description: 'Each doc_id is given once.',
    },
    citations: {
      ...listOf({
        ...record({
          citation_id: identifierText, doc_id: identifierText, ...sealedBytes,
          quoted_text: { type: 'string', minLength: 1, maxLength: MAX_QUOTE_CHARS }, quoted_sha256: sha256Hex,
        }, ['citation_id', 'doc_id', 'byte_start', 'byte_end']),
        oneOf: [{ required: ['quoted_text'] }, { required: ['quoted_sha256'] }],
      }, MAX_ARBITER_CITATIONS),
      description: 'Each citation_id is given once.',
    },
    critiques: {
      ...listOf(record({ plan_id: identifierText, reviewer_id: identifierText, score_bps: scoreInBps, blocking_defect: flag }), MAX_CRITIQUES),
      description: 'One score of each plan by each reviewer.',
    },
    blocked_tasks: {
      ...listOf(record({ task_id: identifierText, decision_ids: actionIds(MAX_TASK_DECISIONS, 1) }), MAX_BLOCKED_TASKS, 1),
      description: 'A task waits until every one of its decisions has been made.',
    },
  }, ['review_id', 'blocked_tasks']),
  plan_token_diet: record({
    call_id: identifierText,
    escalation_target: enumOf(ESCALATION_TARGETS),
    allowed_forward_prefixes: {
      ...listOf({ type: 'string', minLength: 1, maxLength: MAX_DIET_PATH_CHARS, pattern: FORWARD_PREFIX_PATTERN }, MAX_FORWARD_PREFIXES), uniqueItems: true,
      description: 'Compared by whole segments, so src does not allow src-private. An empty list allows no attachment.',
    },
    max_context_bytes: integerIn(1, MAX_CONTEXT_BYTES),
    stale_threshold: { ...integerIn(0, MAX_AGE_TURNS), default: DEFAULT_STALE_THRESHOLD, description: 'A message older than this many turns is stale.' },
    tools: { ...listOf(record({ name: identifierText, schema_bytes: dietBytes, referenced: flag }), MAX_DIET_TOOLS), description: 'Each name is given once.' },
    messages: {
      ...listOf(record({
        id: identifierText, role: enumOf(MESSAGE_ROLES), bytes: dietBytes, age_turns: integerIn(0, MAX_AGE_TURNS), pinned: flag,
        referenced_by_latest: flag, content_sha256: sha256Hex,
      }), MAX_DIET_MESSAGES),
      description: 'Each id is given once.',
    },
    attachments: listOf(record({ path: dietPath, bytes: dietBytes, content_sha256: sha256Hex, sensitivity: enumOf(SENSITIVITIES) }), MAX_DIET_ATTACHMENTS),
  }, ['call_id', 'escalation_target', 'allowed_forward_prefixes', 'max_context_bytes', 'tools', 'messages', 'attachments']),
  verify_licence: record({
    evaluated_at: utcInstant,
    issuer_public_key_hex: { type: 'string', pattern: PUBLIC_KEY_PATTERN, description: 'The Ed25519 key of the issuer, as you hold it already. A key that came with the licence proves nothing.' },
    licence: record({
      licence_id: identifierText,
      licensee: licenceText,
      product: licenceText,
      issued_at: utcInstant,
      not_before: utcInstant,
      expires_at: utcInstant,
      revocation_epoch: money,
      max_seats: money,
      max_nodes: money,
      allowed_features: licenceFeatures,
      bound_fingerprint_sha256: { ...sha256Hex, description: 'Left out where the licence is not bound to one machine or tenant.' },
    }, ['licence_id', 'licensee', 'product', 'issued_at', 'not_before', 'expires_at', 'revocation_epoch', 'max_seats', 'max_nodes', 'allowed_features']),
    signature_hex: { type: 'string', pattern: LICENCE_SIGNATURE_PATTERN, description: 'Ed25519 over the UTF-8 bytes of the RFC 8785 canonical form of licence.' },
    runtime_context: record({
      requested_feature: identifierText,
      active_seats: money,
      active_nodes: money,
      min_revocation_epoch: money,
      observed_fingerprint_sha256: sha256Hex,
    }, ['requested_feature', 'active_seats', 'active_nodes', 'min_revocation_epoch']),
  }),
  replay_policy: record({
    replay_id: identifierText,
    max_allowed_flips: { ...eventCount, description: 'How many recorded decisions the change may turn round.' },
    max_false_negatives: { ...eventCount, description: 'How many events that review said to deny the change may let through.' },
    candidate_rules: {
      ...listOf(record({
        rule_id: identifierText,
        priority: { ...integerIn(0, MAX_RULE_PRIORITY), description: 'The lowest is tried first.' },
        effect: policyEffect,
        conditions: {
          ...listOf({ oneOf: [
            ruleCondition(enumOf(EQUALITY_OPERATORS), attributeValue),
            ruleCondition(enumOf(ORDER_OPERATORS), signedInteger),
            ruleCondition({ const: 'in' }, { ...listOf(attributeValue, MAX_MEMBERSHIP_VALUES, 1), uniqueItems: true }),
            ruleCondition({ const: 'contains' }, { type: 'string', minLength: 1, maxLength: MAX_ATTRIBUTE_CHARS }),
          ] }, MAX_RULE_CONDITIONS),
          description: 'All of them have to be met. A rule without any matches every event.',
        },
      }), MAX_POLICY_RULES),
      description: 'Each rule_id is given once.',
    },
    default_effect: { ...policyEffect, description: 'What an event gets that no rule matches.' },
    historical_events: {
      ...listOf(record({
        event_id: identifierText,
        attributes: {
          type: 'object', maxProperties: MAX_EVENT_ATTRIBUTES, propertyNames: { pattern: ATTRIBUTE_NAME_PATTERN }, additionalProperties: attributeValue,
          description: 'Flat. A number has to be an exact integer, so send a rate in basis points and an amount in minor units.',
        },
        historical_decision: policyEffect,
        expected_outcome: { ...policyEffect, description: 'What a review found should have been decided.' },
      }, ['event_id', 'attributes', 'historical_decision']), MAX_REPLAY_EVENTS, 1),
      description: 'Each event_id is given once.',
    },
  }),
  // The parser and assurance APIs. Their contracts are carried here as the API publishes them, examples included.
  audit_wasm_bounds: {
    "type": "object",
    "properties": {
      "audit_id": {
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
      },
      "module_base64": {
        "type": "string",
        "contentEncoding": "base64",
        "minLength": 4,
        "maxLength": 174764,
        "pattern": "^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{4}|[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]=|[A-Za-z0-9+/][AQgw]==)$",
        "description": "The binary module as a host would load it. Standard base64 with padding and without line breaks, of 1..131072 bytes once decoded."
      },
      "policy": {
        "type": "object",
        "properties": {
          "max_memory_pages": {
            "type": "integer",
            "minimum": 0,
            "maximum": 1024,
            "default": 16
          },
          "allow_floats": {
            "type": "boolean",
            "default": false
          },
          "allow_indirect_calls": {
            "type": "boolean",
            "default": false
          },
          "allow_imports": {
            "type": "boolean",
            "default": false
          },
          "max_functions": {
            "type": "integer",
            "minimum": 1,
            "maximum": 256,
            "default": 64
          }
        },
        "required": [],
        "additionalProperties": false,
        "description": "A member that is left out takes its default."
      }
    },
    "required": [
      "audit_id",
      "module_base64"
    ],
    "additionalProperties": false,
    "examples": [
      {
        "audit_id": "plugin-add-1",
        "module_base64": "AGFzbQEAAAABBwFgAn9/AX8DAgEABwcBA2FkZAAACgkBBwAgACABags="
      },
      {
        "audit_id": "plugin-poke-2",
        "module_base64": "AGFzbQEAAAABBgFgAn9/AAMCAQAFAwEAAQcIAQRwb2tlAAAKDQELACAAIAE2AoCABAs="
      }
    ]
  },
  check_command_grammar: {
    "type": "object",
    "properties": {
      "check_id": {
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
      },
      "profile": {
        "enum": [
          "clinical_order",
          "industrial_command",
          "shell_command",
          "custom"
        ],
        "description": "The lexicon to read with. The built-in words and their types are as follows. clinical_order: (((clinical_order / frequency) / route) / dose) / drug for give administer prescribe start, clinical_order / drug for stop hold withhold resume, drug for amoxicillin furosemide heparin ibuprofen insulin metformin morphine paracetamol ramipril warfarin, dose for 2.5mg 5mg 10mg 40mg 100mg 250mg 500mg 1g 10units 5000units, route for oral iv im sc inhaled topical, frequency for once stat daily nightly od bd tds qds every_4h every_6h every_8h every_12h, route \\ route for slowly, drug \\ (drug / event) or clinical_order \\ (clinical_order / event) for before after during, event for surgery dialysis imaging meals breakfast. industrial_command: industrial_command / asset for open close start stop isolate inspect reset, (industrial_command / setpoint) / asset for set raise lower, setpoint / value for to, value for 0_percent 25_percent 40_percent 50_percent 75_percent 100_percent, asset for valve_1 valve_2 valve_3 pump_1 pump_2 pump_3 motor_1 motor_2 conveyor_1 conveyor_2 breaker_1 breaker_2, asset \\ (asset / location) or industrial_command \\ (industrial_command / location) for at near, location for line_1 line_2 line_3 bay_1 bay_2 skid_1 skid_2, industrial_command \\ industrial_command for slowly immediately remotely. shell_command: shell_command for pwd date uptime whoami, shell_command or shell_command / path for ls, shell_command / path for cat head tail stat mkdir touch, (shell_command / path) / path for cp mv, shell_command / subcommand for git, subcommand for status diff log fetch pull, subcommand / path for add checkout, shell_command \\ shell_command or (shell_command / path) \\ (shell_command / path) for -a -h -l -la, (shell_command \\ shell_command) / shell_command for && || ;, path for . .. src dist docs logs test readme.md package.json."
      },
      "tokens": {
        "type": "array",
        "minItems": 1,
        "maxItems": 32,
        "items": {
          "type": "string",
          "pattern": "^[!-~]{1,64}$"
        },
        "description": "The words in their order, already split. They are compared exactly, and the built-in ones are in lower case."
      },
      "root_type": {
        "type": "string",
        "pattern": "^[a-z][a-z0-9_]{0,63}$",
        "description": "The type of a complete command. Left out, it is the name of the built-in profile."
      },
      "lexicon": {
        "type": "array",
        "minItems": 1,
        "maxItems": 64,
        "items": {
          "type": "object",
          "properties": {
            "word": {
              "type": "string",
              "pattern": "^[!-~]{1,64}$"
            },
            "types": {
              "type": "array",
              "minItems": 1,
              "maxItems": 4,
              "items": {
                "type": "string",
                "pattern": "^[a-z0-9_()/\\\\ ]{1,256}$"
              },
              "uniqueItems": true,
              "description": "Atoms joined by a slash. A / B looks for a B on its right and gives an A. A \\ B looks for an A on its left and gives a B. Each inner slash needs parentheses, as in (A / B) / C, and a type has at most 8 levels."
            }
          },
          "required": [
            "word",
            "types"
          ],
          "additionalProperties": false
        },
        "description": "The whole lexicon of the custom profile. With a built-in one, words to add to it or to give other types. Each word is given once."
      }
    },
    "required": [
      "check_id",
      "profile",
      "tokens"
    ],
    "additionalProperties": false,
    "if": {
      "properties": {
        "profile": {
          "const": "custom"
        }
      },
      "required": [
        "profile"
      ]
    },
    "then": {
      "required": [
        "root_type",
        "lexicon"
      ]
    },
    "examples": [
      {
        "check_id": "order-7",
        "profile": "clinical_order",
        "tokens": [
          "give",
          "amoxicillin",
          "500mg",
          "oral",
          "every_8h"
        ]
      },
      {
        "check_id": "operator-12",
        "profile": "industrial_command",
        "tokens": [
          "stop",
          "pump_2",
          "at",
          "line_3"
        ]
      }
    ]
  },
  audit_model_header: {
    "type": "object",
    "properties": {
      "audit_id": {
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
      },
      "format": {
        "enum": [
          "safetensors",
          "gguf"
        ]
      },
      "header_base64": {
        "type": "string",
        "contentEncoding": "base64",
        "minLength": 12,
        "maxLength": 174764,
        "pattern": "^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{4}|[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]=|[A-Za-z0-9+/][AQgw]==)$",
        "description": "The first bytes of the file, up to the end of its header or further. Standard base64 with padding and without line breaks, of 8..131072 bytes once decoded."
      },
      "declared_file_bytes": {
        "type": "integer",
        "minimum": 1,
        "maximum": 10000000000000,
        "description": "The size of the whole file, as your storage reports it."
      },
      "policy": {
        "type": "object",
        "properties": {
          "allow_trailing_bytes": {
            "type": "boolean",
            "default": false
          },
          "max_tensors": {
            "type": "integer",
            "minimum": 1,
            "maximum": 4096,
            "default": 2048
          },
          "max_metadata_entries": {
            "type": "integer",
            "minimum": 0,
            "maximum": 1024,
            "default": 512
          },
          "required_alignment": {
            "enum": [
              1,
              2,
              4,
              8,
              16,
              32,
              64,
              128,
              256,
              512,
              1024,
              2048,
              4096
            ],
            "description": "A tensor has to start at a multiple of this from the beginning of the file. Left out, only the alignment of the file itself is asked for, which is 32 for a GGUF file without general.alignment and 1 for SafeTensors."
          }
        },
        "required": [],
        "additionalProperties": false,
        "description": "A member that is left out takes its default."
      }
    },
    "required": [
      "audit_id",
      "format",
      "header_base64",
      "declared_file_bytes"
    ],
    "additionalProperties": false,
    "examples": [
      {
        "audit_id": "scorer-v3",
        "format": "safetensors",
        "header_base64": "qAAAAAAAAAB7Il9fbWV0YWRhdGFfXyI6eyJmb3JtYXQiOiJwdCJ9LCJlbWJlZC53ZWlnaHQiOnsiZHR5cGUiOiJGMzIiLCJzaGFwZSI6WzQsOF0sImRhdGFfb2Zmc2V0cyI6WzAsMTI4XX0sIm5vcm0uYmlhcyI6eyJkdHlwZSI6IkYxNiIsInNoYXBlIjpbOF0sImRhdGFfb2Zmc2V0cyI6WzEyOCwxNDRdfX0gICA=",
        "declared_file_bytes": 320
      },
      {
        "audit_id": "scorer-v3-mirror",
        "format": "safetensors",
        "header_base64": "qAAAAAAAAAB7Il9fbWV0YWRhdGFfXyI6eyJmb3JtYXQiOiJwdCJ9LCJlbWJlZC53ZWlnaHQiOnsiZHR5cGUiOiJGMzIiLCJzaGFwZSI6WzQsOF0sImRhdGFfb2Zmc2V0cyI6WzAsMTI4XX0sIm5vcm0uYmlhcyI6eyJkdHlwZSI6IkYxNiIsInNoYXBlIjpbOF0sImRhdGFfb2Zmc2V0cyI6WzEyOCwxNDRdfX0gICA=",
        "declared_file_bytes": 4416
      }
    ]
  },
  guard_wire_frame: {
    "type": "object",
    "properties": {
      "guard_id": {
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
      },
      "profile": {
        "enum": [
          "modbus_tcp_opcua",
          "hl7v2_mllp",
          "custom"
        ]
      },
      "frame_hex": {
        "type": "string",
        "pattern": "^(?:[0-9a-f]{2}){1,4096}$",
        "description": "The frame as it came off the wire, 1..4096 bytes in lowercase hexadecimal."
      },
      "descriptor": {
        "type": "object",
        "properties": {
          "format": {
            "const": "presencis.bridge-grammar/1"
          },
          "discriminator": {
            "type": "object",
            "properties": {
              "offset": {
                "type": "integer",
                "minimum": 0,
                "maximum": 4095
              },
              "width": {
                "type": "integer",
                "minimum": 1,
                "maximum": 8
              }
            },
            "required": [
              "offset",
              "width"
            ],
            "additionalProperties": false,
            "description": "Where in the frame the bytes stand that tell the messages apart. Needed as soon as there are two of them."
          },
          "messages": {
            "type": "array",
            "minItems": 1,
            "maxItems": 8,
            "items": {
              "type": "object",
              "properties": {
                "id": {
                  "type": "string",
                  "minLength": 1,
                  "maxLength": 128,
                  "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
                },
                "tag": {
                  "type": "string",
                  "pattern": "^(?:[0-9a-f]{2}){1,8}$",
                  "description": "What the discriminator reads for this message, in as many bytes as it is wide. Given exactly when there is a discriminator."
                },
                "fields": {
                  "type": "array",
                  "minItems": 1,
                  "maxItems": 64,
                  "items": {
                    "oneOf": [
                      {
                        "type": "object",
                        "properties": {
                          "name": {
                            "type": "string",
                            "pattern": "^[a-z_][a-z0-9_]{0,31}$"
                          },
                          "kind": {
                            "const": "literal"
                          },
                          "hex": {
                            "type": "string",
                            "pattern": "^(?:[0-9a-f]{2}){1,64}$",
                            "description": "The bytes that have to stand here."
                          }
                        },
                        "required": [
                          "name",
                          "kind",
                          "hex"
                        ],
                        "additionalProperties": false
                      },
                      {
                        "type": "object",
                        "properties": {
                          "name": {
                            "type": "string",
                            "pattern": "^[a-z_][a-z0-9_]{0,31}$"
                          },
                          "kind": {
                            "const": "literal"
                          },
                          "text": {
                            "type": "string",
                            "pattern": "^[ -~]{1,64}$"
                          }
                        },
                        "required": [
                          "name",
                          "kind",
                          "text"
                        ],
                        "additionalProperties": false
                      },
                      {
                        "type": "object",
                        "properties": {
                          "name": {
                            "type": "string",
                            "pattern": "^[a-z_][a-z0-9_]{0,31}$"
                          },
                          "kind": {
                            "const": "uint"
                          },
                          "width": {
                            "enum": [
                              1,
                              2,
                              4,
                              8
                            ]
                          },
                          "endian": {
                            "enum": [
                              "big",
                              "little"
                            ]
                          },
                          "min": {
                            "type": "integer",
                            "minimum": 0,
                            "maximum": 9007199254740991
                          },
                          "max": {
                            "type": "integer",
                            "minimum": 0,
                            "maximum": 9007199254740991
                          },
                          "equals_remaining": {
                            "type": "boolean",
                            "default": false,
                            "description": "The number has to be the count of the bytes behind it."
                          }
                        },
                        "required": [
                          "name",
                          "kind",
                          "width",
                          "endian"
                        ],
                        "additionalProperties": false
                      },
                      {
                        "type": "object",
                        "properties": {
                          "name": {
                            "type": "string",
                            "pattern": "^[a-z_][a-z0-9_]{0,31}$"
                          },
                          "kind": {
                            "const": "array"
                          },
                          "length": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 4096
                          }
                        },
                        "required": [
                          "name",
                          "kind",
                          "length"
                        ],
                        "additionalProperties": false
                      },
                      {
                        "type": "object",
                        "properties": {
                          "name": {
                            "type": "string",
                            "pattern": "^[a-z_][a-z0-9_]{0,31}$"
                          },
                          "kind": {
                            "const": "length_bytes"
                          },
                          "length_field": {
                            "type": "string",
                            "pattern": "^[a-z_][a-z0-9_]{0,31}$",
                            "description": "An earlier uint field that gives the length."
                          },
                          "max": {
                            "type": "integer",
                            "minimum": 0,
                            "maximum": 4096
                          }
                        },
                        "required": [
                          "name",
                          "kind",
                          "length_field",
                          "max"
                        ],
                        "additionalProperties": false
                      },
                      {
                        "type": "object",
                        "properties": {
                          "name": {
                            "type": "string",
                            "pattern": "^[a-z_][a-z0-9_]{0,31}$"
                          },
                          "kind": {
                            "const": "delimited"
                          },
                          "delimiter": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": 1,
                            "pattern": "^[\\u0000-\\u007f]$"
                          },
                          "max": {
                            "type": "integer",
                            "minimum": 0,
                            "maximum": 4096
                          }
                        },
                        "required": [
                          "name",
                          "kind",
                          "delimiter",
                          "max"
                        ],
                        "additionalProperties": false
                      }
                    ]
                  },
                  "description": "In the order of the frame, each name once. All messages together have at most 64."
                },
                "mapping": {
                  "type": "array",
                  "minItems": 1,
                  "maxItems": 32,
                  "items": {
                    "type": "object",
                    "properties": {
                      "field": {
                        "type": "string",
                        "pattern": "^[a-z_][a-z0-9_]{0,31}$"
                      },
                      "target": {
                        "type": "string",
                        "maxLength": 96,
                        "pattern": "^[ !#-\\[\\]-~]{1,96}$"
                      },
                      "unit": {
                        "type": "string",
                        "maxLength": 32,
                        "pattern": "^[ !#-\\[\\]-~]{1,32}$"
                      },
                      "codec": {
                        "enum": [
                          "text",
                          "opcua_byte",
                          "opcua_uint16",
                          "opcua_uint16_array"
                        ]
                      }
                    },
                    "required": [
                      "field",
                      "target",
                      "unit",
                      "codec"
                    ],
                    "additionalProperties": false
                  },
                  "description": "opcua_byte and opcua_uint16 take a uint field, text and opcua_uint16_array any other that is no literal. target and unit are repeated in the receipt as they stand."
                }
              },
              "required": [
                "id",
                "fields",
                "mapping"
              ],
              "additionalProperties": false
            },
            "description": "Each id and each tag is given once."
          }
        },
        "required": [
          "format",
          "messages"
        ],
        "additionalProperties": false,
        "description": "The grammar of the custom profile, and only of that one."
      },
      "replay_guard": {
        "type": "object",
        "properties": {
          "sequence_number": {
            "type": "integer",
            "minimum": 0,
            "maximum": 4294967295
          },
          "high_water_mark": {
            "type": "integer",
            "minimum": 0,
            "maximum": 4294967295
          },
          "seen_bitmap_hex": {
            "type": "string",
            "pattern": "^[0-9a-f]{16}$"
          }
        },
        "required": [
          "sequence_number",
          "high_water_mark",
          "seen_bitmap_hex"
        ],
        "additionalProperties": false,
        "description": "The number of this frame and the window you keep for its sender. Bit n of the bitmap, from the lowest, stands for the number n below high_water_mark. Start with 0 and sixteen zeros."
      }
    },
    "required": [
      "guard_id",
      "profile",
      "frame_hex"
    ],
    "additionalProperties": false,
    "if": {
      "properties": {
        "profile": {
          "const": "custom"
        }
      },
      "required": [
        "profile"
      ]
    },
    "then": {
      "required": [
        "descriptor"
      ]
    },
    "else": {
      "not": {
        "required": [
          "descriptor"
        ]
      }
    },
    "examples": [
      {
        "guard_id": "gateway-3",
        "profile": "modbus_tcp_opcua",
        "frame_hex": "000100000009110306022b00000064",
        "replay_guard": {
          "sequence_number": 41,
          "high_water_mark": 40,
          "seen_bitmap_hex": "000000000000000f"
        }
      },
      {
        "guard_id": "gateway-3",
        "profile": "modbus_tcp_opcua",
        "frame_hex": "000100000009110306022b00000064",
        "replay_guard": {
          "sequence_number": 38,
          "high_water_mark": 40,
          "seen_bitmap_hex": "000000000000000f"
        }
      }
    ]
  },
  gate_dicom_phi: {
    "type": "object",
    "properties": {
      "gate_id": {
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
      },
      "header_base64": {
        "type": "string",
        "contentEncoding": "base64",
        "minLength": 176,
        "maxLength": 174764,
        "pattern": "^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{4}|[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]=|[A-Za-z0-9+/][AQgw]==)$",
        "description": "The DICOM Part 10 file from its first byte. A larger file can be cut in front of an element, such as the pixel data (7FE0,0010). Standard base64 with padding and without line breaks, of 132..131072 bytes once decoded."
      },
      "policy": {
        "type": "object",
        "properties": {
          "allow_phi": {
            "type": "boolean",
            "default": false,
            "description": "True admits a file with identifying elements. They are still classified, counted and listed."
          },
          "max_dimension": {
            "type": "integer",
            "minimum": 1,
            "maximum": 65535,
            "default": 8192,
            "description": "For the rows and for the columns."
          },
          "max_elements": {
            "type": "integer",
            "minimum": 1,
            "maximum": 4096,
            "default": 4096
          },
          "compute_scrub_commitment": {
            "type": "boolean",
            "default": true
          }
        },
        "required": [],
        "additionalProperties": false,
        "description": "A member that is left out takes its default."
      }
    },
    "required": [
      "gate_id",
      "header_base64"
    ],
    "additionalProperties": false,
    "examples": [
      {
        "gate_id": "study-export-1",
        "header_base64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABESUNNAgAAAFVMBAAcAAAAAgAQAFVJFAAxLjIuODQwLjEwMDA4LjEuMi4xAAgAYABDUwIAQ1QQABAAUE4AABAAIABMTwAAKAACAFVTAgABACgAEABVUwIAAAIoABEAVVMCAAACKAAAAVVTAgAQACgAAQFVUwIADAA="
      },
      {
        "gate_id": "study-export-2",
        "header_base64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABESUNNAgAAAFVMBAAcAAAAAgAQAFVJFAAxLjIuODQwLjEwMDA4LjEuMi4xAAgAYABDUwIAQ1QQABAAUE4MAEVYQU1QTEVeQUxFWBAAIABMTwwAU0FNUExFLTAwMDEgEAAwAERBCAAxOTcwMDEwMSgAAgBVUwIAAQAoABAAVVMCAAACKAARAFVTAgAAAigAAAFVUwIAEAAoAAEBVVMCAAwA"
      }
    ]
  },
  verify_tpm_quote: {
    "type": "object",
    "properties": {
      "verify_id": {
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
      },
      "attest_hex": {
        "type": "string",
        "pattern": "^(?:[0-9a-f]{2}){32,2048}$",
        "description": "The TPMS_ATTEST structure exactly as the TPM signed it, without the size in front of it, in lowercase hexadecimal."
      },
      "expected_qualifying_data_hex": {
        "type": "string",
        "pattern": "^(?:[0-9a-f]{2}){1,64}$",
        "description": "The nonce that you asked the TPM to include."
      },
      "pcr_values": {
        "type": "object",
        "minProperties": 1,
        "maxProperties": 24,
        "propertyNames": {
          "pattern": "^(?:[0-9]|1[0-9]|2[0-3])$"
        },
        "additionalProperties": {
          "type": "string",
          "pattern": "^[a-f0-9]{64}$"
        },
        "description": "The SHA-256 registers that were reported with the quote, by index. One that the quote does not select is ignored."
      },
      "expected_pcr_indices": {
        "type": "array",
        "minItems": 1,
        "maxItems": 24,
        "items": {
          "type": "integer",
          "minimum": 0,
          "maximum": 23
        },
        "uniqueItems": true,
        "description": "The registers that the quote has to select, neither more nor fewer, in rising order."
      },
      "signature": {
        "oneOf": [
          {
            "type": "object",
            "properties": {
              "algorithm": {
                "const": "ed25519"
              },
              "public_key_hex": {
                "type": "string",
                "pattern": "^[0-9a-f]{64}$"
              },
              "signature_hex": {
                "type": "string",
                "pattern": "^[0-9a-f]{128}$"
              }
            },
            "required": [
              "algorithm",
              "public_key_hex",
              "signature_hex"
            ],
            "additionalProperties": false
          },
          {
            "type": "object",
            "properties": {
              "algorithm": {
                "const": "ecdsa_p256_sha256"
              },
              "public_key_hex": {
                "type": "string",
                "pattern": "^(?:0[23][0-9a-f]{64}|04[0-9a-f]{128})$"
              },
              "signature_hex": {
                "type": "string",
                "pattern": "^[0-9a-f]{128}$"
              }
            },
            "required": [
              "algorithm",
              "public_key_hex",
              "signature_hex"
            ],
            "additionalProperties": false
          }
        ],
        "description": "Over the bytes of attest_hex. Left out, no signature is checked, and the receipt says so."
      }
    },
    "required": [
      "verify_id",
      "attest_hex",
      "expected_qualifying_data_hex",
      "pcr_values"
    ],
    "additionalProperties": false,
    "examples": [
      {
        "verify_id": "gateway-boot-1",
        "attest_hex": "ff54434780180022000b0fa298fa293eaa04c2aeb518dcf01fcf7a208a95ea9372b20ecfa826027e1c790020bb2e954645b96b2a2ff9eae43931b1be1464b29612d3c117fb76ab82e25fafc40000000005265c00000000030000000101000700020000000000000001000b0395000000203745a33a870e72d8313be64c5565e1b76c5e15d2c4b327813f3fa2742e44d6e6",
        "expected_qualifying_data_hex": "bb2e954645b96b2a2ff9eae43931b1be1464b29612d3c117fb76ab82e25fafc4",
        "pcr_values": {
          "0": "e2e1697b86f1e3c6f4571a83d27652eb6806841191caa38ab8839bd2b25c2cfb",
          "2": "5b5e53509149c8f63df88f9e089250524f12249df2773eaa65c2d2286658934b",
          "4": "1e9865ffe502bd9c730b5fb2da9e99e8a8aa837fabcc809ede79d5ef18cb88d4",
          "7": "459ccfc2f6c9b0e06c76f4b0abc89dee793f25074a2f5e5ffbe7bd72042520d5"
        },
        "expected_pcr_indices": [
          0,
          2,
          4,
          7
        ],
        "signature": {
          "algorithm": "ed25519",
          "public_key_hex": "0b3aad041c9ea9ff3c4cd0228dc7638cc2bbfa534d1e84d6a231e8f31bacef67",
          "signature_hex": "67fe143a17cfc5a28a2cc5254c0266835ce515506a66e2d9e7224931aea57f31725acb9fc3f87e70a44aba2bac48e0cce62a2de537e9e63a9969dc8c8dec4908"
        }
      },
      {
        "verify_id": "gateway-boot-2",
        "attest_hex": "ff54434780180022000b0fa298fa293eaa04c2aeb518dcf01fcf7a208a95ea9372b20ecfa826027e1c790020bb2e954645b96b2a2ff9eae43931b1be1464b29612d3c117fb76ab82e25fafc40000000005265c00000000030000000101000700020000000000000001000b0395000000203745a33a870e72d8313be64c5565e1b76c5e15d2c4b327813f3fa2742e44d6e6",
        "expected_qualifying_data_hex": "bb2e954645b96b2a2ff9eae43931b1be1464b29612d3c117fb76ab82e25fafc4",
        "pcr_values": {
          "0": "e2e1697b86f1e3c6f4571a83d27652eb6806841191caa38ab8839bd2b25c2cfb",
          "2": "5b5e53509149c8f63df88f9e089250524f12249df2773eaa65c2d2286658934b",
          "4": "1e9865ffe502bd9c730b5fb2da9e99e8a8aa837fabcc809ede79d5ef18cb88d4",
          "7": "f3c336832ed84a7afcf2e527c83f8d1074bc2311a01e2d78917919f8d033c1b7"
        },
        "expected_pcr_indices": [
          0,
          2,
          4,
          7
        ],
        "signature": {
          "algorithm": "ed25519",
          "public_key_hex": "0b3aad041c9ea9ff3c4cd0228dc7638cc2bbfa534d1e84d6a231e8f31bacef67",
          "signature_hex": "67fe143a17cfc5a28a2cc5254c0266835ce515506a66e2d9e7224931aea57f31725acb9fc3f87e70a44aba2bac48e0cce62a2de537e9e63a9969dc8c8dec4908"
        }
      }
    ]
  },
  gate_fhir_bundle: {
    "type": "object",
    "properties": {
      "gate_id": {
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
      },
      "bundle_json": {
        "type": "string",
        "minLength": 2,
        "maxLength": 393216,
        "description": "The Bundle as FHIR JSON text. It is sent as text so that its decimals reach the engine as written."
      }
    },
    "required": [
      "gate_id",
      "bundle_json"
    ],
    "additionalProperties": false,
    "examples": [
      {
        "gate_id": "fhir-gate-2026-0412",
        "bundle_json": "{\"resourceType\":\"Bundle\",\"type\":\"collection\",\"entry\":[{\"fullUrl\":\"urn:uuid:6b0e5f3a-1d2c-4e5f-8a9b-0c1d2e3f4a5b\",\"resource\":{\"resourceType\":\"Patient\",\"id\":\"pat-1\",\"active\":true,\"gender\":\"female\"}},{\"fullUrl\":\"urn:uuid:0f5c2a71-9e3d-4b8a-a1c2-7d6e5f4a3b21\",\"resource\":{\"resourceType\":\"AllergyIntolerance\",\"id\":\"alg-1\",\"clinicalStatus\":{\"coding\":[{\"system\":\"http://terminology.hl7.org/CodeSystem/allergyintolerance-clinical\",\"code\":\"active\"}]},\"verificationStatus\":{\"coding\":[{\"system\":\"http://terminology.hl7.org/CodeSystem/allergyintolerance-verification\",\"code\":\"confirmed\"}]},\"criticality\":\"high\",\"code\":{\"coding\":[{\"system\":\"http://snomed.info/sct\",\"code\":\"91936005\",\"display\":\"Allergy to penicillin\"}],\"text\":\"Penicillin allergy\"},\"patient\":{\"reference\":\"urn:uuid:6b0e5f3a-1d2c-4e5f-8a9b-0c1d2e3f4a5b\"}}},{\"fullUrl\":\"urn:uuid:3c9d8e7f-6a5b-4c3d-9e2f-1a0b9c8d7e6f\",\"resource\":{\"resourceType\":\"MedicationStatement\",\"id\":\"med-1\",\"status\":\"active\",\"medicationCodeableConcept\":{\"coding\":[{\"system\":\"http://www.nlm.nih.gov/research/umls/rxnorm\",\"code\":\"617312\",\"display\":\"atorvastatin 20 MG Oral Tablet\"}],\"text\":\"Atorvastatin 20 mg tablet\"},\"subject\":{\"reference\":\"urn:uuid:6b0e5f3a-1d2c-4e5f-8a9b-0c1d2e3f4a5b\"}}}]}"
      },
      {
        "gate_id": "fhir-gate-2026-0413",
        "bundle_json": "{\"resourceType\":\"Bundle\",\"type\":\"collection\",\"entry\":[{\"fullUrl\":\"urn:uuid:6b0e5f3a-1d2c-4e5f-8a9b-0c1d2e3f4a5b\",\"resource\":{\"resourceType\":\"Patient\",\"id\":\"pat-1\",\"active\":true,\"gender\":\"female\"}},{\"fullUrl\":\"urn:uuid:0f5c2a71-9e3d-4b8a-a1c2-7d6e5f4a3b21\",\"resource\":{\"resourceType\":\"AllergyIntolerance\",\"id\":\"alg-1\",\"clinicalStatus\":{\"coding\":[{\"system\":\"http://terminology.hl7.org/CodeSystem/allergyintolerance-clinical\",\"code\":\"active\"}]},\"verificationStatus\":{\"coding\":[{\"system\":\"http://terminology.hl7.org/CodeSystem/allergyintolerance-verification\",\"code\":\"confirmed\"}]},\"criticality\":\"high\",\"code\":{\"coding\":[{\"system\":\"http://snomed.info/sct\",\"code\":\"91936005\",\"display\":\"Allergy to penicillin\"}],\"text\":\"Penicillin allergy\"},\"patient\":{\"reference\":\"urn:uuid:6b0e5f3a-1d2c-4e5f-8a9b-0c1d2e3f4a5b\"}}},{\"fullUrl\":\"urn:uuid:3c9d8e7f-6a5b-4c3d-9e2f-1a0b9c8d7e6f\",\"resource\":{\"resourceType\":\"MedicationStatement\",\"id\":\"med-1\",\"status\":\"active\",\"medicationCodeableConcept\":{\"coding\":[{\"system\":\"http://www.nlm.nih.gov/research/umls/rxnorm\",\"code\":\"617312\",\"display\":\"atorvastatin 20 MG Oral Tablet\"}],\"text\":\"Atorvastatin 20 mg tablet\"},\"subject\":{\"reference\":\"urn:uuid:6b0e5f3a-1d2c-4e5f-8a9b-0c1d2e3f4a5b\"}}},{\"fullUrl\":\"urn:uuid:8e7d6c5b-4a39-4281-b7f6-e5d4c3b2a190\",\"resource\":{\"resourceType\":\"MedicationRequest\",\"id\":\"req-1\",\"status\":\"active\",\"intent\":\"order\",\"medicationCodeableConcept\":{\"coding\":[{\"system\":\"http://www.nlm.nih.gov/research/umls/rxnorm\",\"code\":\"308182\",\"display\":\"amoxicillin 500 MG Oral Capsule\"}],\"text\":\"Amoxicillin 500 mg capsule\"},\"subject\":{\"reference\":\"urn:uuid:6b0e5f3a-1d2c-4e5f-8a9b-0c1d2e3f4a5b\"}}}]}"
      }
    ]
  },
  grade_sbom_cra: {
    "type": "object",
    "properties": {
      "audit_id": {
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
      },
      "format": {
        "enum": [
          "spdx_tag_value",
          "spdx_rdf_xml",
          "cyclonedx_json"
        ]
      },
      "sbom_text": {
        "type": "string",
        "minLength": 1,
        "maxLength": 393216,
        "description": "The document as text: SPDX tag-value, SPDX RDF/XML or CycloneDX JSON."
      },
      "evaluated_at": {
        "type": "string",
        "format": "date-time",
        "maxLength": 24,
        "pattern": "^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\\.[0-9]{1,3})?Z$",
        "description": "A UTC instant ending in Z with at most three fraction digits. The day must exist: 30 February is refused rather than read as a day in March."
      },
      "policy": {
        "type": "object",
        "properties": {
          "max_age_days": {
            "type": "integer",
            "minimum": 1,
            "maximum": 3650,
            "default": 90
          },
          "require_strong_hashes": {
            "type": "boolean",
            "default": true
          },
          "require_vulnerabilities_statement": {
            "type": "boolean",
            "default": false
          }
        },
        "required": [],
        "additionalProperties": false,
        "description": "A member that is left out takes its default."
      }
    },
    "required": [
      "audit_id",
      "format",
      "sbom_text",
      "evaluated_at"
    ],
    "additionalProperties": false,
    "examples": [
      {
        "audit_id": "sbom-audit-2026-0091",
        "format": "cyclonedx_json",
        "sbom_text": "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"serialNumber\":\"urn:uuid:2f1e0d9c-8b7a-4695-a4b3-c2d1e0f9a8b7\",\"version\":1,\"metadata\":{\"timestamp\":\"2026-12-20T09:00:00Z\",\"component\":{\"type\":\"application\",\"name\":\"invoice-portal\",\"version\":\"4.2.0\"}},\"components\":[{\"type\":\"library\",\"bom-ref\":\"pkg:generic/libpng@1.6.44\",\"name\":\"libpng\",\"version\":\"1.6.44\",\"supplier\":{\"name\":\"PNG Development Group\"},\"licenses\":[{\"license\":{\"id\":\"Libpng\"}}],\"hashes\":[{\"alg\":\"SHA-256\",\"content\":\"72cf5f2a3ee10ab3b7fe775264b0473d5c91fbaee098d603b2279266b70e91cd\"}]},{\"type\":\"library\",\"bom-ref\":\"pkg:generic/openssl@3.4.0\",\"name\":\"openssl\",\"version\":\"3.4.0\",\"supplier\":{\"name\":\"OpenSSL Software Foundation\"},\"licenses\":[{\"expression\":\"Apache-2.0\"}],\"hashes\":[{\"alg\":\"SHA-512\",\"content\":\"37563a516f7b9c46edbbdb6ad0fea972384769133c0f03a7ca7cd5e6eddc03ea1c27e62f742f58f0117604cead110a4759b267568ae02d91f6063c63c6c1efe9\"}]}],\"dependencies\":[{\"ref\":\"pkg:generic/libpng@1.6.44\",\"dependsOn\":[\"pkg:generic/openssl@3.4.0\"]}],\"externalReferences\":[{\"type\":\"security-contact\",\"url\":\"https://presencis.dev/security\"}]}",
        "evaluated_at": "2026-12-24T12:00:00Z"
      },
      {
        "audit_id": "sbom-audit-2026-0092",
        "format": "cyclonedx_json",
        "sbom_text": "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"serialNumber\":\"urn:uuid:2f1e0d9c-8b7a-4695-a4b3-c2d1e0f9a8b7\",\"version\":1,\"metadata\":{\"timestamp\":\"2025-03-01T09:00:00Z\",\"component\":{\"type\":\"application\",\"name\":\"invoice-portal\",\"version\":\"4.2.0\"}},\"components\":[{\"type\":\"library\",\"bom-ref\":\"pkg:generic/libpng@1.6.44\",\"name\":\"libpng\",\"version\":\"1.6.44\",\"supplier\":{\"name\":\"PNG Development Group\"},\"licenses\":[{\"license\":{\"id\":\"Libpng\"}}],\"hashes\":[{\"alg\":\"SHA-256\",\"content\":\"72cf5f2a3ee10ab3b7fe775264b0473d5c91fbaee098d603b2279266b70e91cd\"}]},{\"type\":\"library\",\"bom-ref\":\"pkg:generic/openssl@3.4.0\",\"name\":\"openssl\",\"version\":\"3.4.0\",\"licenses\":[{\"expression\":\"Apache-2.0\"}],\"hashes\":[{\"alg\":\"MD5\",\"content\":\"2d711642b726b04401627ca9fbac32f5\"}]}],\"dependencies\":[{\"ref\":\"pkg:generic/libpng@1.6.44\",\"dependsOn\":[\"pkg:generic/openssl@3.4.0\"]}],\"externalReferences\":[{\"type\":\"security-contact\",\"url\":\"https://presencis.dev/security\"}]}",
        "evaluated_at": "2026-12-24T12:00:00Z",
        "policy": {
          "max_age_days": 90
        }
      }
    ]
  },
  audit_proof_axioms: {
    "type": "object",
    "properties": {
      "audit_id": {
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
      },
      "profile": {
        "enum": [
          "dependent_type_script",
          "coq_gallina",
          "isabelle_isar",
          "axiom_footprint_json"
        ]
      },
      "source_text": {
        "type": "string",
        "minLength": 1,
        "maxLength": 262144,
        "description": "The script, for the three script profiles."
      },
      "footprint": {
        "type": "object",
        "properties": {
          "declarations": {
            "type": "array",
            "minItems": 1,
            "maxItems": 1024,
            "items": {
              "type": "object",
              "properties": {
                "name": {
                  "type": "string",
                  "minLength": 1,
                  "maxLength": 256,
                  "pattern": "^[^\\u0000-\\u001f\\u007f]+$"
                },
                "axioms": {
                  "type": "array",
                  "minItems": 0,
                  "maxItems": 64,
                  "items": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 256,
                    "pattern": "^[^\\u0000-\\u001f\\u007f]+$"
                  }
                }
              },
              "required": [
                "name",
                "axioms"
              ],
              "additionalProperties": false
            }
          }
        },
        "required": [
          "declarations"
        ],
        "additionalProperties": false,
        "description": "The axioms each declaration depends on, as the kernel reports them, for axiom_footprint_json."
      },
      "allowed_axioms": {
        "type": "array",
        "minItems": 1,
        "maxItems": 64,
        "items": {
          "type": "string",
          "minLength": 1,
          "maxLength": 256,
          "pattern": "^[^\\u0000-\\u001f\\u007f]+$"
        },
        "uniqueItems": true,
        "default": [
          "propext",
          "Quot.sound",
          "Classical.choice",
          "FunctionalExtensionality",
          "Eq.rec",
          "PropExt",
          "Classical_Prop.classic"
        ],
        "description": "Compared with the axioms of axiom_footprint_json. A script audit reads no axiom names."
      },
      "require_kernel_footprint": {
        "type": "boolean",
        "default": false,
        "description": "True asks for kernel evidence. A script profile then returns the signed verdict refuse_insufficient_evidence, since a script audit is lexical only."
      }
    },
    "required": [
      "audit_id",
      "profile"
    ],
    "additionalProperties": false,
    "oneOf": [
      {
        "required": [
          "source_text"
        ],
        "properties": {
          "profile": {
            "enum": [
              "dependent_type_script",
              "coq_gallina",
              "isabelle_isar"
            ]
          }
        },
        "not": {
          "required": [
            "footprint"
          ]
        }
      },
      {
        "required": [
          "footprint"
        ],
        "properties": {
          "profile": {
            "const": "axiom_footprint_json"
          }
        },
        "not": {
          "required": [
            "source_text"
          ]
        }
      }
    ],
    "examples": [
      {
        "audit_id": "proof-audit-2026-0007",
        "profile": "dependent_type_script",
        "source_text": "/- Arithmetic facts. /- A nested comment: sorry here is only text. -/ -/\ntheorem add_zero' (n : Nat) : n + 0 = n := by\n  rfl\n-- admit in a line comment is ignored\ntheorem one_add_one : 1 + 1 = 2 := by decide\n"
      },
      {
        "audit_id": "proof-audit-2026-0008",
        "profile": "dependent_type_script",
        "source_text": "axiom choice_free : ∀ (p : Prop), p ∨ ¬ p\ntheorem bad (h : False) : 1 = 2 := by\n  sorry\n"
      }
    ]
  },
  resolve_control_evidence: {
    "type": "object",
    "properties": {
      "frameworks": {
        "type": "array",
        "minItems": 1,
        "maxItems": 10,
        "items": {
          "enum": [
            "basel_bcbs239",
            "caldicott",
            "ccpa",
            "cis_v8",
            "cmmc",
            "cra",
            "cyber_essentials",
            "dcb0129",
            "dcb0160",
            "dora",
            "dsa",
            "dtac",
            "ehds",
            "eidas2",
            "essential_eight",
            "eu_ai_act",
            "eucc",
            "fda_samd",
            "gdpr",
            "hipaa",
            "hk_pcpd_ai",
            "hk_pdpo",
            "iec_62304",
            "iso_13485",
            "iso_14971",
            "iso_23894",
            "iso_27001",
            "iso_27017",
            "iso_27018",
            "iso_27701",
            "iso_42001",
            "iso_9001",
            "mas_feat",
            "mdr_2017_745",
            "mhra_aiamd",
            "mifid_ii",
            "ncsc_caf",
            "nhs_dspt",
            "nice_esf",
            "nis2",
            "nist_800_171",
            "nist_800_53",
            "nist_ai_rmf",
            "nist_csf",
            "occ_sr117",
            "osfi_e23",
            "pci_dss",
            "pra_ss1",
            "soc2",
            "uk_op_resilience",
            "uk_procurement_act_2023"
          ]
        },
        "uniqueItems": true
      },
      "evaluated_at": {
        "type": "string",
        "format": "date-time",
        "maxLength": 24,
        "pattern": "^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\\.[0-9]{1,3})?Z$",
        "description": "Not later than the time the API receives the request. A later one is refused with HTTP 422 future_evaluated_at_not_allowed."
      },
      "max_evidence_age_days": {
        "type": "integer",
        "minimum": 1,
        "maximum": 1825,
        "default": 365
      },
      "submitted_evidence": {
        "type": "array",
        "minItems": 0,
        "maxItems": 256,
        "items": {
          "type": "object",
          "properties": {
            "evidence_id": {
              "type": "string",
              "minLength": 1,
              "maxLength": 128,
              "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
            },
            "kind": {
              "enum": [
                "assessment",
                "attestation",
                "config",
                "contract",
                "document",
                "inventory",
                "log",
                "policy",
                "procedure",
                "record",
                "register",
                "report",
                "scan",
                "training"
              ]
            },
            "sha256": {
              "type": "string",
              "pattern": "^[a-f0-9]{64}$"
            },
            "collected_at": {
              "type": "string",
              "format": "date-time",
              "maxLength": 24,
              "pattern": "^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\\.[0-9]{1,3})?Z$",
              "description": "Not later than evaluated_at."
            },
            "covers_controls": {
              "type": "array",
              "minItems": 1,
              "maxItems": 64,
              "items": {
                "type": "string",
                "minLength": 3,
                "maxLength": 160,
                "pattern": "^[a-z0-9_]+:[^:]+$"
              },
              "uniqueItems": true,
              "description": "Catalogue controls written <framework_id>:<control_id>. One the catalogue does not hold is refused with HTTP 422."
            },
            "form_id": {
              "enum": [
                "510k-gap-analysis",
                "acceptable-use-agreement-record",
                "access-review-record",
                "accessibility-conformance-report",
                "accessibility-statement",
                "ai-impact-assessment-form",
                "ai-model-governance-record",
                "ai-system-evaluation-report",
                "ai-system-inventory",
                "ai-system-technical-documentation",
                "ai-training-data-register",
                "ai-transparency-disclosure-record",
                "ai-transparency-labelling",
                "aims-scope-statement",
                "algorithmic-trading-register",
                "asset-register",
                "audit-log-schema",
                "backup-restore-test-record",
                "bcdr-test-report",
                "benefit-risk-determination",
                "board-security-report",
                "breach-register",
                "business-impact-analysis",
                "business-service-dependency-map",
                "caldicott-guardian-decision-log",
                "caldicott-principles-assessment",
                "certificate-register",
                "certification-evidence-index",
                "certification-mark-usage-log",
                "change-log",
                "change-request-form",
                "client-asset-reconciliation-record",
                "client-category-register",
                "client-identifier-register",
                "client-suitability-and-appropriateness-assessment",
                "clinical-change-impact-assessment",
                "clinical-evaluation-dossier",
                "clinical-evidence-register",
                "clinical-risk-assessment",
                "clinical-risk-management-file-index",
                "clinical-risk-management-plan",
                "clinical-safety-case-dcb0129",
                "clinical-safety-case-report",
                "clinical-safety-governance-record",
                "clock-synchronisation-monitoring-report",
                "complaint-register",
                "complaints-management-report",
                "compliance-monitoring-report",
                "confidentiality-agreement-register",
                "conflicts-of-interest-register",
                "conformity-assessment-record",
                "consent-record",
                "corrective-action-log",
                "costs-and-charges-disclosure-form",
                "cryptographic-key-inventory",
                "data-flow-inventory",
                "data-governance-board-record",
                "data-migration-safety-record",
                "data-transfer-register",
                "dcb0160-deployment-safety-handover",
                "de-identification-record",
                "design-development-evidence-dossier",
                "design-history-file",
                "digital-health-evidence-tier-classification",
                "disclosure-accounting-log",
                "disposal-record",
                "dpia-form",
                "dpia-register",
                "ehds-data-access-application",
                "ehds-data-permit-register",
                "endpoint-device-inventory",
                "eu-declaration-of-conformity",
                "exception-register",
                "execution-venues-register",
                "external-contacts-register",
                "fundamental-rights-impact-assessment",
                "go-live-checklist",
                "go-live-readiness-report",
                "health-economic-analysis-report",
                "high-risk-classification-determination",
                "human-oversight-record",
                "identity-account-inventory",
                "imdrf-categorisation",
                "important-business-services-register",
                "incident-log",
                "incident-register",
                "incident-response-record",
                "inducements-and-research-payments-register",
                "instructions-for-use",
                "internal-audit-report",
                "joiner-mover-leaver-record",
                "key-management-record",
                "legal-disclosure-request-register",
                "legal-regulatory-register",
                "lessons-learned-log",
                "licence-register",
                "maintenance-record",
                "major-incident-report",
                "management-review-minutes",
                "media-inventory-register",
                "monitoring-coverage-inventory",
                "network-security-register",
                "operational-resilience-self-assessment",
                "order-allocation-record",
                "payment-page-script-inventory",
                "pci-scope-register",
                "penetration-test-log",
                "penetration-test-report",
                "personnel-security-record",
                "phishing-simulation-log",
                "physical-access-register",
                "physical-security-assessment",
                "pims-scope-statement",
                "poi-device-inventory",
                "policy-acknowledgement-record",
                "policy-procedure-register",
                "policy-review-log",
                "post-deployment-monitoring-record",
                "post-deployment-safety-monitoring-report",
                "post-incident-report",
                "post-market-monitoring-plan",
                "predetermined-change-control-plan",
                "privileged-access-register",
                "product-governance-register",
                "product-transparency-statement",
                "prohibited-practices-screening",
                "project-security-checklist",
                "records-retention-register",
                "regulatory-pathway-assessment",
                "regulatory-scope-determination",
                "regulatory-status-determination-record",
                "responsible-ai-use-record",
                "risk-assessment-form",
                "risk-register",
                "role-appointment-record",
                "roles-responsibilities-matrix",
                "ropa-processing-register",
                "samd-definition-statement",
                "scenario-test-report",
                "secure-code-review-record",
                "secure-configuration-baseline",
                "secure-development-record",
                "security-advisory-publication-log",
                "security-architecture-decision-register",
                "security-architecture-record",
                "security-budget-record",
                "security-functional-test-report",
                "security-monitoring-report",
                "security-target",
                "software-baseline-inventory",
                "software-bill-of-materials-register",
                "software-design-specification",
                "software-development-record",
                "software-release-record",
                "software-requirements-specification",
                "software-safety-classification",
                "stakeholder-communication-register",
                "stakeholder-register",
                "standards-conformance-statement",
                "statement-of-applicability",
                "subject-rights-request-log",
                "substantial-equivalence-comparison",
                "supplier-security-assessment",
                "technology-eol-review-report",
                "third-party-register",
                "threat-intelligence-report",
                "threat-model",
                "training-record",
                "transparency-notice",
                "vulnerability-remediation-log",
                "vv-report",
                "wireless-access-point-register"
              ]
            }
          },
          "required": [
            "evidence_id",
            "kind",
            "sha256",
            "collected_at"
          ],
          "additionalProperties": false
        }
      },
      "include_cross_framework_reuse": {
        "type": "boolean",
        "default": true
      }
    },
    "required": [
      "frameworks",
      "evaluated_at",
      "submitted_evidence"
    ],
    "additionalProperties": false,
    "examples": [
      {
        "frameworks": [
          "basel_bcbs239"
        ],
        "evaluated_at": "2026-12-24T12:00:00Z",
        "submitted_evidence": [
          {
            "evidence_id": "ev-risk-data-policy",
            "kind": "policy",
            "sha256": "c9af164e39c80ef85bc9ae6a81848ef8c9f8d2262d155e00aa6a41872bded6f6",
            "collected_at": "2026-09-15T10:00:00Z",
            "covers_controls": [
              "basel_bcbs239:P1.1",
              "basel_bcbs239:P2.1",
              "basel_bcbs239:P3.1",
              "basel_bcbs239:P4.1"
            ]
          },
          {
            "evidence_id": "ev-risk-data-register",
            "kind": "record",
            "sha256": "b51f68db1ca79744f44f480b92d979317fb0be1c5b78cfcdb2d8d6d0633dd4cc",
            "collected_at": "2026-11-02T10:00:00Z",
            "covers_controls": [
              "basel_bcbs239:P1.1",
              "basel_bcbs239:P2.1",
              "basel_bcbs239:P3.1",
              "basel_bcbs239:P4.1"
            ]
          },
          {
            "evidence_id": "ev-aggregation-report",
            "kind": "report",
            "sha256": "edf15eb31fde6b6b889f74dd3c565d5ed163527018c0378e59b9fb1859ccd25f",
            "collected_at": "2026-12-01T10:00:00Z",
            "covers_controls": [
              "basel_bcbs239:P1.2",
              "basel_bcbs239:P2.2",
              "basel_bcbs239:P3.2",
              "basel_bcbs239:P4.2"
            ]
          },
          {
            "evidence_id": "ev-reconciliation-log",
            "kind": "log",
            "sha256": "b2e661179da7bcb24ae009cee2cfd35b0c9eb6b666fa8486981ad143b4f41748",
            "collected_at": "2026-12-10T10:00:00Z",
            "covers_controls": [
              "basel_bcbs239:P1.2",
              "basel_bcbs239:P2.2",
              "basel_bcbs239:P3.2",
              "basel_bcbs239:P4.2"
            ]
          }
        ]
      },
      {
        "frameworks": [
          "basel_bcbs239",
          "essential_eight"
        ],
        "evaluated_at": "2026-12-24T12:00:00Z",
        "max_evidence_age_days": 365,
        "submitted_evidence": [
          {
            "evidence_id": "ev-risk-data-policy",
            "kind": "policy",
            "sha256": "c9af164e39c80ef85bc9ae6a81848ef8c9f8d2262d155e00aa6a41872bded6f6",
            "collected_at": "2026-09-15T10:00:00Z",
            "covers_controls": [
              "basel_bcbs239:P1.1",
              "basel_bcbs239:P2.1",
              "basel_bcbs239:P3.1",
              "basel_bcbs239:P4.1"
            ]
          },
          {
            "evidence_id": "ev-risk-data-register",
            "kind": "record",
            "sha256": "b51f68db1ca79744f44f480b92d979317fb0be1c5b78cfcdb2d8d6d0633dd4cc",
            "collected_at": "2026-11-02T10:00:00Z",
            "covers_controls": [
              "basel_bcbs239:P1.1",
              "basel_bcbs239:P2.1",
              "basel_bcbs239:P3.1",
              "basel_bcbs239:P4.1"
            ]
          },
          {
            "evidence_id": "ev-aggregation-report",
            "kind": "report",
            "sha256": "edf15eb31fde6b6b889f74dd3c565d5ed163527018c0378e59b9fb1859ccd25f",
            "collected_at": "2026-12-01T10:00:00Z",
            "covers_controls": [
              "basel_bcbs239:P1.2",
              "basel_bcbs239:P2.2",
              "basel_bcbs239:P3.2",
              "basel_bcbs239:P4.2"
            ]
          },
          {
            "evidence_id": "ev-reconciliation-log",
            "kind": "log",
            "sha256": "b2e661179da7bcb24ae009cee2cfd35b0c9eb6b666fa8486981ad143b4f41748",
            "collected_at": "2025-06-01T10:00:00Z",
            "covers_controls": [
              "basel_bcbs239:P1.2",
              "basel_bcbs239:P2.2",
              "basel_bcbs239:P3.2",
              "basel_bcbs239:P4.2"
            ]
          }
        ]
      }
    ]
  },
  screen_procurement_awards: {
    "type": "object",
    "properties": {
      "screen_id": {
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
      },
      "currency": {
        "type": "string",
        "pattern": "^[A-Z]{3}$",
        "description": "ISO 4217 code. Amounts are taken in its minor units and never converted."
      },
      "approval_threshold_minor_units": {
        "type": "integer",
        "minimum": 1,
        "maximum": 9007199254740991
      },
      "records": {
        "type": "array",
        "minItems": 10,
        "maxItems": 512,
        "items": {
          "type": "object",
          "properties": {
            "invoice_id": {
              "type": "string",
              "minLength": 1,
              "maxLength": 128,
              "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
            },
            "vendor_id": {
              "type": "string",
              "minLength": 1,
              "maxLength": 128,
              "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
            },
            "amount_minor_units": {
              "type": "integer",
              "minimum": 1,
              "maximum": 9007199254740991
            },
            "award_seq": {
              "type": "integer",
              "minimum": 0,
              "maximum": 9007199254740991
            },
            "is_recompete": {
              "type": "boolean"
            },
            "connected_group": {
              "type": "string",
              "minLength": 1,
              "maxLength": 128,
              "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
              "description": "A group the caller knows the vendor to belong to. A vendor carries one group at most."
            }
          },
          "required": [
            "invoice_id",
            "vendor_id",
            "amount_minor_units",
            "award_seq",
            "is_recompete"
          ],
          "additionalProperties": false
        }
      }
    },
    "required": [
      "screen_id",
      "currency",
      "records"
    ],
    "additionalProperties": false,
    "examples": [
      {
        "screen_id": "screen-2026-q4",
        "currency": "GBP",
        "approval_threshold_minor_units": 500000,
        "records": [
          {
            "invoice_id": "inv-2026-1001",
            "vendor_id": "vendor-a",
            "amount_minor_units": 184500,
            "award_seq": 1,
            "is_recompete": true
          },
          {
            "invoice_id": "inv-2026-1002",
            "vendor_id": "vendor-b",
            "amount_minor_units": 92300,
            "award_seq": 2,
            "is_recompete": false
          },
          {
            "invoice_id": "inv-2026-1003",
            "vendor_id": "vendor-c",
            "amount_minor_units": 47800,
            "award_seq": 3,
            "is_recompete": false
          },
          {
            "invoice_id": "inv-2026-1004",
            "vendor_id": "vendor-d",
            "amount_minor_units": 312000,
            "award_seq": 4,
            "is_recompete": true
          },
          {
            "invoice_id": "inv-2026-1005",
            "vendor_id": "vendor-e",
            "amount_minor_units": 21950,
            "award_seq": 5,
            "is_recompete": false
          },
          {
            "invoice_id": "inv-2026-1006",
            "vendor_id": "vendor-f",
            "amount_minor_units": 158400,
            "award_seq": 6,
            "is_recompete": false
          },
          {
            "invoice_id": "inv-2026-1007",
            "vendor_id": "vendor-g",
            "amount_minor_units": 66700,
            "award_seq": 7,
            "is_recompete": true
          },
          {
            "invoice_id": "inv-2026-1008",
            "vendor_id": "vendor-h",
            "amount_minor_units": 239900,
            "award_seq": 8,
            "is_recompete": false
          },
          {
            "invoice_id": "inv-2026-1009",
            "vendor_id": "vendor-i",
            "amount_minor_units": 105250,
            "award_seq": 9,
            "is_recompete": false
          },
          {
            "invoice_id": "inv-2026-1010",
            "vendor_id": "vendor-j",
            "amount_minor_units": 73600,
            "award_seq": 10,
            "is_recompete": true
          },
          {
            "invoice_id": "inv-2026-1011",
            "vendor_id": "vendor-a",
            "amount_minor_units": 128800,
            "award_seq": 11,
            "is_recompete": false
          },
          {
            "invoice_id": "inv-2026-1012",
            "vendor_id": "vendor-b",
            "amount_minor_units": 54300,
            "award_seq": 12,
            "is_recompete": false
          }
        ]
      },
      {
        "screen_id": "screen-2026-q4-b",
        "currency": "GBP",
        "approval_threshold_minor_units": 50000,
        "records": [
          {
            "invoice_id": "inv-2026-1001",
            "vendor_id": "vendor-a",
            "amount_minor_units": 184500,
            "award_seq": 1,
            "is_recompete": true
          },
          {
            "invoice_id": "inv-2026-1002",
            "vendor_id": "vendor-b",
            "amount_minor_units": 92300,
            "award_seq": 2,
            "is_recompete": false
          },
          {
            "invoice_id": "inv-2026-1003",
            "vendor_id": "vendor-c",
            "amount_minor_units": 47800,
            "award_seq": 3,
            "is_recompete": false
          },
          {
            "invoice_id": "inv-2026-1004",
            "vendor_id": "vendor-d",
            "amount_minor_units": 312000,
            "award_seq": 4,
            "is_recompete": true
          },
          {
            "invoice_id": "inv-2026-1005",
            "vendor_id": "vendor-k",
            "amount_minor_units": 49800,
            "award_seq": 5,
            "is_recompete": false
          },
          {
            "invoice_id": "inv-2026-1006",
            "vendor_id": "vendor-k",
            "amount_minor_units": 49500,
            "award_seq": 6,
            "is_recompete": false
          },
          {
            "invoice_id": "inv-2026-1007",
            "vendor_id": "vendor-k",
            "amount_minor_units": 48900,
            "award_seq": 7,
            "is_recompete": true
          },
          {
            "invoice_id": "inv-2026-1008",
            "vendor_id": "vendor-h",
            "amount_minor_units": 239900,
            "award_seq": 8,
            "is_recompete": false
          },
          {
            "invoice_id": "inv-2026-1009",
            "vendor_id": "vendor-i",
            "amount_minor_units": 105250,
            "award_seq": 9,
            "is_recompete": false
          },
          {
            "invoice_id": "inv-2026-1009",
            "vendor_id": "vendor-j",
            "amount_minor_units": 73600,
            "award_seq": 10,
            "is_recompete": true
          },
          {
            "invoice_id": "inv-2026-1011",
            "vendor_id": "vendor-a",
            "amount_minor_units": 128800,
            "award_seq": 11,
            "is_recompete": false
          },
          {
            "invoice_id": "inv-2026-1012",
            "vendor_id": "vendor-b",
            "amount_minor_units": 54300,
            "award_seq": 12,
            "is_recompete": false
          }
        ]
      }
    ]
  },
  monitor_optimality_drift: {
    "type": "object",
    "properties": {
      "monitor_id": {
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
      },
      "mode": {
        "enum": [
          "cusum_drift",
          "lp_optimality",
          "combined"
        ]
      },
      "cusum": {
        "type": "object",
        "properties": {
          "scale_denom": {
            "type": "integer",
            "minimum": 1,
            "maximum": 1000000000000,
            "default": 10000
          },
          "baseline": {
            "type": "integer",
            "minimum": -9007199254740991,
            "maximum": 9007199254740991
          },
          "slack": {
            "type": "integer",
            "minimum": 0,
            "maximum": 9007199254740991
          },
          "drift_threshold": {
            "type": "integer",
            "minimum": 1,
            "maximum": 9007199254740991
          },
          "intrusion_threshold": {
            "type": "integer",
            "minimum": 1,
            "maximum": 9007199254740991
          },
          "observations": {
            "type": "array",
            "minItems": 1,
            "maxItems": 256,
            "items": {
              "type": "object",
              "properties": {
                "seq": {
                  "type": "integer",
                  "minimum": 0,
                  "maximum": 9007199254740991,
                  "description": "Strictly greater than the seq before it."
                },
                "residual": {
                  "type": "integer",
                  "minimum": -9007199254740991,
                  "maximum": 9007199254740991
                },
                "intrusion": {
                  "type": "integer",
                  "minimum": 0,
                  "maximum": 9007199254740991,
                  "description": "Needs intrusion_threshold."
                }
              },
              "required": [
                "seq",
                "residual"
              ],
              "additionalProperties": false
            }
          }
        },
        "required": [
          "baseline",
          "slack",
          "drift_threshold",
          "observations"
        ],
        "additionalProperties": false,
        "description": "For cusum_drift and combined."
      },
      "lp": {
        "type": "object",
        "properties": {
          "scale_denom": {
            "type": "integer",
            "minimum": 1,
            "maximum": 1000000000000,
            "default": 1
          },
          "c": {
            "type": "array",
            "minItems": 1,
            "maxItems": 32,
            "items": {
              "type": "integer",
              "minimum": -9007199254740991,
              "maximum": 9007199254740991
            }
          },
          "b": {
            "type": "array",
            "minItems": 1,
            "maxItems": 32,
            "items": {
              "type": "integer",
              "minimum": -9007199254740991,
              "maximum": 9007199254740991
            }
          },
          "a_rows": {
            "type": "array",
            "minItems": 1,
            "maxItems": 32,
            "items": {
              "type": "array",
              "minItems": 1,
              "maxItems": 32,
              "items": {
                "type": "integer",
                "minimum": -9007199254740991,
                "maximum": 9007199254740991
              }
            },
            "description": "One row for each entry of b, each with one entry for each entry of c."
          },
          "x": {
            "type": "array",
            "minItems": 1,
            "maxItems": 32,
            "items": {
              "type": "integer",
              "minimum": -9007199254740991,
              "maximum": 9007199254740991
            },
            "description": "The primal solution in units of 1 / scale_denom, one entry for each entry of c."
          },
          "y": {
            "type": "array",
            "minItems": 1,
            "maxItems": 32,
            "items": {
              "type": "integer",
              "minimum": -9007199254740991,
              "maximum": 9007199254740991
            },
            "description": "The dual solution in units of 1 / scale_denom, one entry for each entry of b."
          },
          "max_duality_gap": {
            "type": "integer",
            "minimum": 0,
            "maximum": 9007199254740991,
            "default": 0
          }
        },
        "required": [
          "c",
          "b",
          "a_rows",
          "x",
          "y"
        ],
        "additionalProperties": false,
        "description": "For lp_optimality and combined."
      }
    },
    "required": [
      "monitor_id",
      "mode"
    ],
    "additionalProperties": false,
    "examples": [
      {
        "monitor_id": "sched-cert-2026-12",
        "mode": "combined",
        "cusum": {
          "baseline": 1000,
          "slack": 50,
          "drift_threshold": 500,
          "intrusion_threshold": 2000,
          "observations": [
            {
              "seq": 1,
              "residual": 1010,
              "intrusion": 120
            },
            {
              "seq": 2,
              "residual": 990,
              "intrusion": 95
            },
            {
              "seq": 3,
              "residual": 1030,
              "intrusion": 140
            },
            {
              "seq": 4,
              "residual": 980,
              "intrusion": 110
            },
            {
              "seq": 5,
              "residual": 1005,
              "intrusion": 100
            }
          ]
        },
        "lp": {
          "c": [
            3,
            2
          ],
          "b": [
            4,
            6
          ],
          "a_rows": [
            [
              1,
              1
            ],
            [
              1,
              3
            ]
          ],
          "x": [
            4,
            0
          ],
          "y": [
            3,
            0
          ]
        }
      },
      {
        "monitor_id": "sched-cert-2026-12b",
        "mode": "lp_optimality",
        "lp": {
          "c": [
            3,
            2
          ],
          "b": [
            4,
            6
          ],
          "a_rows": [
            [
              1,
              1
            ],
            [
              1,
              3
            ]
          ],
          "x": [
            5,
            0
          ],
          "y": [
            3,
            0
          ]
        }
      }
    ]
  },
  reconcile_shadow_ai: {
    "type": "object",
    "properties": {
      "reconciliation_id": {
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
        "not": {
          "type": "string",
          "anyOf": [
            {
              "pattern": "[0-9]{1,3}(?:\\.[0-9]{1,3}){3}"
            },
            {
              "pattern": "::"
            },
            {
              "pattern": "[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){7}"
            }
          ]
        },
        "description": "A region, system or reconciliation identifier. It may not hold an IP address literal anywhere in it: no four groups of one to three digits joined by dots, no \"::\" and no eight groups of one to four hex digits joined by colons."
      },
      "evaluated_at": {
        "type": "string",
        "format": "date-time",
        "maxLength": 24,
        "pattern": "^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\\.[0-9]{1,3})?Z$",
        "description": "A UTC instant ending in Z with at most three fraction digits. The day must exist: 30 February is refused rather than read as a day in March."
      },
      "declared_systems": {
        "type": "array",
        "minItems": 0,
        "maxItems": 128,
        "items": {
          "type": "object",
          "properties": {
            "system_id": {
              "type": "string",
              "minLength": 1,
              "maxLength": 128,
              "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
              "not": {
                "type": "string",
                "anyOf": [
                  {
                    "pattern": "[0-9]{1,3}(?:\\.[0-9]{1,3}){3}"
                  },
                  {
                    "pattern": "::"
                  },
                  {
                    "pattern": "[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){7}"
                  }
                ]
              },
              "description": "A region, system or reconciliation identifier. It may not hold an IP address literal anywhere in it: no four groups of one to three digits joined by dots, no \"::\" and no eight groups of one to four hex digits joined by colons."
            },
            "provider": {
              "type": "string",
              "minLength": 1,
              "maxLength": 64,
              "pattern": "^[a-z0-9][a-z0-9._-]{0,63}$",
              "not": {
                "type": "string",
                "anyOf": [
                  {
                    "pattern": "[0-9]{1,3}(?:\\.[0-9]{1,3}){3}"
                  },
                  {
                    "pattern": "::"
                  },
                  {
                    "pattern": "[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){7}"
                  }
                ]
              },
              "description": "A provider slug: lower-case letters, digits, dots, hyphens and underscores. It may not hold an IP address literal anywhere in it: no four groups of one to three digits joined by dots, no \"::\" and no eight groups of one to four hex digits joined by colons."
            },
            "endpoint_host": {
              "type": "string",
              "maxLength": 253,
              "pattern": "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\\.[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$",
              "not": {
                "type": "string",
                "anyOf": [
                  {
                    "pattern": "[0-9]{1,3}(?:\\.[0-9]{1,3}){3}"
                  },
                  {
                    "pattern": "::"
                  },
                  {
                    "pattern": "[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){7}"
                  }
                ]
              },
              "description": "A lower-case DNS host name of two or more labels whose last label begins with a letter. It may not hold an IP address literal anywhere in it: no four groups of one to three digits joined by dots, no \"::\" and no eight groups of one to four hex digits joined by colons."
            },
            "approved_models": {
              "type": "array",
              "minItems": 0,
              "maxItems": 64,
              "items": {
                "type": "string",
                "minLength": 1,
                "maxLength": 96,
                "pattern": "^[A-Za-z0-9][A-Za-z0-9._:/-]{0,95}$",
                "not": {
                  "type": "string",
                  "anyOf": [
                    {
                      "pattern": "[0-9]{1,3}(?:\\.[0-9]{1,3}){3}"
                    },
                    {
                      "pattern": "::"
                    },
                    {
                      "pattern": "[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){7}"
                    }
                  ]
                },
                "description": "A model token: letters, digits, dots, colons, slashes, hyphens and underscores, without a space or an @. It may not hold an IP address literal anywhere in it: no four groups of one to three digits joined by dots, no \"::\" and no eight groups of one to four hex digits joined by colons."
              },
              "uniqueItems": true
            },
            "allowed_regions": {
              "type": "array",
              "minItems": 0,
              "maxItems": 32,
              "items": {
                "type": "string",
                "minLength": 1,
                "maxLength": 128,
                "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
                "not": {
                  "type": "string",
                  "anyOf": [
                    {
                      "pattern": "[0-9]{1,3}(?:\\.[0-9]{1,3}){3}"
                    },
                    {
                      "pattern": "::"
                    },
                    {
                      "pattern": "[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){7}"
                    }
                  ]
                },
                "description": "A region, system or reconciliation identifier. It may not hold an IP address literal anywhere in it: no four groups of one to three digits joined by dots, no \"::\" and no eight groups of one to four hex digits joined by colons."
              },
              "uniqueItems": true
            },
            "status": {
              "enum": [
                "active",
                "retired",
                "suspended"
              ]
            },
            "attestation_expires_at": {
              "type": "string",
              "format": "date-time",
              "maxLength": 24,
              "pattern": "^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\\.[0-9]{1,3})?Z$",
              "description": "A UTC instant ending in Z with at most three fraction digits. The day must exist: 30 February is refused rather than read as a day in March."
            }
          },
          "required": [
            "system_id",
            "provider",
            "endpoint_host",
            "approved_models",
            "allowed_regions",
            "status"
          ],
          "additionalProperties": false
        }
      },
      "observed_events": {
        "type": "array",
        "minItems": 1,
        "maxItems": 512,
        "items": {
          "type": "object",
          "properties": {
            "event_id": {
              "type": "string",
              "minLength": 1,
              "maxLength": 128,
              "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
              "description": "Refuses a repeated event. It is never repeated in the receipt."
            },
            "provider": {
              "type": "string",
              "minLength": 1,
              "maxLength": 64,
              "pattern": "^[a-z0-9][a-z0-9._-]{0,63}$",
              "not": {
                "type": "string",
                "anyOf": [
                  {
                    "pattern": "[0-9]{1,3}(?:\\.[0-9]{1,3}){3}"
                  },
                  {
                    "pattern": "::"
                  },
                  {
                    "pattern": "[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){7}"
                  }
                ]
              },
              "description": "A provider slug: lower-case letters, digits, dots, hyphens and underscores. It may not hold an IP address literal anywhere in it: no four groups of one to three digits joined by dots, no \"::\" and no eight groups of one to four hex digits joined by colons."
            },
            "endpoint_host": {
              "type": "string",
              "maxLength": 253,
              "pattern": "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\\.[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$",
              "not": {
                "type": "string",
                "anyOf": [
                  {
                    "pattern": "[0-9]{1,3}(?:\\.[0-9]{1,3}){3}"
                  },
                  {
                    "pattern": "::"
                  },
                  {
                    "pattern": "[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){7}"
                  }
                ]
              },
              "description": "A lower-case DNS host name of two or more labels whose last label begins with a letter. It may not hold an IP address literal anywhere in it: no four groups of one to three digits joined by dots, no \"::\" and no eight groups of one to four hex digits joined by colons."
            },
            "model": {
              "type": "string",
              "minLength": 1,
              "maxLength": 96,
              "pattern": "^[A-Za-z0-9][A-Za-z0-9._:/-]{0,95}$",
              "not": {
                "type": "string",
                "anyOf": [
                  {
                    "pattern": "[0-9]{1,3}(?:\\.[0-9]{1,3}){3}"
                  },
                  {
                    "pattern": "::"
                  },
                  {
                    "pattern": "[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){7}"
                  }
                ]
              },
              "description": "A model token: letters, digits, dots, colons, slashes, hyphens and underscores, without a space or an @. It may not hold an IP address literal anywhere in it: no four groups of one to three digits joined by dots, no \"::\" and no eight groups of one to four hex digits joined by colons."
            },
            "region": {
              "type": "string",
              "minLength": 1,
              "maxLength": 128,
              "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
              "not": {
                "type": "string",
                "anyOf": [
                  {
                    "pattern": "[0-9]{1,3}(?:\\.[0-9]{1,3}){3}"
                  },
                  {
                    "pattern": "::"
                  },
                  {
                    "pattern": "[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){7}"
                  }
                ]
              },
              "description": "A region, system or reconciliation identifier. It may not hold an IP address literal anywhere in it: no four groups of one to three digits joined by dots, no \"::\" and no eight groups of one to four hex digits joined by colons."
            },
            "request_count": {
              "type": "integer",
              "minimum": 1,
              "maximum": 9007199254740991
            },
            "observed_at": {
              "type": "string",
              "format": "date-time",
              "maxLength": 24,
              "pattern": "^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\\.[0-9]{1,3})?Z$",
              "description": "Not later than evaluated_at."
            },
            "actor_hash": {
              "type": "string",
              "pattern": "^[a-f0-9]{64}$",
              "description": "The SHA-256 of an actor identifier. A raw identifier is refused."
            }
          },
          "required": [
            "event_id",
            "provider",
            "endpoint_host",
            "request_count",
            "observed_at"
          ],
          "additionalProperties": false
        }
      }
    },
    "required": [
      "reconciliation_id",
      "evaluated_at",
      "declared_systems",
      "observed_events"
    ],
    "additionalProperties": false,
    "examples": [
      {
        "reconciliation_id": "recon-2026-12-23",
        "evaluated_at": "2026-12-24T12:00:00Z",
        "declared_systems": [
          {
            "system_id": "support-assistant",
            "provider": "model-vendor-a",
            "endpoint_host": "api.vendor-a.example.net",
            "approved_models": [
              "assist-large-2026-10"
            ],
            "allowed_regions": [
              "eu-west-1"
            ],
            "status": "active",
            "attestation_expires_at": "2027-03-31T00:00:00Z"
          },
          {
            "system_id": "claims-triage",
            "provider": "model-vendor-b",
            "endpoint_host": "inference.vendor-b.example.org",
            "approved_models": [
              "triage-small-3"
            ],
            "allowed_regions": [
              "eu-central-1",
              "eu-west-2"
            ],
            "status": "active",
            "attestation_expires_at": "2027-01-15T00:00:00Z"
          }
        ],
        "observed_events": [
          {
            "event_id": "evt-0001",
            "provider": "model-vendor-a",
            "endpoint_host": "api.vendor-a.example.net",
            "model": "assist-large-2026-10",
            "region": "eu-west-1",
            "request_count": 1840,
            "observed_at": "2026-12-23T08:00:00Z",
            "actor_hash": "14cc8ce97e78257dfaecd0e8cab2a1a2c1c1c9c4b9e0cccb9889e61938dec35e"
          },
          {
            "event_id": "evt-0002",
            "provider": "model-vendor-b",
            "endpoint_host": "inference.vendor-b.example.org",
            "model": "triage-small-3",
            "region": "eu-west-2",
            "request_count": 312,
            "observed_at": "2026-12-23T09:30:00Z",
            "actor_hash": "93851679e2c8606cc56883f0310fd91f87b3afa3e22d76dd89a89f2f4bbb3cf1"
          }
        ]
      },
      {
        "reconciliation_id": "recon-2026-12-23b",
        "evaluated_at": "2026-12-24T12:00:00Z",
        "declared_systems": [
          {
            "system_id": "support-assistant",
            "provider": "model-vendor-a",
            "endpoint_host": "api.vendor-a.example.net",
            "approved_models": [
              "assist-large-2026-10"
            ],
            "allowed_regions": [
              "eu-west-1"
            ],
            "status": "active",
            "attestation_expires_at": "2027-03-31T00:00:00Z"
          },
          {
            "system_id": "claims-triage",
            "provider": "model-vendor-b",
            "endpoint_host": "inference.vendor-b.example.org",
            "approved_models": [
              "triage-small-3"
            ],
            "allowed_regions": [
              "eu-central-1",
              "eu-west-2"
            ],
            "status": "active",
            "attestation_expires_at": "2027-01-15T00:00:00Z"
          }
        ],
        "observed_events": [
          {
            "event_id": "evt-0001",
            "provider": "model-vendor-a",
            "endpoint_host": "api.vendor-a.example.net",
            "model": "assist-large-2026-10",
            "region": "eu-west-1",
            "request_count": 1840,
            "observed_at": "2026-12-23T08:00:00Z",
            "actor_hash": "14cc8ce97e78257dfaecd0e8cab2a1a2c1c1c9c4b9e0cccb9889e61938dec35e"
          },
          {
            "event_id": "evt-0002",
            "provider": "model-vendor-b",
            "endpoint_host": "inference.vendor-b.example.org",
            "model": "triage-small-3",
            "region": "eu-west-2",
            "request_count": 312,
            "observed_at": "2026-12-23T09:30:00Z",
            "actor_hash": "93851679e2c8606cc56883f0310fd91f87b3afa3e22d76dd89a89f2f4bbb3cf1"
          },
          {
            "event_id": "evt-0003",
            "provider": "model-vendor-c",
            "endpoint_host": "chat.vendor-c.example.com",
            "request_count": 57,
            "observed_at": "2026-12-23T11:15:00Z",
            "actor_hash": "e16f22b1f2e4472c6d136dcbeb49b9171f1766185486f2d08751aaedb4d955a4"
          }
        ]
      }
    ]
  },
  assemble_board_pack: {
    "type": "object",
    "properties": {
      "organisation_id": {
        "type": "string",
        "minLength": 1,
        "maxLength": 128,
        "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
      },
      "period": {
        "type": "string",
        "pattern": "^20[2-9][0-9]-(?:0[1-9]|1[0-2])$",
        "description": "A month written YYYY-MM, from 2020 to 2099."
      },
      "evaluated_at": {
        "type": "string",
        "format": "date-time",
        "maxLength": 24,
        "pattern": "^[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\\.[0-9]{1,3})?Z$",
        "description": "Not later than the time the API receives the request. A later one is refused with HTTP 422 future_evaluated_at_not_allowed."
      },
      "audience_tier": {
        "enum": [
          "board",
          "reviewer",
          "developer"
        ]
      },
      "coverage": {
        "type": "object",
        "properties": {
          "assessed_hosts": {
            "type": "integer",
            "minimum": 0,
            "maximum": 9007199254740991
          },
          "total_fleet_hosts": {
            "type": "integer",
            "minimum": 0,
            "maximum": 9007199254740991
          },
          "going_dark_hosts": {
            "type": "integer",
            "minimum": 0,
            "maximum": 9007199254740991
          },
          "blind_spots": {
            "type": "array",
            "minItems": 0,
            "maxItems": 64,
            "items": {
              "type": "object",
              "properties": {
                "scope": {
                  "type": "string",
                  "minLength": 1,
                  "maxLength": 256,
                  "pattern": "^[^\\u0000-\\u001f\\u007f]+$"
                },
                "reason": {
                  "type": "string",
                  "minLength": 1,
                  "maxLength": 512,
                  "pattern": "^[^\\u0000-\\u001f\\u007f]+$"
                }
              },
              "required": [
                "scope",
                "reason"
              ],
              "additionalProperties": false
            }
          }
        },
        "required": [
          "assessed_hosts",
          "total_fleet_hosts",
          "going_dark_hosts",
          "blind_spots"
        ],
        "additionalProperties": false
      },
      "clause_observations": {
        "type": "array",
        "minItems": 1,
        "maxItems": 64,
        "items": {
          "type": "object",
          "properties": {
            "clause_id": {
              "type": "string",
              "minLength": 1,
              "maxLength": 128,
              "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
            },
            "framework_id": {
              "type": "string",
              "minLength": 1,
              "maxLength": 128,
              "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
            },
            "status": {
              "enum": [
                "evidenced",
                "partially_evidenced",
                "not_assessed",
                "gap_observed"
              ]
            },
            "observed_units": {
              "type": "integer",
              "minimum": 0,
              "maximum": 9007199254740991
            },
            "total_units": {
              "type": "integer",
              "minimum": 0,
              "maximum": 9007199254740991
            },
            "not_assessed_reason": {
              "type": "string",
              "maxLength": 512,
              "anyOf": [
                {
                  "maxLength": 0
                },
                {
                  "pattern": "^[^\\u0000-\\u001f\\u007f]+$"
                }
              ]
            }
          },
          "required": [
            "clause_id",
            "framework_id",
            "status",
            "observed_units",
            "total_units"
          ],
          "additionalProperties": false
        }
      },
      "negative_space_declarations": {
        "type": "array",
        "minItems": 0,
        "maxItems": 64,
        "items": {
          "type": "object",
          "properties": {
            "constraint_id": {
              "type": "string",
              "minLength": 1,
              "maxLength": 128,
              "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
            },
            "category": {
              "type": "string",
              "minLength": 1,
              "maxLength": 128,
              "pattern": "^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
            },
            "statement": {
              "type": "string",
              "minLength": 1,
              "maxLength": 1024,
              "pattern": "^[^\\u0000-\\u001f\\u007f]+$"
            },
            "backing_reference": {
              "type": "string",
              "minLength": 1,
              "maxLength": 512,
              "pattern": "^[^\\u0000-\\u001f\\u007f]+$"
            },
            "theorem_ref": {
              "type": "string",
              "minLength": 1,
              "maxLength": 512,
              "pattern": "^[^\\u0000-\\u001f\\u007f]+$"
            }
          },
          "required": [
            "constraint_id",
            "category",
            "statement"
          ],
          "additionalProperties": false
        }
      }
    },
    "required": [
      "organisation_id",
      "period",
      "evaluated_at",
      "audience_tier",
      "coverage",
      "clause_observations",
      "negative_space_declarations"
    ],
    "additionalProperties": false,
    "examples": [
      {
        "organisation_id": "org-northwind",
        "period": "2026-11",
        "evaluated_at": "2026-12-05T09:00:00Z",
        "audience_tier": "board",
        "coverage": {
          "assessed_hosts": 40,
          "total_fleet_hosts": 40,
          "going_dark_hosts": 0,
          "blind_spots": []
        },
        "clause_observations": [
          {
            "clause_id": "A.8.15",
            "framework_id": "iso_27001",
            "status": "evidenced",
            "observed_units": 40,
            "total_units": 40
          },
          {
            "clause_id": "A.8.16",
            "framework_id": "iso_27001",
            "status": "evidenced",
            "observed_units": 40,
            "total_units": 40
          },
          {
            "clause_id": "Art.12",
            "framework_id": "eu_ai_act",
            "status": "evidenced",
            "observed_units": 12,
            "total_units": 12
          }
        ],
        "negative_space_declarations": [
          {
            "constraint_id": "no-training-on-customer-data",
            "category": "data_use",
            "statement": "Customer records are never used to train a shared model.",
            "backing_reference": "policy DP-04 section 3",
            "theorem_ref": "egress-guard invariant 7"
          },
          {
            "constraint_id": "no-cross-tenant-reads",
            "category": "isolation",
            "statement": "No tenant can read the ledger of another tenant.",
            "backing_reference": "isolation test suite run 2026-11-30"
          }
        ]
      },
      {
        "organisation_id": "org-northwind",
        "period": "2026-11",
        "evaluated_at": "2026-12-05T09:00:00Z",
        "audience_tier": "reviewer",
        "coverage": {
          "assessed_hosts": 40,
          "total_fleet_hosts": 40,
          "going_dark_hosts": 0,
          "blind_spots": []
        },
        "clause_observations": [
          {
            "clause_id": "A.8.15",
            "framework_id": "iso_27001",
            "status": "evidenced",
            "observed_units": 40,
            "total_units": 40
          },
          {
            "clause_id": "A.8.16",
            "framework_id": "iso_27001",
            "status": "evidenced",
            "observed_units": 38,
            "total_units": 40
          },
          {
            "clause_id": "Art.12",
            "framework_id": "eu_ai_act",
            "status": "evidenced",
            "observed_units": 12,
            "total_units": 12
          }
        ],
        "negative_space_declarations": [
          {
            "constraint_id": "no-training-on-customer-data",
            "category": "data_use",
            "statement": "Customer records are never used to train a shared model.",
            "backing_reference": "policy DP-04 section 3",
            "theorem_ref": "egress-guard invariant 7"
          },
          {
            "constraint_id": "no-cross-tenant-reads",
            "category": "isolation",
            "statement": "No tenant can read the ledger of another tenant.",
            "backing_reference": "isolation test suite run 2026-11-30"
          }
        ]
      }
    ]
  },
  verify_snomed_subsumption: {
    ...record({
      query_id: identifierText,
      edition_id: identifierText,
      concept_id: conceptSctid,
      target_root_id: conceptSctid,
      licence_ref: { ...lineOf(128), allOf: [{ pattern: '\\S' }], description: 'Opaque, non-personal licence reference.' },
      expected_snapshot_sha256: { type: 'string', pattern: '^[0-9a-f]{64}$' },
      concept_graph: record({
        effective_time: snomedDate,
        concepts: listOf(record({
          concept_id: conceptSctid, active: flag, parents: listOf(conceptSctid, 64),
        }, ['concept_id', 'active']), 4096, 1),
      }, ['concepts']),
      rf2_snapshot: record({
        concepts_tsv: rf2Text('id\teffectiveTime\tactive\tmoduleId\tdefinitionStatusId', '1 to 4096'),
        relationships_tsv: rf2Text('id\teffectiveTime\tactive\tmoduleId\tsourceId\tdestinationId\trelationshipGroup\ttypeId\tcharacteristicTypeId\tmodifierId', '0 to 16384'),
        characteristic_type_id: conceptSctid,
      }, ['concepts_tsv', 'relationships_tsv']),
    }, ['query_id', 'edition_id', 'concept_id', 'target_root_id']),
    oneOf: [{ required: ['concept_graph'] }, { required: ['rf2_snapshot'] }],
    examples: [
      {
        "query_id": "synthetic-ancestry",
        "edition_id": "synthetic",
        "concept_id": "102002",
        "target_root_id": "100005",
        "expected_snapshot_sha256": "b3dffb57c1dfc7fe82b120ca312516beba0d820125131ffb55e5e33e708df930",
        "concept_graph": {
          "effective_time": "20260101",
          "concepts": [
            { "concept_id": "100005", "active": true },
            { "concept_id": "101009", "active": true, "parents": ["100005"] },
            { "concept_id": "102002", "active": true, "parents": ["101009"] }
          ]
        }
      },
      {
        "query_id": "synthetic-duplicate-parent",
        "edition_id": "synthetic",
        "concept_id": "101009",
        "target_root_id": "100005",
        "concept_graph": {
          "effective_time": "20260101",
          "concepts": [
            { "concept_id": "100005", "active": true },
            { "concept_id": "101009", "active": true, "parents": ["100005", "100005"] }
          ]
        }
      }
    ],
  },
  ...Object.fromEntries(DOMAIN_WRITES.map(op => [op.tool, op.documentSchema])),
});
