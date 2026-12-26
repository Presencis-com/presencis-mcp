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
});
