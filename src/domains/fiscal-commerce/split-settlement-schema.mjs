import { IDENTIFIER_PATTERN, SUPPORTED_CURRENCIES } from './obligation-netting-schema.mjs';

const SHA256_PATTERN = '^[a-f0-9]{64}$';
export const API = 'split_settlement';
export const PATH = '/v1/finance/split-settlement';
export const SCHEMA = 'presencis-split-settlement-v1';
export const PARSE = Object.freeze({
  exactNumbers: true, exactIntCode: 'invalid_split_settlement_request', responseExactNumbers: true,
});
export const BPS = 10_000n;
const MAX_LINES = 64;
const MAX_RULES = 64;
const MAX_RECIPIENTS = 16;
const MAX_DENY = 64;
const MAX_LINE_MINOR = 10_000_000_000_000;
const MAX_LINE_GROSS = 15_000_000_000_000;
export const MAX_TOTAL_MINOR = 900_000_000_000_000;
const MAX_SAFE = Number.MAX_SAFE_INTEGER;
const MAX_VAT_BPS = 5_000;
const MAX_LEGS = 1_024;

const TAX_MODES = ['tax_inclusive', 'tax_exclusive'];
export const POLICIES = ['largest_remainder', 'carry_remainder'];
export const ROLE_CLASSES = {
  seller: ['seller_payout'],
  platform_fee: ['fee_ledger', 'software_invoice'],
  affiliate: ['affiliate_payout'],
  tax_remittance: ['tax_account'],
  withholding_tax: ['withholding_account'],
};
export const INCOME_ROLES = ['seller', 'platform_fee', 'affiliate'];
const ROLES = Object.keys(ROLE_CLASSES);
export const CUSTODIAL_CLASSES = ['custodial_bank', 'custodial_chain', 'custodial_connected'];
const CLASSES = [...Object.values(ROLE_CLASSES).flat(), ...CUSTODIAL_CLASSES];
export const FINDINGS = [
  'custodial_payee', 'deny_list_match', 'payee_class_mismatch', 'payee_role_conflict', 'refund_exceeds_order',
];
const VERDICTS = ['split_calculated', 'custodial_payee_blocked', 'refund_exceeds_order'];
const KEYED_GRADES = ['sandbox_key', 'test_billing_sandbox', 'licensed_tier1'];
export const HONESTY = 'This calculation uses the order, rates, payee details, past refunds and rounding balances you supplied. It does not confirm tax duties, account ownership, past payments or those balances. It does not start payments, send refunds, hold money or provide escrow. A blocked result gives no payment instructions.';

const integer = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const array = (items, minItems, maxItems) => ({ type: 'array', items, minItems, maxItems });
const record = (properties, required = Object.keys(properties)) =>
  ({ type: 'object', properties, required, additionalProperties: false });
const nullable = schema => ({ anyOf: [schema, { type: 'null' }] });
const choice = values => ({ type: 'string', enum: values });
const fixed = value => ({ type: typeof value, const: value });

const minor = integer(0, MAX_TOTAL_MINOR);
const positive = integer(1, MAX_TOTAL_MINOR);
const lineMinor = integer(0, MAX_LINE_MINOR);
const lineGross = integer(0, MAX_LINE_GROSS);
const bps = integer(0, 10_000);
const rate = integer(0, MAX_VAT_BPS);
const refundMinor = integer(0, MAX_SAFE);
const remainder = integer(0, 9_999);
const digest = { type: 'string', pattern: SHA256_PATTERN, minLength: 64, maxLength: 64 };
const identifier = { type: 'string', pattern: IDENTIFIER_PATTERN, minLength: 1, maxLength: 128 };
const payeeId = { ...identifier, maxLength: 32 };
const currency = choice(SUPPORTED_CURRENCIES);

const recipient = {
  ...record({
    payee_id: payeeId,
    role: choice(ROLES),
    share_bps: bps,
    withholding_bps: bps,
    payee_class: choice(CLASSES),
    custodial: { type: 'boolean', default: false },
  }, ['payee_id', 'role']),
  allOf: [
    { anyOf: [{ properties: { role: { const: 'seller' } } }, { required: ['share_bps'] }] },
    { anyOf: [{ properties: { role: choice(INCOME_ROLES) } }, { not: { required: ['withholding_bps'] } }] },
  ],
};
const rule = record({ rule_id: identifier, recipients: array(recipient, 1, MAX_RECIPIENTS) });
const line = record({
  line_id: identifier,
  amount_minor: lineMinor,
  vat_rate_bps: rate,
  rule_id: identifier,
}, ['line_id', 'amount_minor', 'vat_rate_bps']);

const carry = record({
  rule_id: identifier,
  vat_rate_bps: rate,
  scope_sha256: digest,
  vat_remainder: integer(0, 14_999),
  income_remainders: array(remainder, 0, 15),
  deduction_remainders: array(remainder, 1, 16),
  tax_remainders: array(remainder, 0, 15),
  withholding_remainders: array(remainder, 0, 15),
});

const sample = {
  order_id: 'ord-001',
  currency: 'USD',
  tax_mode: 'tax_inclusive',
  remainder_policy: 'largest_remainder',
  default_rule_id: 'base',
  recipient_rules: [{
    rule_id: 'base',
    recipients: [
      { payee_id: 'S', role: 'seller', withholding_bps: 1000 },
      { payee_id: 'F', role: 'platform_fee', share_bps: 1000 },
      { payee_id: 'A', role: 'affiliate', share_bps: 500 },
      { payee_id: 'T', role: 'tax_remittance', share_bps: 10000 },
      { payee_id: 'W', role: 'withholding_tax', share_bps: 10000 },
    ],
  }],
  lines: [{ line_id: 'L1', amount_minor: 1200, vat_rate_bps: 2000 }],
  prior_refunds_minor: 0,
  requested_refund_minor: 600,
};

const caughtSample = { ...sample, order_id: 'ord-002', custodial_deny_list: ['F'] };

const refundPair = { required: ['prior_refunds_minor', 'requested_refund_minor'] };
export const documentSchema = {
  ...record({
    order_id: identifier,
    currency,
    tax_mode: choice(TAX_MODES),
    remainder_policy: { ...choice(POLICIES), default: 'largest_remainder' },
    default_rule_id: identifier,
    recipient_rules: array(rule, 1, MAX_RULES),
    lines: array(line, 1, MAX_LINES),
    custodial_deny_list: { ...array(payeeId, 0, MAX_DENY), uniqueItems: true },
    carry_remainders_in: array(carry, 0, MAX_LINES),
    prior_refunds_minor: refundMinor,
    requested_refund_minor: refundMinor,
  }, ['order_id', 'currency', 'tax_mode', 'recipient_rules', 'lines']),
  allOf: [
    { anyOf: [{ required: ['default_rule_id'] }, { properties: { lines: { items: { required: ['rule_id'] } } } }] },
    { anyOf: [refundPair, { not: { anyOf: refundPair.required.map(key => ({ required: [key] })) } }] },
    {
      anyOf: [
        { not: { required: ['carry_remainders_in'] } },
        { required: ['remainder_policy'], properties: { remainder_policy: { const: 'carry_remainder' } } },
      ],
    },
  ],
  description: 'Supply one currency and up to 64 order lines. Each line uses its own recipient rule or the default rule. Prices include tax only in tax_inclusive mode. Income shares total 10,000 basis points after any residual seller share. Tax and withholding shares divide their separate totals. Supply both refund amounts together. Carry balances belong to the same currency, rule and tax rate.',
  examples: [sample, caughtSample],
};

const validTenant = value => typeof value === 'string' && !/\p{Surrogate}/u.test(value) &&
  value.length > 0 && [...value].length <= 256;

export function gradeHolds(receipt) {
  const tier = receipt.attestation_tier;
  return receipt.production_audit_eligible === (tier === 'licensed_tier1') &&
    (tier === 'public_sandbox' ? !Object.hasOwn(receipt, 'tenant_id') :
      KEYED_GRADES.includes(tier) && Object.hasOwn(receipt, 'tenant_id') && validTenant(receipt.tenant_id));
}

const normalizedRecipient = record({
  payee_id: payeeId,
  role: choice(ROLES),
  share_bps: bps,
  withholding_bps: bps,
  payee_class: choice(CLASSES),
  custodial: { type: 'boolean' },
});
const normalizedRule = record({ rule_id: identifier, recipients: array(normalizedRecipient, 1, MAX_RECIPIENTS) });
const normalizedLine = record({ line_id: identifier, amount_minor: lineMinor, vat_rate_bps: rate, rule_id: identifier });
const allocation = record({
  payee_id: payeeId, role: choice(ROLES), amount_minor: lineGross, withheld_minor: lineMinor,
});
const lineResult = record({
  line_id: identifier, gross_minor: lineGross, net_minor: lineMinor, vat_minor: lineMinor,
  withholding_minor: lineMinor, allocations: array(allocation, 1, MAX_RECIPIENTS),
});
const payoutLeg = record({ payee_id: payeeId, role: choice(ROLES), amount_minor: positive });
const reversalLeg = record({
  payee_id: payeeId, role: choice(ROLES), original_minor: positive, prior_reversed_minor: minor,
  amount_minor: minor, remaining_minor: minor,
});

export const receiptProperties = {
  order_id: identifier,
  currency,
  minor_unit_exponent: integer(0, 3),
  tax_mode: choice(TAX_MODES),
  remainder_policy: choice(POLICIES),
  line_count: integer(1, MAX_LINES),
  lines: array(normalizedLine, 1, MAX_LINES),
  recipient_rules: array(normalizedRule, 1, MAX_RULES),
  denied_payee_ids: { ...array(payeeId, 0, MAX_DENY), uniqueItems: true },
  carry_remainders_in: array(carry, 0, MAX_LINES),
  carry_remainders_out: array(carry, 0, MAX_LINES),
  prior_refunds_minor: nullable(refundMinor),
  requested_refund_minor: nullable(refundMinor),
  gross_total_minor: minor,
  net_total_minor: minor,
  vat_total_minor: minor,
  withholding_total_minor: nullable(minor),
  payees_total_minor: nullable(minor),
  line_results: array(lineResult, 0, MAX_LINES),
  payout_legs: array(payoutLeg, 0, MAX_LEGS),
  payout_count: integer(0, MAX_LEGS),
  reversal_legs: array(reversalLeg, 0, MAX_LEGS),
  reversal_count: integer(0, MAX_LEGS),
  reversed_total_minor: nullable(minor),
  finding_codes: { ...array(choice(FINDINGS), 0, FINDINGS.length), uniqueItems: true },
  verdict: choice(VERDICTS),
  payment_initiated: fixed(false),
  funds_custodied: fixed(false),
  honesty_boundary: fixed(HONESTY),
};
