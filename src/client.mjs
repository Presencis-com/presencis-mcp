// Hardened HTTPS client for api.presencis.dev with automatic offline Ed25519 + ML-DSA-65
// WebAssembly receipt verification and strict anti-SSRF / credential-isolation invariants.

import { COMPUTE_DOCUMENT_SCHEMAS } from './compute-schemas.mjs';
import {
  CLASSIFICATIONS,
  PACKAGE_VERSION,
  WASM_SHA256,
  canonicalize,
  compareTime,
  computeProvenanceLeafHash,
  decodeStrictBase64,
  isCount,
  isExactNonNegSafeIntegerToken,
  isLowerHex,
  isPlainObject,
  leavesTenant,
  measureLocalWasm,
  parseJsonStrict,
  scrubMapCommitmentError,
  sha256Hex,
  timestamp,
  validateKeysDocument,
  verifyApiReceipt,
  verifyApiTape,
  verifyProvenanceProofReceipt,
  verifyReceiptArtifacts,
  verifyRfc6962AuditPath,
  verifySequentialTape,
} from './verifier.mjs';

function documentHash(doc) {
  return sha256Hex(canonicalize(doc));
}

// Binding every sequential-ledger receipt must satisfy: the requested kind and ledger, and a coherent
// position (seq 1 has no predecessor, every later entry links to one).
function ledgerReceiptError(receipt, { kind, idField, expectedId }) {
  if (receipt.kind !== kind) {
    return `Expected ${kind} receipt, got kind=${String(receipt.kind)}.`;
  }
  if (receipt[idField] !== expectedId) {
    return `Signed ${kind} receipt ${idField} disagrees with requested ${idField}.`;
  }
  if (!Number.isSafeInteger(receipt.seq) || receipt.seq < 1) {
    return `Signed ${kind} receipt seq must be a positive safe integer.`;
  }
  const linked = receipt.seq === 1 ? receipt.chain_prev_sha256 === null : isLowerHex(receipt.chain_prev_sha256, 64);
  return linked ? null : `Signed ${kind} receipt chain_prev_sha256 is inconsistent with seq=${receipt.seq}.`;
}

// What an unsigned API refusal passes on: the error text and its details, which every route of the API sends as a string
// and a list of strings. Nothing vouches for the rest of the body, so none of it is repeated, whatever it holds.
function unsignedApiError({ http_status, data }) {
  const { error, details } = isPlainObject(data) ? data : {};
  const isText = (value) => typeof value === 'string' && value.trim() !== '';
  const validDetails = isText(details) || (Array.isArray(details) && details.every((item) => typeof item === 'string'));
  return {
    ok: false,
    http_status,
    signed: false,
    error: isText(error) ? error : `HTTP ${http_status}`,
    ...(validDetails ? { details } : {}),
  };
}

// The refusal for a receipt or tape that failed its offline check. Nothing vouches for it, so it is reported unsigned and
// no part of it is repeated: not the receipt, the tape, a cursor, or a key ID it named. offline_verification keeps only
// what this client worked out for itself.
function unverifiedRefusal(http_status, verification) {
  const code = verification.code ?? 'verification_failed';
  const reason = verification.reason ?? 'The response failed offline verification.';
  const local = ['index', 'wasmSha256', 'checks'].filter((field) => verification[field] !== undefined);
  return {
    ok: false,
    http_status,
    signed: false,
    code,
    error: reason,
    offline_verification: {
      ok: false, code, reason, ...Object.fromEntries(local.map((field) => [field, verification[field]])),
    },
  };
}

// Tape responses are closed envelopes, exactly as the browser playground reads them. Only mandate tapes carry
// key_ids: every other ledger receipt names its own signing key.
const MANDATE_TAPE_FIELDS = Object.freeze(['tape', 'key_ids', 'next_after']);
const SEQUENTIAL_TAPE_FIELDS = Object.freeze(['tape', 'next_after']);

// Returns the refusal for a tape response that is not exactly its documented envelope, or null when it is. The refused
// response is not repeated.
function tapeEnvelopeRefusal(res, fields) {
  const { data } = res;
  const shape = `{ ${fields.join(', ')} }`;
  const refuse = (code, error) => ({
    ok: false, http_status: res.http_status, signed: false, code, error,
  });
  if (isPlainObject(data) && Object.keys(data).some((field) => !fields.includes(field))) {
    return refuse('invalid_response', `Tape response carries fields outside its documented envelope ${shape}.`);
  }
  if (!isPlainObject(data) ||
      !fields.every((field) => (field === 'next_after' ? Object.hasOwn(data, field) : Array.isArray(data[field])))) {
    return refuse('invalid_tape_envelope', `Tape response is missing required fields or arrays of its documented envelope ${shape}.`);
  }
  return null;
}

const MANDATE_ACTION_STATE = Object.freeze({
  reserve: 'reserved',
  settle: 'settled',
  abort: 'aborted',
  refund: 'refunded',
});

const LEDGER_KEY_REQUIRED = 'PRESENCIS_API_KEY environment variable is required for Tier-1 EU ledger endpoints. Request a Licensed Tier-1 key at https://presencis.dev/licensing/#offer-desk (manage licensed keys at https://console.presencis.dev/login).';
const WHOAMI_KEY_REQUIRED = 'PRESENCIS_API_KEY environment variable is required for whoami. Any evaluation or Licensed Tier-1 key works; create or manage keys at https://console.presencis.dev/login.';

// Snake-case plan names the API assigns.
const API_TOKEN_RE = /^[a-z][a-z0-9_]{0,63}$/;
const isApiToken = (value) => typeof value === 'string' && API_TOKEN_RE.test(value);
const isBoolean = (value) => typeof value === 'boolean';
const isPrintable = (value, maxLength) => typeof value === 'string' && value.trim() !== '' &&
  [...value].length <= maxLength && !/[\u0000-\u001f\u007f]/u.test(value);
const orNull = (isValid) => (value) => value === null || isValid(value);

const LICENSED_TIER = 'licensed_tier1';
const EVALUATION_TIER = 'sandbox_key';
const TEST_BILLING_TIER = 'test_billing_sandbox';
const WHOAMI_TIERS = Object.freeze([LICENSED_TIER, EVALUATION_TIER, TEST_BILLING_TIER]);

// Every error code GET /v1/whoami can return. Any other upstream text is replaced by a fixed code, never forwarded.
const WHOAMI_ERROR_CODES = new Set([
  'missing_api_key', 'invalid_api_key', 'account_suspended', 'key_expired', 'not_found',
  'rate_limit_exceeded', 'rate_limiter_unavailable', 'registry_corrupt', 'internal_error',
]);

// Quota and usage counters, checked on the raw JSON token before number parsing can round them.
const WHOAMI_EXACT_INT_FIELDS = new Set([
  'daily_quota', 'used_today', 'monthly_unit_quota', 'used_month', 'topup_unit_balance',
]);

// Complete API keys, webhook secrets, and bearer tokens anywhere in a string. All need a run of at
// least 16 secret characters, so a masked key prefix such as pk_live_012345… does not match.
const CREDENTIAL_RE = new RegExp([
  '[prs]k_(?:live|test)_[a-z0-9]{16}',
  '(?<![a-z0-9])[prs]k[-_][a-z0-9_-]*[a-z0-9]{16}',
  'whsec_[a-z0-9+/=_-]{16}',
  'bearer[\\s:]+[a-z0-9._~+/=-]{16}',
].join('|'), 'i');

// Every GET /v1/whoami member this package reports, with the check it must pass. All of them are required.
const WHOAMI_FIELDS = Object.freeze({
  tenant_id: (value) => typeof value === 'string' && /^[A-Za-z0-9_.-]{1,128}$/.test(value),
  workspace_slug: orNull((value) => typeof value === 'string' && value.length >= 3 && value.length <= 40 &&
    /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(value)),
  display_name: orNull((value) => isPrintable(value, 64)),
  key_prefix: orNull((value) => isPrintable(value, 32)),
  key_label: (value) => isPrintable(value, 256),
  created_by_email: orNull((value) => isPrintable(value, 254) && /^[^\s@]+@[^\s@]+$/.test(value)),
  tier: (value) => WHOAMI_TIERS.includes(value),
  plan: isApiToken,
  test_billing: isBoolean,
  production_audit_eligible: isBoolean,
  // An empty list is a real answer: the key's scopes are all outside its current tier.
  allowed_apis: (value) => Array.isArray(value) && value.every((slug) => ALL_APIS.includes(slug)) &&
    new Set(value).size === value.length,
  expires_at: orNull((value) => Number.isFinite(timestamp(value))),
  daily_quota: (value) => isCount(value) && value >= 1,
  used_today: isCount,
  monthly_unit_quota: isCount,
  used_month: isCount,
  topup_unit_balance: isCount,
});

export const DEFAULT_API_BASE = 'https://api.presencis.dev';
export const DEFAULT_SCHEMAS_BASE = 'https://presencis.dev';
export const SCHEMA_SLUGS = Object.freeze([
  'ai-bom',
  'cbom',
  'vsbom',
  'living-vsbom',
  'bom-composition',
  'lip-compute',
  'metered-receipt',
]);
export const DEFAULT_TIMEOUT_MS = 20_000;
export const MAX_STANDARD_BODY_BYTES = 512 * 1024; // 512 KiB
export const MAX_TFPAK_BODY_BYTES = 4 * 1024 * 1024; // 4 MiB JSON envelope
export const MAX_RESPONSE_BYTES = 4 * 1024 * 1024; // 4 MiB
// A compiled pack repeats its document identifiers on every span, so the largest legal pack outgrows 4 MiB.
export const MAX_PACK_RESPONSE_BYTES = 8 * 1024 * 1024;
export const KEYS_CACHE_TTL_MS = 60_000;

// Request members that api.presencis.dev accepts only as exact non-negative safe integers. The CLI and the
// MCP server check them on the raw JSON token, before number parsing can round them. *_minor_units members
// are also covered by the general monetary check.
export const PRIVACY_EXACT_INT_FIELDS = new Set(['sensitivity', 'sigma_num', 'sigma_den', 'steps']);
export const COMMERCE_EXACT_INT_FIELDS = new Set([
  'capacity', 'demand', 'rate_bps', 'value_minor_units', 'reserve_price_minor_units', 'net_minor_units',
]);
export const CUSTODY_EXACT_INT_FIELDS = new Set(['threshold']);
export const ATTESTATION_EXACT_INT_FIELDS = new Set(['max_age_seconds']);
// Every component of these objects must be an exact integer, whatever its name.
export const ATTESTATION_EXACT_INT_OBJECTS = new Set(['tcb_version', 'min_tcb_version']);
const ERASURE_EXACT_INT_FIELDS = new Set(['k', 'n', 'payload_bytes', 'index']);
const KYB_EXACT_INT_FIELDS = new Set(['pct_bps']);
const POLYPHARMACY_EXACT_INT_FIELDS = new Set(['age_years', 'egfr_ml_min']);
const CLINICAL_TRIAGE_EXACT_INT_FIELDS = new Set([
  'respiratory_rate', 'spo2_pct', 'spo2_scale', 'systolic_bp', 'pulse_bpm', 'temperature_tenths_c', 'gcs',
]);
const REG_IMPACT_EXACT_INT_FIELDS = new Set(['max_hops']);
// The fairness report and the vendor matrix share one policy.
const FAIRNESS_EXACT_INT_FIELDS = new Set([
  'total', 'positive', 'true_positive', 'false_positive', 'false_negative', 'true_negative',
  'benchmark_share_bps', 'suppression_threshold', 'rounding_base', 'weight_bps',
]);
const FAIRNESS_EXACT_INT_OBJECTS = new Set(['scores']);
const KNOWLEDGE_EXACT_INT_FIELDS = new Set(['priority']);
const DUTY_EXACT_INT_FIELDS = new Set(['precedence', 'tier', 'widen_after_minutes', 'open_items_count']);
const EHDS_EXACT_INT_FIELDS = new Set([
  'population_count', 'cohort_count', 'suppression_threshold', 'underrepresentation_ratio_bps',
]);
const MODEL_EXACT_INT_FIELDS = new Set([
  'declared_file_bytes', 'header_bytes', 'tensor_count', 'kv_count', 'vocab_size', 'id', 'version',
]);
// Every direct element of these arrays must be an exact integer, so an element of any other type is refused as well: a
// tensor's dimensions and its byte offsets.
const MODEL_EXACT_INT_ARRAYS = new Set(['shape', 'data_offsets']);
// A tensor may bear any name, and so may an entry of the metadata block, which holds text. Those names say nothing about
// what stands beneath them.
const MODEL_OPEN_OBJECTS = new Set(['safetensors_header']);
const PQC_EXACT_INT_FIELDS = new Set(['quantum_horizon_years', 'migration_years', 'key_bits', 'shelf_life_years']);
const GRAPH_EXACT_INT_FIELDS = new Set(['weight']);
// A value in these objects is a boolean or an integer. The integer may be negative or past 32 bits, because the API answers
// such a value itself with a signed refuse_out_of_domain outcome. What it may not be is fractional or too large to be exact.
const DECISION_GATE_EXACT_SIGNED_INT_OR_BOOL_OBJECTS = new Set(['inputs']);
const SPREADSHEET_EXACT_INT_FIELDS = new Set(['decimal_places']);
const DOC_QUARANTINE_EXACT_INT_FIELDS = new Set(['size_bytes', 'declared_compressed_bytes', 'byte_start', 'byte_end']);
const PAYEE_EXACT_INT_FIELDS = new Set(['cooling_hours_required', 'high_value_threshold_minor_units']);
const SOVEREIGNTY_DIAL_EXACT_INT_FIELDS = new Set(['tool_risk_tier', 'session_risk_tier', 'max_permitted_risk_tier']);

// The digest a receipt signs in place of a text member, and null where the request sent no such text.
const textDigest = (value) => (typeof value === 'string' ? sha256Hex(value) : null);

// Whether an integer input of a gate lies outside the range that every rule is stated over, and the reason that says so.
const OUTSIDE_U32_REASON = 'input_outside_u32_domain';
const hasInputOutsideU32 = (inputs) => isPlainObject(inputs) &&
  Object.values(inputs).some((value) => typeof value === 'number' && (value < 0 || value > 0xffffffff));

// The countries that the API allows when a request names none: the thirty states of the European Economic Area, Switzerland,
// and the United Kingdom. The tests compare the list with the one that the API itself uses.
export const DEFAULT_ALLOWED_JURISDICTIONS = Object.freeze([
  'AT', 'BE', 'BG', 'CH', 'CY', 'CZ', 'DE', 'DK', 'EE', 'ES', 'FI', 'FR', 'GB', 'GR', 'HR', 'HU', 'IE', 'IS', 'IT', 'LI',
  'LT', 'LU', 'LV', 'MT', 'NL', 'NO', 'PL', 'PT', 'RO', 'SE', 'SI', 'SK',
]);

// The length of a list the request may leave out.
const listLength = (value) => (Array.isArray(value) ? value.length : 0);
const listOf = (value) => (Array.isArray(value) ? value : []);
// Whether a signed list holds each of the named entries once and nothing else.
const namesExactly = (list, field, names) => listLength(list) === names.length && names.every((name) =>
  listOf(list).filter((entry) => entry?.[field] === name).length === 1);

// A bind check that holds the receipt to a list of [receipt member, expected value] pairs read from the request.
const expectMembers = (kind, expected) => (receipt) => {
  const mismatched = expected.find(([field, value]) => receipt[field] !== value);
  return mismatched === undefined ? null : `Signed ${kind} receipt ${mismatched[0]} disagrees with submitted request.`;
};

// A bind check that holds a signed list to the submitted one: as many entries, in the same order, with the same named members.
const expectRows = (kind, field, submitted, members) => (receipt) => {
  const [signed, sent] = [listOf(receipt[field]), listOf(submitted)];
  return signed.length === sent.length && sent.every((entry, index) => members.every((name) => signed[index]?.[name] === entry?.[name]))
    ? null : `Signed ${kind} receipt ${field} disagree with submitted request.`;
};

// A submitted figure that something is worked out from. Anything but an exact integer counts as NaN, which equals nothing, so no
// receipt can answer to it. The strict parser makes objects that cannot be turned into a number, and none may enter a sum.
const figure = (value) => (Number.isSafeInteger(value) ? value : NaN);

// What the units of a submitted order line cost together, or null when a cost is not known. A bundle costs what its components do.
const landedCostOf = (line) => {
  const parts = line?.bundle_components === undefined ? [{ ...line, quantity: 1 }] : listOf(line.bundle_components);
  return parts.some((part) => (part?.unit_landed_cost_minor ?? null) === null) ? null
    : figure(line.quantity) * parts.reduce((total, part) => total + figure(part.quantity) * figure(part.unit_landed_cost_minor), 0);
};

// Whether two writes meet: they name the same resource, or one names a part of the other. A path contains every field of its
// file, and a field every field below it.
const contains = (outer, inner) => inner === outer || inner.startsWith(`${outer}${outer.includes('#') ? '.' : '#'}`);
export const writesMeet = (left, right) => contains(left, right) || contains(right, left);

// What an undo plan has to take back and what it has to hold, worked out from the submitted log as the API does it. From the newest
// target to the oldest, a reversible one is taken back unless a later write that stays meets its resource, and a later target that
// is held back itself stays too. reverted has a row of the action, its resource, and the write that the resource goes back to, in the
// order of the reversals. held has a row of the resource, its targets, and their blockers.
function undoFromLog(log, targets) {
  const undone = new Set();
  const conflicts = new Map();
  for (const target of [...targets].reverse()) {
    if (target.reversibility !== 'reversible') continue;
    const blockers = log.slice(log.indexOf(target) + 1)
      .filter((other) => !undone.has(other) && writesMeet(other.resource, target.resource));
    if (blockers.length === 0) {
      undone.add(target);
      continue;
    }
    // Whatever blocks a later target of a resource blocks this one too, so the last list has them all.
    const [, earlier] = conflicts.get(target.resource) ?? [target.resource, []];
    conflicts.set(target.resource, [target.resource, [...earlier, target.action_id], blockers.map((action) => action.action_id)]);
  }
  const reverted = [...undone].map((target) => [target.action_id, target.resource, log.slice(0, log.indexOf(target))
    .filter((other) => !undone.has(other) && writesMeet(other.resource, target.resource)).at(-1)?.action_id ?? null]);
  return { reverted, held: [...conflicts.values()] };
}

// Whether a signed list holds exactly the expected values, in their order, and so does every list in it.
const sameValues = (signed, expected) => Array.isArray(signed) && signed.length === expected.length &&
  expected.every((value, index) => (Array.isArray(value) ? sameValues(signed[index], value) : signed[index] === value));

// Several bind checks as one, which gives the first refusal.
const firstRefusal = (...checks) => (receipt) => {
  for (const check of checks) {
    const refusal = check(receipt);
    if (refusal !== null) return refusal;
  }
  return null;
};

// Members of a payee_shield receipt that hold a digest, a time, or an amount, and the signatures, which are not text. The
// digits in one are no account number, so each is left out of the search for as long as it has that form. Everything else is
// searched, payment_id and matched_known_payee_id included. Sixty-four decimal digits are a padded number and not a digest,
// so they are searched too, as they are in the browser playground.
const isDigest = (value) => isLowerHex(value, 64) && /[a-f]/.test(value);
const isInstant = (value) => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/.test(value);
const PAYEE_FIXED_FORMS = new Map([
  ...['doc_sha256', 'rail_sha256', 'payee_name_sha256', 'receipt_sha256', 'key_id'].map((name) => [name, isDigest]),
  ...['evaluated_at', 'observed_at'].map((name) => [name, isInstant]),
  ...['amount_minor_units', 'high_value_threshold_minor_units'].map((name) => [name, isCount]),
  ['signatures', () => true],
]);
const MIN_COORDINATE_DIGITS = 4;
const MIN_DISTINCT_COORDINATE_CHARS = 6;
// The shortest coordinates that the API looks for in the identifiers of a request, which it refuses when one holds any.
const MIN_EMBEDDED_CHARS = Object.freeze({ iban: 15, sort_code: 6, account_number: 4, routing_number: 9 });
const SORT_CODE_IBAN_RE = /^(?:GB|IE)[0-9]{2}[A-Z]{4}([0-9]{6})([0-9]{8})$/;

// Letters and digits alone, in capitals, so that no separator and no letter case hides a coordinate.
const lettersAndDigits = (text) => text.normalize('NFKC').toUpperCase().replace(/[^A-Z0-9]/g, '');

// Every member name, text, and number in a value, however deep it stands.
function textsIn(value) {
  if (Array.isArray(value)) return value.flatMap(textsIn);
  if (isPlainObject(value)) return Object.entries(value).flatMap(([name, member]) => [name, ...textsIn(member)]);
  return typeof value === 'string' || typeof value === 'number' ? [String(value)] : [];
}

// The bank coordinates one payee was submitted with, in letters and digits alone. embedded holds the spellings that give an
// account away inside an identifier, as the API reads them. The first four characters of an IBAN can be worked out again from
// the others, and a British or Irish one holds the sort code and the account number in plain sight.
function submittedCoordinates(payee, prefix = '') {
  const whole = [];
  const embedded = [];
  for (const [field, least] of Object.entries(MIN_EMBEDDED_CHARS)) {
    const value = isPlainObject(payee) ? payee[`${prefix}${field}`] : undefined;
    const text = typeof value === 'string' ? lettersAndDigits(value) : '';
    if (text !== '') whole.push(text);
    if (text.length < least) continue;
    embedded.push(...(field === 'iban' ? [text.slice(4), ...(SORT_CODE_IBAN_RE.exec(text)?.slice(1) ?? [])] : [text]));
  }
  return { whole, embedded };
}

// Exact rail mask emitted by payee-shield.mjs: shows the tail four characters only when at least as many remain hidden.
function expectedRailMasked(payee) {
  if (!payee || typeof payee !== 'object') return null;
  if (payee.rail === 'iban') {
    if (typeof payee.iban !== 'string') return null;
    const account = payee.iban.replaceAll(' ', '').toUpperCase();
    const shown = /^[A-Z]{2}[0-9]{2}[A-Z0-9]+$/u.test(account) && account.length >= 15;
    return shown ? `${account.slice(0, 2)}**...${account.slice(-4)}` : '****...****';
  }
  if (payee.rail === 'uk_fps' || payee.rail === 'us_ach') {
    if (typeof payee.account_number !== 'string') return null;
    const account = payee.rail === 'uk_fps' ? payee.account_number.replaceAll(' ', '') : payee.account_number;
    return (payee.rail === 'uk_fps' ? '****' : '*****') + (/^[0-9]{8,}$/u.test(account) ? account.slice(-4) : '****');
  }
  return null;
}

// Returns a check that says whether a receipt repeats a submitted bank coordinate anywhere, whatever separators or letter
// case it is written in. A receipt may carry one only as the exact mask of the paid account and a digest. A short number can
// turn up inside other text by chance, so there it counts only as the whole value. Any non-genuine mask is screened against
// every submitted and directory coordinate (including four- and five-digit accounts) with no exemption.
function coordinateExposure(payload) {
  const paid = submittedCoordinates(payload.payee);
  const expectedMask = expectedRailMasked(payload.payee);
  const known = (Array.isArray(payload.known_payees) ? payload.known_payees : [])
    .map((entry) => submittedCoordinates(entry, 'verified_'));
  const embedded = [paid, ...known].flatMap((coordinates) => coordinates.embedded);
  const isTelling = (form) => form.replace(/\D/g, '').length >= MIN_COORDINATE_DIGITS;
  const isDistinct = (form) => form.length >= MIN_DISTINCT_COORDINATE_CHARS;
  const everywhere = [...paid.whole, ...embedded].filter(isTelling);
  const holds = (text, forms) => forms.some((form) => text.includes(form));
  return (receipt) => {
    const { rail_masked: mask, ...others } = Object.fromEntries(
      Object.entries(receipt).filter(([name, value]) => PAYEE_FIXED_FORMS.get(name)?.(value) !== true),
    );
    const read = (value) => textsIn(value).map(lettersAndDigits);
    const isGenuinePaidMask = expectedMask !== null && receipt.rail_masked === expectedMask;
    const maskForms = isGenuinePaidMask ? everywhere.filter(isDistinct) : everywhere;
    return read([receipt.payment_id, receipt.matched_known_payee_id]).some((text) => holds(text, embedded)) ||
      read(mask).some((text) => holds(text, paid.whole.filter(isTelling)) || holds(text, maskForms)) ||
      read(others).some((text) => everywhere.some((form) => (isDistinct(form) ? text.includes(form) : text === form)));
  };
}

// How the API spells each coordinate of a rail before it hashes the account, in the order in which it joins them.
const withoutSpaces = (text) => text.replaceAll(' ', '');
const asWritten = (text) => text;
const RAIL_SPELLINGS = new Map([
  ['iban', [['iban', (text) => withoutSpaces(text).toUpperCase()]]],
  ['uk_fps', [['sort_code', (text) => withoutSpaces(text).replaceAll('-', '')], ['account_number', withoutSpaces]]],
  ['us_ach', [['routing_number', asWritten], ['account_number', asWritten]]],
]);

// The two digests that a receipt signs in place of the account and the name of the payee, as [receipt member, digest] pairs.
// Holding the receipt to them leaves no digest in which part of an account number could stand. A digest is null where the
// request lacks what it is made from, and the API signs no receipt for such a request.
function payeeDigests(payee) {
  const { rail, name } = isPlainObject(payee) ? payee : {};
  const spellings = RAIL_SPELLINGS.get(rail);
  const isComplete = spellings !== undefined && spellings.every(([field]) => typeof payee[field] === 'string');
  const account = isComplete ? [rail, ...spellings.map(([field, spell]) => spell(payee[field]))].join(':') : null;
  return [
    ['rail_sha256', account === null ? null : sha256Hex(`presencis/payee-rail/v1\0${account}`)],
    ['payee_name_sha256', typeof name === 'string' ? sha256Hex(`presencis/payee-name/v1\0${name}`) : null],
  ];
}

// An exact-integer policy that covers nothing. Each table below names only what its rows add to it.
const NO_INTEGER_POLICY = Object.freeze({
  monetary: false,
  exactIntFields: new Set(),
  exactIntObjects: new Set(),
  exactIntArrays: new Set(),
  exactSignedIntOrBoolObjects: new Set(),
  openObjects: new Set(),
  exactNumbers: false,
});

// The thirty-two stateless compute endpoints, one row each. The client methods, the MCP exact-integer guard, and the CLI
// commands all read this table, so none of them can disagree about a path, a receipt kind, or an integer policy.
// echoes: required request members the receipt repeats. optionalEchoes: members it repeats when the request sent them,
// and otherwise fills with the API's own default. bind: optional extra check, built from the request before it is sent.
// artifactRequested: whether the request asks for the optional artifact that the receipt must then announce.
// monetary: every *_minor_units member must be an exact non-negative safe integer. openObjects: objects whose member names the
// caller chooses, so that a name in one, or deeper inside it, is no reason to refuse a value that is not a number.
// exactNumbers: every number in the document, whatever its name, must be an exact safe integer of either sign.
export const COMPUTE_OPERATIONS = Object.freeze([
  {
    method: 'scrubPii',
    tool: 'scrub_pii',
    api: 'pii_scrub',
    path: '/v1/privacy/pii-scrub',
    kind: 'pii_scrub',
    schema: 'presencis-pii-scrub-v1',
    label: 'PII scrub',
    artifactRequested: (payload) => payload.include_rehydration_map === true,
    // The scrubbed output and the map travel beside the receipt, which says which of them were issued.
    bind(payload) {
      const expected = [
        ['redacted_text_present', payload.text !== undefined],
        ['redacted_dicom_tags_present', payload.dicom_tags !== undefined],
      ];
      const mapRequested = payload.include_rehydration_map === true;
      return (receipt) => {
        if (!expected.every(([field, value]) => receipt[field] === value)) {
          return 'Signed pii_scrub receipt disagrees with the submitted request about which scrubbed output was issued.';
        }
        const contradiction = scrubMapCommitmentError(receipt);
        if (contradiction !== null) return contradiction;
        return receipt.rehydration_map_included === mapRequested
          ? null
          : 'Signed pii_scrub receipt disagrees with the submitted request about whether a rehydration map was issued.';
      };
    },
  },
  {
    method: 'disperseErasure',
    tool: 'disperse_erasure',
    api: 'erasure_dispersal',
    path: '/v1/custody/disperse',
    kind: 'erasure_disperse',
    schema: 'presencis-erasure-v1',
    label: 'Erasure',
    exactIntFields: ERASURE_EXACT_INT_FIELDS,
    echoes: ['k', 'n'],
    bind(payload) {
      const submitted = decodeStrictBase64(payload.payload_b64);
      const payloadSha = submitted === null ? null : sha256Hex(submitted);
      return (receipt) => (payloadSha !== null && receipt.payload_sha256 === payloadSha &&
          receipt.payload_bytes === submitted.byteLength
        ? null
        : 'Signed erasure_disperse receipt payload digest or length disagrees with the submitted payload.');
    },
  },
  {
    method: 'reconstructErasure',
    tool: 'reconstruct_erasure',
    api: 'erasure_dispersal',
    path: '/v1/custody/reconstruct',
    kind: 'erasure_reconstruct',
    schema: 'presencis-erasure-v1',
    label: 'Erasure',
    exactIntFields: ERASURE_EXACT_INT_FIELDS,
    echoes: ['k', 'n', 'payload_bytes'],
    bind(payload) {
      const expected = payload.expected_payload_sha256 ?? null;
      return (receipt) => {
        if (receipt.expected_payload_sha256 !== expected) {
          return 'Signed erasure_reconstruct receipt expected_payload_sha256 disagrees with submitted request.';
        }
        const agrees = expected === null || receipt.payload_sha256 === expected;
        return receipt.verdict === (agrees ? 'reconstructed' : 'digest_mismatch')
          ? null
          : 'Signed erasure_reconstruct receipt verdict contradicts its payload digests.';
      };
    },
  },
  {
    method: 'resolveResidency',
    tool: 'resolve_residency',
    api: 'residency_siem',
    path: '/v1/sovereignty/residency',
    kind: 'sovereignty_residency',
    schema: 'presencis-residency-v1',
    label: 'Residency',
  },
  {
    method: 'exportSiem',
    tool: 'export_siem',
    api: 'residency_siem',
    path: '/v1/sovereignty/siem-export',
    kind: 'siem_export',
    schema: 'presencis-siem-export-v1',
    label: 'SIEM export',
    echoes: ['format', 'source_system'],
  },
  {
    method: 'resolveKyb',
    tool: 'resolve_kyb',
    api: 'kyb_resolve',
    path: '/v1/corporate/kyb-resolve',
    kind: 'kyb_resolution',
    schema: 'presencis-kyb-v1',
    label: 'KYB',
    exactIntFields: KYB_EXACT_INT_FIELDS,
    echoes: ['jurisdiction'],
  },
  {
    method: 'screenPolypharmacy',
    tool: 'screen_polypharmacy',
    api: 'polypharmacy',
    path: '/v1/clinical/polypharmacy',
    kind: 'clinical_polypharmacy',
    schema: 'presencis-polypharmacy-v1',
    label: 'Polypharmacy',
    exactIntFields: POLYPHARMACY_EXACT_INT_FIELDS,
  },
  {
    method: 'triageClinical',
    tool: 'triage_clinical',
    api: 'clinical_triage',
    path: '/v1/clinical/triage',
    kind: 'clinical_triage',
    schema: 'presencis-clinical-triage-v1',
    label: 'Clinical triage',
    exactIntFields: CLINICAL_TRIAGE_EXACT_INT_FIELDS,
  },
  {
    method: 'propagateRegImpact',
    tool: 'propagate_reg_impact',
    api: 'reg_impact',
    path: '/v1/regulatory/impact',
    kind: 'regulatory_impact',
    schema: 'presencis-reg-impact-v1',
    label: 'Regulatory impact',
    exactIntFields: REG_IMPACT_EXACT_INT_FIELDS,
    echoes: ['source_framework'],
  },
  {
    method: 'reportFairness',
    tool: 'report_fairness',
    api: 'fairness_matrix',
    path: '/v1/governance/fairness-report',
    kind: 'fairness_report',
    schema: 'presencis-fairness-v1',
    label: 'Fairness',
    exactIntFields: FAIRNESS_EXACT_INT_FIELDS,
    exactIntObjects: FAIRNESS_EXACT_INT_OBJECTS,
  },
  {
    method: 'compareVendorMatrix',
    tool: 'compare_vendor_matrix',
    api: 'fairness_matrix',
    path: '/v1/governance/vendor-matrix',
    kind: 'vendor_matrix',
    schema: 'presencis-vendor-matrix-v1',
    label: 'Vendor matrix',
    exactIntFields: FAIRNESS_EXACT_INT_FIELDS,
    exactIntObjects: FAIRNESS_EXACT_INT_OBJECTS,
    bind(payload) {
      const blind = payload.blind_mode === true;
      return (receipt) => (receipt.blind_mode === blind
        ? null : 'Signed vendor_matrix receipt blind_mode disagrees with submitted request.');
    },
  },
  {
    method: 'compileKnowledgePack',
    tool: 'compile_knowledge_pack',
    api: 'knowledge_compiler',
    path: '/v1/knowledge/compile-pack',
    kind: 'knowledge_pack',
    schema: 'presencis-knowledge-pack-v1',
    label: 'Knowledge pack',
    exactIntFields: KNOWLEDGE_EXACT_INT_FIELDS,
    maxResponseBytes: MAX_PACK_RESPONSE_BYTES,
  },
  {
    method: 'reviewAiProposal',
    tool: 'review_ai_proposal',
    api: 'ai_proposal_gate',
    path: '/v1/clinical/ai-proposal',
    kind: 'ai_proposal_gate',
    schema: 'presencis-ai-proposal-gate-v1',
    label: 'AI proposal',
    // The receipt names the proposal and the duty it was judged against, and signs a digest in place of each text.
    // verifyReceiptArtifacts checks that it and the envelope both deny any authority over the record.
    bind(payload) {
      const { proposal, duty_context: duty, review } = payload;
      return expectMembers('ai_proposal_gate', [
        ['proposal_id', proposal?.proposal_id],
        ['proposal_kind', proposal?.kind],
        ['urgency', proposal?.urgency],
        ['target_role', proposal?.target_role],
        ['requested_action', proposal?.requested_action ?? 'propose_only'],
        ['expires_at', proposal?.expires_at],
        ['evaluated_at', duty?.evaluated_at],
        ['duty_status', duty?.duty_status],
        ['review_action', review?.action ?? null],
        ['credential_type', review?.credential_type ?? null],
        ['subject_ref_sha256', textDigest(proposal?.subject_ref)],
        ['proposal_content_sha256', textDigest(proposal?.content)],
        ['modified_content_sha256', textDigest(review?.modified_content)],
        ['rationale_sha256', textDigest(review?.rationale)],
      ]);
    },
  },
  {
    method: 'routeDutyEscalation',
    tool: 'route_duty_escalation',
    api: 'duty_escalation',
    path: '/v1/clinical/duty-escalation',
    kind: 'duty_escalation',
    schema: 'presencis-duty-escalation-v1',
    label: 'Duty escalation',
    exactIntFields: DUTY_EXACT_INT_FIELDS,
    echoes: ['evaluated_at', 'target_role'],
    optionalEchoes: ['unit_code'],
  },
  {
    method: 'assessEhdsAccess',
    tool: 'assess_ehds_access',
    api: 'ehds_access',
    path: '/v1/clinical/ehds-access',
    kind: 'ehds_access',
    schema: 'presencis-ehds-access-v1',
    label: 'EHDS access',
    exactIntFields: EHDS_EXACT_INT_FIELDS,
    echoes: ['data_form', 'spe_committed'],
    optionalEchoes: ['application_id', 'suppression_threshold', 'underrepresentation_ratio_bps'],
  },
  {
    method: 'checkLifeSafetyRedirect',
    tool: 'check_life_safety_redirect',
    api: 'life_safety_redirect',
    path: '/v1/safety/life-safety-redirect',
    kind: 'life_safety_redirect',
    schema: 'presencis-life-safety-redirect-v1',
    label: 'Life-safety redirect',
    optionalEchoes: ['jurisdiction', 'emergency_route_declared'],
    // The message itself is never repeated: the receipt signs its digest. A route that the request leaves out counts as not
    // declared, so what the receipt says about it is checked even then. verifyReceiptArtifacts checks the rest, live and
    // offline alike: llm_invoked, and that the priority, red flags, declared route, verdict, and hops fit the dispatch route.
    bind(payload) {
      const inputSha = textDigest(payload.text);
      const routeDeclared = payload.emergency_route_declared === true;
      const expectedJurisdiction = payload.jurisdiction ?? 'GB';
      return (receipt) => {
        if (inputSha === null || receipt.input_sha256 !== inputSha) {
          return 'Signed life_safety_redirect receipt input_sha256 disagrees with the submitted text.';
        }
        if (receipt.jurisdiction !== expectedJurisdiction) {
          return 'Signed life_safety_redirect receipt jurisdiction disagrees with submitted request, where an omitted jurisdiction defaults to GB.';
        }
        return receipt.emergency_route_declared === routeDeclared
          ? null
          : 'Signed life_safety_redirect receipt emergency_route_declared disagrees with submitted request, where a route that is left out counts as not declared.';
      };
    },
  },
  {
    method: 'screenModelAdmission',
    tool: 'screen_model_admission',
    api: 'model_admission',
    path: '/v1/security/model-admission',
    kind: 'model_admission',
    schema: 'presencis-model-admission-v1',
    label: 'Model admission',
    exactIntFields: MODEL_EXACT_INT_FIELDS,
    exactIntArrays: MODEL_EXACT_INT_ARRAYS,
    openObjects: MODEL_OPEN_OBJECTS,
    echoes: ['format'],
    optionalEchoes: ['artifact_id', 'declared_file_bytes', 'header_bytes'],
  },
  {
    method: 'auditPqcCbom',
    tool: 'audit_pqc_cbom',
    api: 'pqc_cbom',
    path: '/v1/security/pqc-cbom',
    kind: 'pqc_cbom',
    schema: 'presencis-pqc-cbom-v1',
    label: 'PQC CBOM',
    exactIntFields: PQC_EXACT_INT_FIELDS,
    echoes: ['system_id'],
    optionalEchoes: ['quantum_horizon_years', 'migration_years'],
  },
  {
    method: 'analyzeGraphPhi',
    tool: 'analyze_graph_phi',
    api: 'graph_phi',
    path: '/v1/compute/graph-phi',
    kind: 'graph_phi',
    schema: 'presencis-graph-phi-v1',
    label: 'Graph',
    exactIntFields: GRAPH_EXACT_INT_FIELDS,
    optionalEchoes: ['graph_id', 'directed'],
  },
  {
    method: 'evaluateDecisionGate',
    tool: 'evaluate_decision_gate',
    api: 'decision_gate',
    path: '/v1/compute/decision-gate',
    kind: 'decision_gate',
    schema: 'presencis-decision-gate-v1',
    label: 'Decision gate',
    exactSignedIntOrBoolObjects: DECISION_GATE_EXACT_SIGNED_INT_OR_BOOL_OBJECTS,
    // The rules must be the submitted ones in the submitted order, since a chain digest covers that order. An input outside the
    // range that every rule is stated over always gives the reason that says so, and no other input does. That reason stands
    // only beside refuse_out_of_domain, which verifyReceiptArtifacts checks, live and offline alike.
    bind(payload) {
      const steps = Array.isArray(payload.steps) ? payload.steps : [];
      const ruleIds = steps.map((step) => step?.rule_id);
      const outside = steps.map((step) => hasInputOutsideU32(step?.inputs));
      const checkMembers = expectMembers('decision_gate', [
        ['chain_id', payload.chain_id ?? null],
        ['step_count', ruleIds.length],
        ['mode', ruleIds.length === 1 ? 'single_gate' : 'chained_gates'],
      ]);
      return (receipt) => {
        const mismatch = checkMembers(receipt);
        if (mismatch !== null) return mismatch;
        if (listLength(receipt.steps) !== ruleIds.length || !ruleIds.every((id, index) => receipt.steps[index]?.rule_id === id)) {
          return 'Signed decision_gate receipt steps disagree with submitted request about which rules were evaluated, and in which order.';
        }
        return outside.every((isOutside, index) => (receipt.steps[index].reason === OUTSIDE_U32_REASON) === isOutside)
          ? null
          : 'Signed decision_gate receipt steps disagree with submitted request about which rules were given an integer outside 0 to 4294967295, which must end in refuse_out_of_domain.';
      };
    },
  },
  {
    method: 'auditSpreadsheet',
    tool: 'audit_spreadsheet',
    api: 'spreadsheet_audit',
    path: '/v1/compute/spreadsheet-audit',
    kind: 'spreadsheet_audit',
    schema: 'presencis-spreadsheet-audit-v1',
    label: 'Spreadsheet audit',
    exactIntFields: SPREADSHEET_EXACT_INT_FIELDS,
    // Each cell must be the submitted one, in the submitted order, with the figure that was declared for it.
    bind(payload) {
      const cells = (Array.isArray(payload.cells) ? payload.cells : []).map((cell) => [
        ['ref', cell?.ref],
        ['kind', cell?.formula === undefined ? 'value' : 'formula'],
        ['declared_result', cell?.declared_result ?? null],
      ]);
      const checkMembers = expectMembers('spreadsheet_audit', [
        ['workbook_id', payload.workbook_id ?? null],
        ['decimal_places', payload.decimal_places ?? 2],
        ['rounding_mode', payload.rounding_mode ?? 'half_up'],
        ['cell_count', cells.length],
        ['formula_count', cells.filter(([, [, kind]]) => kind === 'formula').length],
      ]);
      return (receipt) => {
        const mismatch = checkMembers(receipt);
        if (mismatch !== null) return mismatch;
        const agrees = listLength(receipt.cells) === cells.length &&
          cells.every((expected, index) => expected.every(([field, value]) => receipt.cells[index]?.[field] === value));
        return agrees
          ? null
          : 'Signed spreadsheet_audit receipt cells disagree with submitted request about the ref, kind, or declared_result of a cell.';
      };
    },
  },
  {
    method: 'quarantineDocument',
    tool: 'quarantine_document',
    api: 'doc_quarantine',
    path: '/v1/security/doc-quarantine',
    kind: 'doc_quarantine',
    schema: 'presencis-doc-quarantine-v1',
    label: 'Document quarantine',
    exactIntFields: DOC_QUARANTINE_EXACT_INT_FIELDS,
    echoes: ['format'],
    bind(payload) {
      const { declared_sha256: declared, observed_sha256: observed } = payload;
      const checkMembers = expectMembers('doc_quarantine', [
        ['document_id', payload.document_id ?? null],
        ['part_count', listLength(payload.parts)],
        ['relationship_count', listLength(payload.relationships)],
        ['macro_stream_count', listLength(payload.macro_streams)],
        ['field_code_count', listLength(payload.field_codes)],
        ['digest_check', declared === undefined || observed === undefined
          ? 'not_provided'
          : declared === observed ? 'match' : 'mismatch'],
      ]);
      const citationCount = listLength(payload.citations);
      return (receipt) => checkMembers(receipt) ?? (receipt.citation_summary?.total === citationCount
        ? null
        : 'Signed doc_quarantine receipt citation_summary disagrees with submitted request about how many citations were sent.');
    },
  },
  {
    method: 'checkPayeeShield',
    tool: 'check_payee_shield',
    api: 'payee_shield',
    path: '/v1/finance/payee-shield',
    kind: 'payee_shield',
    schema: 'presencis-payee-shield-v1',
    label: 'Payee shield',
    monetary: true,
    exactIntFields: PAYEE_EXACT_INT_FIELDS,
    echoes: ['payment_id', 'evaluated_at', 'amount_minor_units', 'currency'],
    bind(payload) {
      const checkMembers = expectMembers('payee_shield', [
        ['rail', payload.payee?.rail],
        ['high_value_threshold_minor_units', payload.high_value_threshold_minor_units ?? 1_000_000],
      ]);
      const checkMask = expectMembers('payee_shield', [['rail_masked', expectedRailMasked(payload.payee)]]);
      const exposesCoordinate = coordinateExposure(payload);
      const checkDigests = expectMembers('payee_shield', payeeDigests(payload.payee));
      const knownIds = new Set((Array.isArray(payload.known_payees) ? payload.known_payees : []).map((known) => known?.payee_id));
      const changesBank = payload.bank_change !== undefined;
      return (receipt) => {
        const mismatch = checkMembers(receipt);
        if (mismatch !== null) return mismatch;
        if (exposesCoordinate(receipt)) {
          return 'Signed payee_shield receipt repeats a submitted bank coordinate, which it may carry only as a mask and a digest.';
        }
        const maskMismatch = checkMask(receipt);
        if (maskMismatch !== null) return maskMismatch;
        const otherDigest = checkDigests(receipt);
        if (otherDigest !== null) return otherDigest;
        const { directory_match: standing, matched_known_payee_id: matched, cooling_satisfied: cooled } = receipt;
        // Only a payee that the directory does not have is matched to nobody, so an empty directory leaves no other answer.
        if (standing === 'uncatalogued_payee' ? matched !== null : !knownIds.has(matched)) {
          return 'Signed payee_shield receipt directory_match or matched_known_payee_id disagrees with the submitted known_payees.';
        }
        return (changesBank ? typeof cooled === 'boolean' : cooled === null)
          ? null
          : 'Signed payee_shield receipt cooling_satisfied disagrees with submitted request about whether a change of bank details was declared.';
      };
    },
  },
  {
    method: 'checkSovereigntyDial',
    tool: 'check_sovereignty_dial',
    api: 'sovereignty_dial',
    path: '/v1/governance/sovereignty-dial',
    kind: 'sovereignty_dial',
    schema: 'presencis-sovereignty-dial-v1',
    label: 'Sovereignty dial',
    exactIntFields: SOVEREIGNTY_DIAL_EXACT_INT_FIELDS,
    echoes: ['dial_position'],
    bind({ policy_id, action, context }) {
      const checkMembers = expectMembers('sovereignty_dial', [
        ['policy_id', policy_id ?? null],
        ['action_kind', action?.kind],
        ['target_provider_class', action?.target_provider_class],
        ['target_jurisdiction', action?.target_jurisdiction ?? null],
        ['document_classification', context?.document_classification],
        ['max_permitted_risk_tier', context?.max_permitted_risk_tier ?? 2],
        // An action inherits the highest risk around it, never the average.
        ['effective_risk_tier', Math.max(
          CLASSIFICATIONS.indexOf(context?.document_classification), figure(context?.tool_risk_tier), figure(context?.session_risk_tier),
        )],
      ]);
      // The receipt does not repeat the list of allowed countries, so only the request can show that a destination is not on it.
      const named = context?.allowed_jurisdictions;
      const allowed = Array.isArray(named) ? named : DEFAULT_ALLOWED_JURISDICTIONS;
      return (receipt) => {
        const mismatch = checkMembers(receipt);
        if (mismatch !== null) return mismatch;
        const { target_jurisdiction: target, deny_reasons: reasons, verdict } = receipt;
        const isBarred = leavesTenant(receipt) && target !== null && !allowed.includes(target);
        const hasBarredReason = Array.isArray(reasons) && reasons.includes('target_jurisdiction_not_allowed');
        if (isBarred && (verdict !== 'deny' || !hasBarredReason)) {
          return 'Signed sovereignty_dial receipt disagrees with submitted request, whose target_jurisdiction is not an allowed one: it must deny the action and list target_jurisdiction_not_allowed.';
        }
        if (!isBarred && leavesTenant(receipt) && target !== null && verdict === 'deny' && hasBarredReason &&
          verifyReceiptArtifacts(receipt, { receipt }).ok) {
          return 'Signed sovereignty_dial receipt disagrees with submitted request: target_jurisdiction_not_allowed cannot appear for an allowed destination.';
        }
        return null;
      };
    },
  },
  {
    method: 'auditCommerceMargin',
    tool: 'audit_commerce_margin',
    api: 'commerce_margin',
    path: '/v1/compute/commerce-margin',
    kind: 'commerce_margin',
    schema: 'presencis-commerce-margin-v1',
    label: 'Commerce margin',
    exactNumbers: true,
    echoes: ['order_id', 'currency', 'tax_mode', 'margin_floor_bps'],
    // Each line must be the submitted one, in the submitted order, at the price and the landed cost that its quantity gives.
    bind(payload) {
      const lines = listOf(payload.lines).map((line) => ({
        sku: line?.sku, quantity: line?.quantity, vat_rate_bps: line?.vat_rate_bps,
        list_minor: figure(line?.quantity) * figure(line?.unit_price_minor), landed_cost_minor: landedCostOf(line),
      }));
      const { prior_refunds_minor: prior, requested_refund_minor: requested } = payload;
      const delivery = figure(payload.promo?.shipping_cost_minor ?? 0);
      const checkRows = expectRows('commerce_margin', 'lines', lines, ['sku', 'quantity', 'vat_rate_bps', 'list_minor', 'landed_cost_minor']);
      const isRefund = prior !== undefined || requested !== undefined;
      return firstRefusal(checkRows, ({ refund }) => ((refund !== null) === isRefund &&
        (refund === null || (refund?.prior_refunds_minor === (prior ?? 0) && refund.requested_refund_minor === (requested ?? 0)))
        ? null : 'Signed commerce_margin receipt refund disagrees with submitted request.'),
      // Delivery is the one cost that no line shows, and only the request says what it was.
      ({ lines: signed, total_landed_cost_minor: cost }) => (cost === null || cost === listOf(signed)
        .reduce((total, line) => total + line.landed_cost_minor, delivery)
        ? null : 'Signed commerce_margin receipt total_landed_cost_minor disagrees with submitted request.'));
    },
  },
  {
    method: 'checkDecimalMigration',
    tool: 'check_decimal_migration',
    api: 'decimal_migration',
    path: '/v1/compute/decimal-migration',
    kind: 'decimal_migration',
    schema: 'presencis-decimal-migration-v1',
    label: 'Decimal migration',
    exactNumbers: true,
    echoes: ['migration_id', 'rounding_mode'],
    // A request gives a currency or a number of places. The receipt states both, and only the one that was sent can be compared.
    bind(payload) {
      return firstRefusal(
        expectMembers('decimal_migration', [
          ['currency', payload.currency ?? null], ...(payload.scale === undefined ? [] : [['scale', payload.scale]]),
        ]),
        expectRows('decimal_migration', 'records', payload.records, ['record_id', 'operation', 'legacy_output', 'candidate_output']),
      );
    },
  },
  {
    method: 'checkAgentShield',
    tool: 'check_agent_shield',
    api: 'agent_shield',
    path: '/v1/compute/agent-shield',
    kind: 'agent_shield',
    schema: 'presencis-agent-shield-v1',
    label: 'Agent shield',
    exactNumbers: true,
    echoes: ['session_id'],
    bind: (payload) => expectRows('agent_shield', 'actions', payload.proposed_actions, ['action_id', 'kind']),
  },
  {
    method: 'planCausalUndo',
    tool: 'plan_causal_undo',
    api: 'causal_undo',
    path: '/v1/compute/causal-undo',
    kind: 'causal_undo',
    schema: 'presencis-causal-undo-v1',
    label: 'Causal undo',
    exactNumbers: true,
    echoes: ['session_id', 'target_agent_id'],
    // Every targeted action has to turn up once, and one that cannot be taken back only among the outside effects. Which of the
    // others are taken back, in which order, and what holds the rest is worked out here from the log. What the receipt says about
    // its own reversals is never the measure for its conflicts.
    bind({ actions, target_agent_id: agent, target_action_ids: ids }) {
      const log = listOf(actions).filter(isPlainObject)
        .map(({ action_id, agent_id, resource, reversibility }) => ({ action_id, agent_id, resource, reversibility }));
      const chosen = Array.isArray(ids) ? new Set(ids) : null;
      const targets = log.filter((action) => action.agent_id === agent && (chosen === null || chosen.has(action.action_id)));
      const named = (isReversible) => targets.filter((action) => (action.reversibility === 'reversible') === isReversible)
        .map((action) => action.action_id);
      return firstRefusal(
        expectMembers('causal_undo', [['action_count', listLength(actions)], ['target_count', targets.length]]),
        ({ revert_in_order: reverted, quarantined_conflicts: conflicts, external_effects: effects }) => {
          const held = listOf(conflicts).flatMap((conflict) => listOf(conflict?.target_action_ids)).map((action_id) => ({ action_id }));
          return namesExactly([...listOf(reverted), ...held], 'action_id', named(true)) && namesExactly(effects, 'action_id', named(false))
            ? null : 'Signed causal_undo receipt disagrees with submitted request about which actions were to be undone.';
        },
        ({ revert_in_order: reverted, quarantined_conflicts: conflicts }) => {
          const expected = undoFromLog(log, targets);
          if (!sameValues(reverted.map((action) => [action.action_id, action.resource, action.restores_state_after]), expected.reverted)) {
            return 'Signed causal_undo receipt revert_in_order disagrees with submitted request about what can be taken back, or in which order.';
          }
          return sameValues(conflicts.map((conflict) => [conflict.resource, conflict.target_action_ids, conflict.blocker_action_ids]), expected.held)
            ? null : 'Signed causal_undo receipt quarantined_conflicts disagree with submitted request.';
        },
      );
    },
  },
  {
    method: 'arbitrateDecision',
    tool: 'arbitrate_decision',
    api: 'decision_arbiter',
    path: '/v1/compute/decision-arbiter',
    kind: 'decision_arbiter',
    schema: 'presencis-decision-arbiter-v1',
    label: 'Decision arbiter',
    exactNumbers: true,
    echoes: ['review_id'],
    // The receipt carries the digest of each quotation and never its text, so the submitted text is hashed here to compare them.
    bind(payload) {
      const citations = listOf(payload.citations).map((citation) => ({
        ...citation, quoted_sha256: citation?.quoted_sha256 ?? textDigest(citation?.quoted_text),
      }));
      const tasks = listOf(payload.blocked_tasks);
      const freedBy = (id) => tasks.filter((task) => listLength(task?.decision_ids) === 1 && task.decision_ids[0] === id)
        .map((task) => task.task_id);
      return firstRefusal(
        expectMembers('decision_arbiter', [['task_count', tasks.length]]),
        expectRows('decision_arbiter', 'citations', citations, ['citation_id', 'doc_id', 'byte_start', 'byte_end', 'quoted_sha256']),
        ({ plans, decisions, top_unlocking_decision_id: top, top_unlocked_task_ids: freed }) =>
          (listOf(plans).reduce((total, plan) => total + plan.reviewer_count, 0) === listLength(payload.critiques) &&
            namesExactly(decisions, 'decision_id', [...new Set(tasks.flatMap((task) => listOf(task?.decision_ids)))]) &&
            JSON.stringify(freed) === JSON.stringify(freedBy(top))
            ? null : 'Signed decision_arbiter receipt disagrees with submitted request about its reviews, its decisions, or the tasks that one frees.'),
      );
    },
  },
  {
    method: 'planTokenDiet',
    tool: 'plan_token_diet',
    api: 'token_diet',
    path: '/v1/compute/token-diet',
    kind: 'token_diet',
    schema: 'presencis-token-diet-v1',
    label: 'Token diet',
    exactNumbers: true,
    echoes: ['call_id', 'escalation_target', 'max_context_bytes'],
    bind({ tools, messages, attachments, stale_threshold: threshold }) {
      const sizeOf = (list, field) => listOf(list).reduce((total, entry) => total + figure(entry?.[field]), 0);
      const idle = listOf(tools).filter((tool) => tool?.referenced === false).map((tool) => tool.name);
      return firstRefusal(
        expectMembers('token_diet', [
          ['stale_threshold', threshold ?? 10],
          ['original_bytes', sizeOf(tools, 'schema_bytes') + sizeOf(messages, 'bytes') + sizeOf(attachments, 'bytes')],
        ]),
        ({ stripped_tools: stripped }) => (JSON.stringify(stripped) === JSON.stringify(idle)
          ? null : 'Signed token_diet receipt stripped_tools disagrees with submitted request.'),
      );
    },
  },
  {
    method: 'verifyLicence',
    tool: 'verify_licence',
    api: 'licence_verify',
    path: '/v1/compute/licence-verify',
    kind: 'licence_verify',
    schema: 'presencis-licence-verify-v1',
    label: 'Licence verification',
    exactNumbers: true,
    echoes: ['evaluated_at', 'issuer_public_key_hex'],
    // The signature is for the service to judge. Every limit can be held against the request. A licence is in force from
    // not_before to expires_at, both included, and only when it was not issued after its own end.
    bind({ evaluated_at: evaluated, licence, runtime_context: use }) {
      const bound = licence?.bound_fingerprint_sha256;
      const isInOrder = (earlier, later) => typeof earlier === 'string' && typeof later === 'string' && compareTime(earlier, later) <= 0;
      const settled = [
        ['validity_window', isInOrder(licence?.issued_at, licence?.expires_at) && isInOrder(licence?.not_before, evaluated) &&
          isInOrder(evaluated, licence?.expires_at)],
        ['revocation_epoch', figure(licence?.revocation_epoch) >= figure(use?.min_revocation_epoch)],
        ['feature_entitled', listOf(licence?.allowed_features).includes(use?.requested_feature)],
        ['seat_ceiling', figure(use?.active_seats) <= figure(licence?.max_seats)],
        ['node_ceiling', figure(use?.active_nodes) <= figure(licence?.max_nodes)],
        ['fingerprint_binding', bound === undefined || bound === use?.observed_fingerprint_sha256],
      ];
      return firstRefusal(
        expectMembers('licence_verify', [
          ['licence_id', licence?.licence_id],
          ['product', licence?.product],
          ['expires_at', licence?.expires_at],
          ['requested_feature', use?.requested_feature],
          ['canonical_payload_sha256', isPlainObject(licence) ? documentHash(licence) : null],
          ['fingerprint_bound', bound !== undefined],
          ['seats_remaining', Math.max(0, figure(licence?.max_seats) - figure(use?.active_seats))],
          ['nodes_remaining', Math.max(0, figure(licence?.max_nodes) - figure(use?.active_nodes))],
        ]),
        ({ failed_checks: failed }) => (settled.every(([check, holds]) => listOf(failed).includes(check) === !holds)
          ? null : 'Signed licence_verify receipt failed_checks disagree with submitted request.'),
      );
    },
  },
  {
    method: 'replayPolicy',
    tool: 'replay_policy',
    api: 'policy_replay',
    path: '/v1/compute/policy-replay',
    kind: 'policy_replay',
    schema: 'presencis-policy-replay-v1',
    label: 'Policy replay',
    exactNumbers: true,
    echoes: ['replay_id', 'max_allowed_flips', 'max_false_negatives', 'default_effect'],
    bind(payload) {
      const events = listOf(payload.historical_events).filter(isPlainObject);
      const reviewed = (expected, was) => events.filter((event) => event?.expected_outcome === expected && event.historical_decision === was).length;
      return firstRefusal(
        expectMembers('policy_replay', [
          ['total_events', listLength(payload.historical_events)],
          ['reviewed_events', events.filter((event) => event?.expected_outcome !== undefined).length],
          ['historical_false_positives', reviewed('allow', 'deny')],
          ['historical_false_negatives', reviewed('deny', 'allow')],
        ]),
        ({ rule_matches: rules }) => (namesExactly(rules, 'rule_id', listOf(payload.candidate_rules).map((rule) => rule?.rule_id))
          ? null : 'Signed policy_replay receipt rule_matches disagrees with submitted request.'),
        // A flip turns a decision round, so an event can only be listed against the decision that the request recorded for it.
        ({ allow_to_deny_flips: tightened, deny_to_allow_flips: loosened }) => ([[tightened, 'allow'], [loosened, 'deny']]
          .every(([flips, was]) => listOf(flips?.event_ids)
            .every((id) => events.some((event) => event.event_id === id && event.historical_decision === was)))
          ? null : 'Signed policy_replay receipt flips disagree with submitted request about which events there were and how they were decided.'),
        // With the flips known, so is every new decision, and with it each mistake and incident that a review can be held to.
        (receipt) => {
          const turned = new Set([receipt.allow_to_deny_flips, receipt.deny_to_allow_flips].flatMap((flips) => flips.event_ids));
          const now = ({ event_id: id, historical_decision: was }) => (turned.has(id) === (was === 'allow') ? 'deny' : 'allow');
          const idsWhere = (expected, decided, was = null) => events.filter((event) => event.expected_outcome === expected &&
            now(event) === decided && (was === null || event.historical_decision === was)).map((event) => event.event_id);
          return [
            ['false_positive_event_ids', idsWhere('allow', 'deny')], ['false_negative_event_ids', idsWhere('deny', 'allow')],
            ['incident_prevented_event_ids', idsWhere('deny', 'deny', 'allow')], ['incident_introduced_event_ids', idsWhere('deny', 'allow', 'deny')],
          ].every(([field, ids]) => listLength(receipt[field]) === ids.length && ids.every((id) => receipt[field].includes(id)))
            ? null : 'Signed policy_replay receipt mistakes and incidents disagree with submitted request.';
        },
      );
    },
  },
].map((operation) => Object.freeze({
  ...NO_INTEGER_POLICY,
  echoes: [],
  optionalEchoes: [],
  bind: null,
  artifactRequested: null,
  maxResponseBytes: MAX_RESPONSE_BYTES,
  ...operation,
  command: operation.tool.replaceAll('_', '-'),
})));
const COMPUTE_BY_METHOD = new Map(COMPUTE_OPERATIONS.map((operation) => [operation.method, operation]));

// Fixed text per operation: the offending value is never quoted back.
export function exactIntegerRefusal({
  label, monetary, exactIntFields, exactIntObjects, exactIntArrays, exactSignedIntOrBoolObjects, exactNumbers = false,
}) {
  if (exactNumbers) return `${label} integer fields (every number in the request) must be exact safe integers. A fraction is refused, never rounded.`;
  const nonNegative = [
    ...exactIntFields,
    ...[...exactIntObjects].map((name) => `every ${name} component`),
    ...[...exactIntArrays].map((name) => `every ${name} element`),
    ...(monetary ? ['every *_minor_units member'] : []),
  ];
  const signed = [...exactSignedIntOrBoolObjects].map((name) => `every member of ${name}`);
  const objects = [...exactIntObjects, ...exactSignedIntOrBoolObjects];
  return [
    ...[
      [nonNegative, 'exact non-negative safe integers.'],
      [signed, 'exact safe integers, positive or negative, or booleans.'],
    ]
      .filter(([names]) => names.length > 0)
      .map(([names, rule]) => `${label} integer fields (${names.join(', ')}) must be ${rule}`),
    ...objects.map((name) => `${name} must be a JSON object.`),
  ].join(' ');
}

// The value-level form of the check that the CLI and the MCP server run on raw text while parsing. A member that takes only
// exact integers is refused here, and never sent, whatever else stands in it: a fraction, text, null, a boolean, a list, or
// an object. So is anything but an object where the policy names an object of such members. A member of one may bear the
// name of another, and is then an integer like the rest. field and parent follow the parser: neither survives a step into an
// array, and open says whether the value stands inside an object of openObjects.
function hasInexactInteger(value, policy, field = null, parent = null, open = false) {
  if (policy.exactSignedIntOrBoolObjects.has(parent)) return typeof value !== 'boolean' && !Number.isSafeInteger(value);
  const isNamed = policy.exactIntFields.has(field) || (policy.monetary && Boolean(field?.endsWith('_minor_units')));
  if (policy.exactIntObjects.has(parent) || (isNamed && (typeof value === 'number' || !open))) return !isCount(value);
  const isExactObject = policy.exactIntObjects.has(field) || policy.exactSignedIntOrBoolObjects.has(field);
  if (isExactObject && !open && !isPlainObject(value)) return true;
  if (Array.isArray(value)) {
    const exactElements = policy.exactIntArrays.has(field);
    return value.some((item) => (exactElements ? !isCount(item) : hasInexactInteger(item, policy, null, null, open)));
  }
  const inside = open || policy.openObjects.has(field);
  return isPlainObject(value) && Object.keys(value).some((key) => hasInexactInteger(value[key], policy, key, field, inside));
}

// Whether a number anywhere in a document is not an exact safe integer, for the operations that take no other.
function hasInexactNumber(value) {
  if (typeof value === 'number') return !Number.isSafeInteger(value);
  return value !== null && typeof value === 'object' && Object.values(value).some(hasInexactNumber);
}

// Whether an object has the fixed values, such as the operator of a condition, that tell one form of it from the others.
const isOfForm = (value, form) => Object.entries(form.properties ?? {}).every(([name, member]) => {
  const fixed = member.enum ?? (Object.hasOwn(member, 'const') ? [member.const] : null);
  return fixed === null || fixed.includes(value[name]);
});

// Whether a member that the published contract of an operation gives as an integer holds text, a boolean, null, a list, or an object.
// The policy of these operations is about numbers and names no member, so the contract says where one belongs. Null is accepted only
// where the contract lists it, as it does for a cost that is not known. A member that may hold several other types, such as an
// attribute of a replayed decision, is not one of these. Where an object has several forms, only those that it is of count.
function hasMisplacedInteger(value, schema) {
  if (schema === undefined) return false;
  if (schema.type === 'integer') return !Number.isSafeInteger(value);
  if (Array.isArray(schema.type) && schema.type.every((type) => ['integer', 'null'].includes(type))) {
    return value !== null && !Number.isSafeInteger(value);
  }
  if (value === null) return false;
  if (Array.isArray(value)) return value.some((item) => hasMisplacedInteger(item, schema.items));
  if (!isPlainObject(value)) return false;
  const forms = (schema.oneOf ?? []).filter((form) => isOfForm(value, form));
  return (forms.length > 0 && forms.every((form) => hasMisplacedInteger(value, form))) || Object.entries(schema.properties ?? {})
    .some(([name, member]) => Object.hasOwn(value, name) && hasMisplacedInteger(value[name], member));
}

// The same policies for the ledger writes and the attestation check. The mandate methods name their one amount themselves.
// The metadata of a procurement record belongs to the caller.
const PROCUREMENT_OPEN_OBJECTS = new Set(['metadata']);
export const LEDGER_INTEGER_POLICIES = new Map([
  ['privacy_charge', { label: 'Privacy charge', exactIntFields: PRIVACY_EXACT_INT_FIELDS }],
  ['verify_attestation', {
    label: 'Attestation', exactIntFields: ATTESTATION_EXACT_INT_FIELDS, exactIntObjects: ATTESTATION_EXACT_INT_OBJECTS,
  }],
  ['procurement_screen', { label: 'Procurement record', monetary: true, openObjects: PROCUREMENT_OPEN_OBJECTS }],
  ['vcg_clear', { label: 'VCG clearing round', monetary: true, exactIntFields: COMMERCE_EXACT_INT_FIELDS }],
  ['spatial_tax_calculate', { label: 'Tax calculation', monetary: true, exactIntFields: COMMERCE_EXACT_INT_FIELDS }],
  ['custody_open_ceremony', { label: 'Custody ceremony', exactIntFields: CUSTODY_EXACT_INT_FIELDS }],
].map(([tool, policy]) => [tool, Object.freeze({ ...NO_INTEGER_POLICY, ...policy })]));
const INTEGER_POLICIES = new Map([...LEDGER_INTEGER_POLICIES, ...COMPUTE_OPERATIONS.map((operation) => [operation.tool, operation])]);

// Returns why a tool must not send this document, or null. A tool without an exact-integer policy sends whatever it is given.
export function documentIntegerRefusal(tool, document) {
  const policy = INTEGER_POLICIES.get(tool);
  if (policy === undefined) return null;
  const isInexact = policy.exactNumbers
    ? hasInexactNumber(document) || hasMisplacedInteger(document, COMPUTE_DOCUMENT_SCHEMAS[tool])
    : hasInexactInteger(document, policy);
  return isInexact ? exactIntegerRefusal(policy) : null;
}

// Everything that the receipt of one compute operation is held to, read from the request. The live call and the check of a
// saved receipt both use this, so neither accepts what the other refuses. Returns { error } for a request that would not be
// sent, and otherwise its canonical text, whether it asks for the optional artifact, and refusalFor(receipt), which says why a
// receipt does not answer it, or null.
function requestBinding(operation, payload) {
  const { kind, schema, label, echoes, optionalEchoes, bind, artifactRequested } = operation;
  if (!isPlainObject(payload)) return { error: `${label} payload must be a JSON object.` };
  let body;
  try {
    body = canonicalize(payload);
  } catch {
    return { error: `${label} payload contains values outside the JSON data model.` };
  }
  const inexact = documentIntegerRefusal(operation.tool, payload);
  if (inexact !== null) return { error: inexact };
  const expectedDocSha = sha256Hex(body);
  const echoed = [...echoes, ...optionalEchoes.filter((field) => payload[field] !== undefined)]
    .map((field) => [field, payload[field]]);
  // Every check reads its request with care. Should one still meet a member it cannot read, the request is refused by name, and the
  // caller learns that nothing was compared.
  let checkRequest;
  let requested;
  try {
    checkRequest = bind ? bind(payload) : () => null;
    requested = artifactRequested ? artifactRequested(payload) : null;
  } catch {
    return { error: `${label} payload has a member of another type than the request takes, so no receipt can be held to it.` };
  }
  return {
    error: null,
    body,
    requested,
    refusalFor(receipt) {
      if (receipt.kind !== kind || receipt.schema !== schema) {
        return `Expected ${kind} receipt, got another receipt kind or schema.`;
      }
      if (receipt.doc_sha256 !== expectedDocSha) {
        return `Signed ${kind} receipt doc_sha256 disagrees with submitted request.`;
      }
      const mismatched = echoed.find(([field, value]) => receipt[field] !== value);
      if (mismatched !== undefined) {
        return `Signed ${kind} receipt ${mismatched[0]} disagrees with submitted request.`;
      }
      try {
        return checkRequest(receipt);
      } catch {
        return `Signed ${kind} receipt disagrees with submitted request: a member that answers it is missing or malformed.`;
      }
    },
  };
}

// The API slugs that a saved receipt can be bound to, and the operation that a receipt of one of them answers. Two operations
// share a slug where one API has two endpoints, and the kind of the receipt tells them apart. A receipt of neither kind is left
// to the first, whose binding refuses it.
export const COMPUTE_API_SLUGS = Object.freeze([...new Set(COMPUTE_OPERATIONS.map((operation) => operation.api))]);
export function computeOperationFor(slug, receipt) {
  const operations = COMPUTE_OPERATIONS.filter((operation) => operation.api === slug);
  return operations.find((operation) => operation.kind === receipt?.kind) ?? operations[0] ?? null;
}

// Reads the text of the request that a saved receipt should answer, under the integer policy of its own operation, as the live
// command reads a request. Parsing rounds 4500.00000000000000001 to 4500, so whoever still has the text has to check it here,
// and not the document made from it. Returns { error, document }, with an error of fixed text that quotes nothing.
export function readExpectedDocument(text, expectedOperation, receipt) {
  const operation = computeOperationFor(expectedOperation, receipt);
  try {
    return { error: null, document: parseJsonStrict(text, operation ?? {}) };
  } catch (err) {
    const isInexact = ['invalid_exact_integer', 'invalid_minor_units'].includes(err?.message);
    const why = operation !== null && isInexact ? exactIntegerRefusal(operation) : 'It must be strict RFC 8259 JSON with numbers in the finite range.';
    return { error: `expected_document cannot be used. ${why}`, document: undefined };
  }
}

// What the MCP tool and the CLI answer when the operation or the document cannot be used. Nothing was held to a request then.
export const bindingArgumentRefusal = (error) => ({ ok: false, code: 'invalid_argument', error, request_binding_checked: false });

// The binding of a saved receipt to the request that it should answer. Returns { binding: null } when neither the operation nor
// the document was given, and { error } when only one was or when either cannot be used. Fixed text: neither is quoted back.
export function savedRequestBinding(receipt, expectedOperation, expectedDocument) {
  if (expectedOperation === undefined && expectedDocument === undefined) return { error: null, binding: null };
  if (expectedOperation === undefined || expectedDocument === undefined) {
    return { error: 'expected_operation and expected_document must be supplied together. One alone cannot show which request a receipt answers.' };
  }
  const operation = computeOperationFor(expectedOperation, receipt);
  if (operation === null) return { error: `expected_operation must be one of: ${COMPUTE_API_SLUGS.join(', ')}.` };
  const { error, ...binding } = requestBinding(operation, expectedDocument);
  return error === null ? { error, binding } : { error: `expected_document cannot be used. ${error}` };
}

export const LIVE_APIS = Object.freeze([
  {
    slug: 'bom',
    name: 'BOM & Inventory Verification API',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/verify/bom'],
    limit: '512 KiB JSON body',
    docs_url: 'https://presencis.dev/apis/bom/',
    mcp_tools: ['verify_bom'],
  },
  {
    slug: 'compute',
    name: 'Compute & Energy Attestation API',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/compute/attest'],
    limit: '512 KiB JSON body',
    docs_url: 'https://presencis.dev/apis/compute/',
    mcp_tools: ['attest_compute'],
  },
  {
    slug: 'tfpak',
    name: 'Signed Pack Verification API (TFPAK001)',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/verify/tfpak'],
    limit: '4 MiB JSON envelope hosted; ~11 MiB binary pack over MCP stdio; up to 64 MiB payload via local CLI verify-tfpak-offline',
    docs_url: 'https://presencis.dev/apis/tfpak/',
    mcp_tools: ['verify_tfpak', 'verify_tfpak_offline'],
  },
  {
    slug: 'ratchet',
    name: 'Living VSBOM Ratchet Ledger API',
    tier: 'tier1_eu_ledger',
    operations: ['POST /v1/vsbom/ratchet', 'GET /v1/vsbom/ratchet/{subject}'],
    limit: '512 KiB JSON body · EU-jurisdiction isolated ledger',
    docs_url: 'https://presencis.dev/apis/ratchet/',
    mcp_tools: ['ratchet_append', 'ratchet_head'],
  },
  {
    slug: 'mandates',
    name: 'Non-Custodial Spend Mandate API',
    tier: 'tier1_eu_ledger',
    operations: [
      'POST /v1/mandates',
      'POST /v1/mandates/{id}/reserve',
      'POST /v1/mandates/{id}/settle',
      'POST /v1/mandates/{id}/abort',
      'POST /v1/mandates/{id}/refund',
      'GET /v1/mandates/{id}/tape?after=0',
    ],
    limit: '512 KiB JSON body · EU-jurisdiction isolated ledger · 50 receipts/page',
    docs_url: 'https://presencis.dev/apis/mandates/',
    mcp_tools: [
      'mandate_open',
      'mandate_reserve',
      'mandate_settle',
      'mandate_abort',
      'mandate_refund',
      'mandate_tape',
    ],
  },
  {
    slug: 'release',
    name: 'Dual-Signed Artifact & Model Release API',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/release/sign'],
    limit: '512 KiB JSON body',
    docs_url: 'https://presencis.dev/apis/release/',
    mcp_tools: ['sign_release'],
  },
  {
    slug: 'causal',
    name: 'Causal ADMG & Citation Verification API',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/causal/verify'],
    limit: '512 KiB JSON body · <= 8 observed ADMG nodes · <= 32 citation anchors',
    docs_url: 'https://presencis.dev/apis/causal/',
    mcp_tools: ['verify_causal'],
  },
  {
    slug: 'provenance',
    name: 'Provenance & Merkle Audit-Chain API',
    tier: 'tier1_eu_ledger',
    operations: [
      'POST /v1/provenance/chains/{chain_id}/events',
      'GET /v1/provenance/chains/{chain_id}/head',
      'GET /v1/provenance/chains/{chain_id}/tape?after=0',
      'GET /v1/provenance/chains/{chain_id}/proof/{seq}',
    ],
    limit: '512 KiB JSON body · EU-jurisdiction isolated ledger · RFC 6962 Merkle proofs',
    docs_url: 'https://presencis.dev/apis/provenance/',
    mcp_tools: ['provenance_append', 'provenance_head', 'provenance_tape', 'provenance_proof'],
  },
  {
    slug: 'privacy',
    name: 'Rényi-DP Privacy Budget Accountant API',
    tier: 'tier1_eu_ledger',
    operations: [
      'POST /v1/privacy/budgets',
      'POST /v1/privacy/budgets/{budget_id}/charge',
      'GET /v1/privacy/budgets/{budget_id}/tape?after=0',
    ],
    limit: '512 KiB JSON body · EU-jurisdiction isolated ledger · 9-order upward-rounded RDP',
    docs_url: 'https://presencis.dev/apis/privacy/',
    mcp_tools: ['privacy_create_budget', 'privacy_charge', 'privacy_tape'],
  },
  {
    slug: 'attestation',
    name: 'Hardware & Enclave Attestation Verification API',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/attestation/verify'],
    limit: '512 KiB JSON body · <= 32 expected measurements · <= 8 KiB quote payload',
    docs_url: 'https://presencis.dev/apis/attestation/',
    mcp_tools: ['verify_attestation'],
  },
  {
    slug: 'procurement',
    name: 'Verified Procurement & Supplier Fraud Screening API',
    tier: 'tier1_eu_ledger',
    operations: [
      'POST /v1/procurement/ledgers/{ledger_id}/screen',
      'GET /v1/procurement/ledgers/{ledger_id}/head',
      'GET /v1/procurement/ledgers/{ledger_id}/tape?after=0',
    ],
    limit: '512 KiB JSON body · EU-jurisdiction isolated ledger · 50 receipts/page',
    docs_url: 'https://presencis.dev/apis/procurement/',
    mcp_tools: ['procurement_screen', 'procurement_head', 'procurement_tape'],
  },
  {
    slug: 'policy_drift',
    name: 'Independent Regulatory Drift & Policy Monitor API',
    tier: 'tier1_eu_ledger',
    operations: [
      'POST /v1/policy/baselines',
      'POST /v1/policy/baselines/{baseline_id}/check',
      'GET /v1/policy/baselines/{baseline_id}/tape?after=0',
    ],
    limit: '512 KiB JSON body · EU-jurisdiction isolated ledger · <= 64 baseline controls · <= 128 observed controls · <= 128-byte string states · <= 32 KiB receipts · 50 receipts/page',
    docs_url: 'https://presencis.dev/apis/policy-drift/',
    mcp_tools: ['policy_create_baseline', 'policy_check_drift', 'policy_tape'],
  },
  {
    slug: 'vcg_tax',
    name: 'VCG Clearing & Spatial Tax Engine API',
    tier: 'tier1_eu_ledger',
    operations: [
      'POST /v1/commerce/clearings/{clearing_id}/vcg',
      'POST /v1/commerce/clearings/{clearing_id}/tax',
      'GET /v1/commerce/clearings/{clearing_id}/tape?after=0',
    ],
    limit: '512 KiB JSON body · EU-jurisdiction isolated ledger · <= 64 bids · <= 32 units capacity',
    docs_url: 'https://presencis.dev/apis/vcg-tax/',
    mcp_tools: ['vcg_clear', 'spatial_tax_calculate', 'commerce_tape'],
  },
  {
    slug: 'threshold_custody',
    name: 'Threshold Custody & Quorum Approval API',
    tier: 'tier1_eu_ledger',
    operations: [
      'POST /v1/custody/ceremonies',
      'POST /v1/custody/ceremonies/{ceremony_id}/approve',
      'GET /v1/custody/ceremonies/{ceremony_id}/tape?after=0',
    ],
    limit: '512 KiB JSON body · EU-jurisdiction isolated ledger · <= 16 participants · <= 30-day ceremony',
    docs_url: 'https://presencis.dev/apis/threshold-custody/',
    mcp_tools: ['custody_open_ceremony', 'custody_approve_ceremony', 'custody_tape'],
  },
  {
    slug: 'pii_scrub',
    name: 'PII & Secret Scrubbing API',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/privacy/pii-scrub'],
    limit: '512 KiB JSON body · <= 64 KiB text · <= 64 DICOM tags · <= 16 custom literals · 1 Compute Credit',
    docs_url: 'https://presencis.dev/apis/pii-scrub/',
    mcp_tools: ['scrub_pii'],
  },
  {
    slug: 'erasure_dispersal',
    name: 'Erasure Dispersal & Reconstruction API',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/custody/disperse', 'POST /v1/custody/reconstruct'],
    limit: '512 KiB JSON body · <= 64 KiB payload · 2 <= k <= n <= 16 shards · 2 Compute Credits',
    docs_url: 'https://presencis.dev/apis/erasure-dispersal/',
    mcp_tools: ['disperse_erasure', 'reconstruct_erasure'],
  },
  {
    slug: 'residency_siem',
    name: 'Data Residency & SIEM Export API',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/sovereignty/residency', 'POST /v1/sovereignty/siem-export'],
    limit: '512 KiB JSON body · <= 64 destinations · <= 128 findings · 2 Compute Credits',
    docs_url: 'https://presencis.dev/apis/residency-siem/',
    mcp_tools: ['resolve_residency', 'export_siem'],
  },
  {
    slug: 'kyb_resolve',
    name: 'Business Identity (KYB) Resolution API',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/corporate/kyb-resolve'],
    limit: '512 KiB JSON body · <= 16 identifiers · <= 16 registry records · <= 64 ownership edges · 2 Compute Credits',
    docs_url: 'https://presencis.dev/apis/kyb-resolve/',
    mcp_tools: ['resolve_kyb'],
  },
  {
    slug: 'polypharmacy',
    name: 'Polypharmacy Interaction Screening API',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/clinical/polypharmacy'],
    limit: '512 KiB JSON body · <= 20 medications · 3 Compute Credits',
    docs_url: 'https://presencis.dev/apis/polypharmacy/',
    mcp_tools: ['screen_polypharmacy'],
  },
  {
    slug: 'clinical_triage',
    name: 'Hospital HL7v2 Clinical Triage & Specialty Escalation Router API',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/clinical/triage'],
    limit: '512 KiB JSON body · <= 16 KiB HL7 v2 message · <= 64 observations · <= 16 roster entries · 3 Compute Credits',
    docs_url: 'https://presencis.dev/apis/clinical-triage/',
    mcp_tools: ['triage_clinical'],
  },
  {
    slug: 'reg_impact',
    name: 'Cross-Framework Regulatory Impact API',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/regulatory/impact'],
    limit: '512 KiB JSON body · <= 32 changed controls · <= 64 attestations · <= 3 hops · 3 Compute Credits',
    docs_url: 'https://presencis.dev/apis/reg-impact/',
    mcp_tools: ['propagate_reg_impact'],
  },
  {
    slug: 'fairness_matrix',
    name: 'Fairness Reporting & Vendor Matrix API',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/governance/fairness-report', 'POST /v1/governance/vendor-matrix'],
    limit: '512 KiB JSON body · 2-64 groups · 2-32 vendors · <= 32 criteria · 3 Compute Credits',
    docs_url: 'https://presencis.dev/apis/fairness-matrix/',
    mcp_tools: ['report_fairness', 'compare_vendor_matrix'],
  },
  {
    slug: 'knowledge_compiler',
    name: 'Knowledge Pack Compiler API',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/knowledge/compile-pack'],
    limit: '512 KiB JSON body · <= 32 documents · <= 128 KiB total text · <= 128 edges · <= 16 triage rules · 3 Compute Credits',
    docs_url: 'https://presencis.dev/apis/knowledge-compiler/',
    mcp_tools: ['compile_knowledge_pack'],
  },
  {
    slug: 'ai_proposal_gate',
    name: 'AI Proposal Review Gateway API',
    note: 'Returns a service-signed receipt of a declared clinician review. It verifies no signature or credential of a clinician.',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/clinical/ai-proposal'],
    limit: '512 KiB JSON body · <= 32000 characters of proposal text · <= 32 citations · 3 Compute Credits',
    docs_url: 'https://presencis.dev/apis/ai-proposal-gate/',
    mcp_tools: ['review_ai_proposal'],
  },
  {
    slug: 'duty_escalation',
    name: 'Rota-Time Duty & Escalation Ladder Router API',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/clinical/duty-escalation'],
    limit: '512 KiB JSON body · <= 64 established roles · <= 256 rota entries · <= 8 escalation tiers · 3 Compute Credits',
    docs_url: 'https://presencis.dev/apis/duty-escalation/',
    mcp_tools: ['route_duty_escalation'],
  },
  {
    slug: 'ehds_access',
    name: 'EHDS Secondary-Use Health Data Access & Inclusivity API',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/clinical/ehds-access'],
    limit: '512 KiB JSON body · <= 16 purposes · 2-64 cohort strata · 3 Compute Credits',
    docs_url: 'https://presencis.dev/apis/ehds-access/',
    mcp_tools: ['assess_ehds_access'],
  },
  {
    slug: 'life_safety_redirect',
    name: 'Pre-Model Clinical Life-Safety Redirect API',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/safety/life-safety-redirect'],
    limit: '512 KiB JSON body · <= 16384 characters of text · <= 16 requested capabilities · 2 Compute Credits',
    docs_url: 'https://presencis.dev/apis/life-safety-redirect/',
    mcp_tools: ['check_life_safety_redirect'],
  },
  {
    slug: 'model_admission',
    name: 'Model Artifact & Supply-Chain Admission API',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/security/model-admission'],
    limit: '512 KiB JSON body · <= 512 tensors · <= 512 pickle opcodes · <= 256 special tokens · 3 Compute Credits',
    docs_url: 'https://presencis.dev/apis/model-admission/',
    mcp_tools: ['screen_model_admission'],
  },
  {
    slug: 'pqc_cbom',
    name: 'CycloneDX 1.6 PQC CBOM & Jurisdictional Risk Fusion API',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/security/pqc-cbom'],
    limit: '512 KiB JSON body · <= 64 cryptographic assets · 3 Compute Credits',
    docs_url: 'https://presencis.dev/apis/pqc-cbom/',
    mcp_tools: ['audit_pqc_cbom'],
  },
  {
    slug: 'graph_phi',
    name: 'Graph Structural Complexity & Network Resilience API',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/compute/graph-phi'],
    limit: '512 KiB JSON body · 2-64 nodes · <= 512 edges · 3 Compute Credits',
    docs_url: 'https://presencis.dev/apis/graph-phi/',
    mcp_tools: ['analyze_graph_phi'],
  },
  {
    slug: 'decision_gate',
    name: 'Verified Decision Gate API',
    domain: 'Runtime Safety & Guardrails',
    note: 'Evaluate a single decision gate or a 2–4 step gate chain against the first published reference bank of 200 formally verified integer-and-boolean rules, with exact arithmetic and a fail-closed fallback. Custom rule banks for other domains are commissioned separately. Software reference evaluation only: caller supplies upstream observations and no hardware execution occurs.',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/compute/decision-gate'],
    limit: '512 KiB JSON body · 1-4 steps from 200 pinned rules · 3 Compute Credits',
    docs_url: 'https://presencis.dev/apis/decision-gate/',
    mcp_tools: ['evaluate_decision_gate'],
  },
  {
    slug: 'spreadsheet_audit',
    name: 'Exact-Decimal Spreadsheet & Financial Formula Verifier API',
    domain: 'Vertical & Migration',
    note: 'Evaluate declared cell values and financial formulas (SUM, ROUND, IF, NPV, PMT) in exact rational arithmetic alongside an IEEE 754 reference pass. Evaluates submitted JSON only; no workbook binary is parsed and no macro is executed.',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/compute/spreadsheet-audit'],
    limit: '512 KiB JSON body · 1-256 cells · 0-8 decimal places · 3 Compute Credits',
    docs_url: 'https://presencis.dev/apis/spreadsheet-audit/',
    mcp_tools: ['audit_spreadsheet'],
  },
  {
    slug: 'doc_quarantine',
    name: 'Document Macro Quarantine & Citation Integrity API',
    domain: 'Runtime Safety & Guardrails',
    note: 'Screen caller-extracted DOCX, XLSX, PPTX, and PDF parts, relationships, macro streams, field codes, and citation-to-span digests before ingestion. No raw document binary is parsed or executed, so admit means only that none of the listed hazards was found.',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/security/doc-quarantine'],
    limit: '512 KiB JSON body · <= 256 parts · <= 128 relationships · <= 64 macro streams · <= 128 field codes · <= 64 source spans · <= 128 citations · 3 Compute Credits',
    docs_url: 'https://presencis.dev/apis/doc-quarantine/',
    mcp_tools: ['quarantine_document'],
  },
  {
    slug: 'payee_shield',
    name: 'Payee Impersonation & Payment Rail Shield API',
    domain: 'Fiscal & Agentic Commerce',
    note: 'Verify IBAN Mod-97 and US ABA checksums, UK rail structure, Unicode homoglyph and lookalike supplier spoofing, and bank-change cooling-off rules without echoing raw account numbers. Does not initiate payments or query external Confirmation-of-Payee registries.',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/finance/payee-shield'],
    limit: '512 KiB JSON body · <= 64 known payees · 3 Compute Credits',
    docs_url: 'https://presencis.dev/apis/payee-shield/',
    mcp_tools: ['check_payee_shield'],
  },
  {
    slug: 'sovereignty_dial',
    name: 'Workspace Sovereignty Dial & AI Egress Gate API',
    domain: 'Governance & Regulatory',
    note: 'Compile deterministic egress verdicts across zero_ai, local_only, sovereign_fabric, and byo_frontier dial positions with fail-closed jurisdiction checks and inherited risk ceilings. Policy decision only: the calling runtime enforces network isolation and redaction.',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/governance/sovereignty-dial'],
    limit: '512 KiB JSON body · <= 40 allowed jurisdictions · 2 Compute Credits',
    docs_url: 'https://presencis.dev/apis/sovereignty-dial/',
    mcp_tools: ['check_sovereignty_dial'],
  },
  {
    slug: 'commerce_margin',
    name: 'Exact Commerce Margin & Promotion Cliff API',
    domain: 'Fiscal & Agentic Commerce',
    note: 'Audit one order in exact minor units across 33 currencies: mixed-rate VAT line by line, largest-remainder discounts, bundle costs, and gift cards as tender. The margin is that of the order before refunds; cumulative partial refunds are checked to the penny separately. A line without a landed cost is refused and never priced at zero. Figures are the ones you submit: no price, cost, or tax rate is looked up and no money moves.',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/compute/commerce-margin'],
    limit: '512 KiB JSON body · 1-50 lines · <= 12 components per bundle · 33 currencies · 3 Compute Credits',
    docs_url: 'https://presencis.dev/apis/commerce-margin/',
    mcp_tools: ['audit_commerce_margin'],
  },
  {
    slug: 'decimal_migration',
    name: 'Decimal Migration Equivalence API',
    domain: 'Vertical & Migration',
    note: 'Recalculate up to 200 records per call in exact decimal arithmetic under half-up, half-even, or truncating rounding, compare the old and the new result, and check that both totals are conserved to the minor unit. Covers the submitted records only: no source program is read or run.',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/compute/decimal-migration'],
    limit: '512 KiB JSON body · 1-200 records · 6 operations · 2 Compute Credits',
    docs_url: 'https://presencis.dev/apis/decimal-migration/',
    mcp_tools: ['check_decimal_migration'],
  },
  {
    slug: 'agent_shield',
    name: 'Agent Command, Egress & Secret Shield API',
    domain: 'Runtime Safety & Guardrails',
    note: 'Check up to 64 proposed commands, outgoing requests, payloads, and chained calls against your allowlists, workspace root, repeat limit, and depth limit. A credential that is found is reported by place and SHA-256 and never repeated. Static check only: nothing is run, no host is contacted, and the calling runtime enforces the verdict.',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/compute/agent-shield'],
    limit: '512 KiB JSON body · 1-64 actions · <= 64 allowed programs and hosts · 2 Compute Credits',
    docs_url: 'https://presencis.dev/apis/agent-shield/',
    mcp_tools: ['check_agent_shield'],
  },
  {
    slug: 'causal_undo',
    name: 'Selective Multi-Agent Undo Planner API',
    domain: 'Runtime Safety & Guardrails',
    note: 'Plan a selective rollback over a log of up to 200 actions with file and field-level overlap, later writes by other agents quarantined, untouched resources listed, and effects that cannot be undone reported as such. Plan only: nothing is reverted, and a dependency you did not declare is not seen.',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/compute/causal-undo'],
    limit: '512 KiB JSON body · 1-200 actions · <= 32 dependencies each · 3 Compute Credits',
    docs_url: 'https://presencis.dev/apis/causal-undo/',
    mcp_tools: ['plan_causal_undo'],
  },
  {
    slug: 'decision_arbiter',
    name: 'One-Question Decision Arbiter API',
    domain: 'Governance & Regulatory',
    note: 'Verify quotations against sealed documents by exact UTF-8 bytes and SHA-256, average reviewer scores in whole basis points with a cap of 9800, flag blocking defects, and rank open decisions by the tasks they free. It compares and counts what you submit. The decision itself stays with a person.',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/compute/decision-arbiter'],
    limit: '512 KiB JSON body · 1-64 blocked tasks · <= 16 documents · <= 128 citations · 3 Compute Credits',
    docs_url: 'https://presencis.dev/apis/decision-arbiter/',
    mcp_tools: ['arbitrate_decision'],
  },
  {
    slug: 'token_diet',
    name: 'Context Token Diet & Forwarding Firewall API',
    domain: 'Runtime Safety & Guardrails',
    note: 'Work out exact byte savings from unreferenced tool schemas, repeated content, and stale turns, and check every attachment against your path allowlist and sensitivity labels before an escalation. Works on declared sizes, digests, and labels: no content is read, and the calling runtime does the trimming.',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/compute/token-diet'],
    limit: '512 KiB JSON body · <= 128 tools · <= 512 messages · <= 128 attachments · 2 Compute Credits',
    docs_url: 'https://presencis.dev/apis/token-diet/',
    mcp_tools: ['plan_token_diet'],
  },
  {
    slug: 'licence_verify',
    name: 'Offline Licence & Entitlement Verification API',
    domain: 'Identity & PQC Custody',
    note: 'Verify an Ed25519 licence over its RFC 8785 canonical form and report all seven checks with one verdict. The issuer key, the time, and the usage figures are taken as you state them, so hold the key from the issuer beforehand. No revocation list is consulted.',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/compute/licence-verify'],
    limit: '512 KiB JSON body · one licence · <= 64 features · 2 Compute Credits',
    docs_url: 'https://presencis.dev/apis/licence-verify/',
    mcp_tools: ['verify_licence'],
  },
  {
    slug: 'policy_replay',
    name: 'Policy Incident Replay & Regression API',
    domain: 'Governance & Regulatory',
    note: 'Replay up to 250 recorded decisions through up to 64 candidate rules in priority order, count flips, false positives, and false negatives against review outcomes, and hold the change to your own limits. Speaks for the submitted events only, and no rule is put into use.',
    tier: 'public_sandbox_or_key',
    operations: ['POST /v1/compute/policy-replay'],
    limit: '512 KiB JSON body · 1-250 events · <= 64 rules · 3 Compute Credits',
    docs_url: 'https://presencis.dev/apis/policy-replay/',
    mcp_tools: ['replay_policy'],
  },
]);
// Every API scope a key can carry, and the subset an evaluation key can call, in the order the API lists them.
export const ALL_APIS = Object.freeze(LIVE_APIS.map((api) => api.slug));
export const SANDBOX_APIS = Object.freeze(
  LIVE_APIS.filter((api) => api.tier === 'public_sandbox_or_key').map((api) => api.slug),
);

export function resolveApiBase(rawBase = process.env.PRESENCIS_API_BASE, defaultOrigin = DEFAULT_API_BASE) {
  if (rawBase === undefined || rawBase === null || String(rawBase).trim() === '') {
    return defaultOrigin;
  }
  let parsed;
  try {
    parsed = new URL(String(rawBase).trim());
  } catch {
    throw new Error('Invalid PRESENCIS_API_BASE URL.');
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error('PRESENCIS_API_BASE must be a clean origin without credentials, query, or fragment.');
  }
  if (parsed.pathname !== '/' && parsed.pathname !== '') {
    throw new Error('PRESENCIS_API_BASE must be an origin without a path prefix.');
  }
  const isLoopback = ['127.0.0.1', 'localhost', '[::1]'].includes(parsed.hostname);
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopback)) {
    throw new Error('PRESENCIS_API_BASE must use https:// (or http://127.0.0.1 / http://localhost for local testing).');
  }
  return parsed.origin;
}

const STRICT_PATH_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

export function validateStrictPathParam(raw, label = 'identifier') {
  if (typeof raw !== 'string' || !STRICT_PATH_ID_RE.test(raw)) {
    throw new Error(`Invalid ${label}: must match /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.`);
  }
  return raw;
}

// Aligned with api.presencis.dev identifier() while rejecting dot path segments;
// callers always encodeURIComponent() before placing values in URL path segments.
export function validatePathParam(raw, label = 'identifier') {
  if (typeof raw !== 'string' || !raw.length || !raw.trim()) {
    throw new Error(`Missing required ${label}.`);
  }
  if (raw === '.' || raw === '..') {
    throw new Error(`Invalid ${label}: dot segments (. and ..) are not allowed.`);
  }
  if ([...raw].length > 256 || /[\u0000-\u001f\u007f]/u.test(raw)) {
    throw new Error(`Invalid ${label}: must be 1..256 printable characters without control characters.`);
  }
  return raw;
}

function readEnvApiKey(explicitKey) {
  const raw = explicitKey !== undefined ? explicitKey : process.env.PRESENCIS_API_KEY;
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (/[\r\n\u0000-\u001f\u007f\s]/u.test(trimmed)) {
    throw new Error('PRESENCIS_API_KEY contains whitespace or control characters.');
  }
  return trimmed;
}

function computeKeysCacheExpiry(headers, fetchedAt) {
  const cc = headers?.get?.('cache-control') || '';
  if (/\bno-store\b|\bno-cache\b/i.test(cc)) return fetchedAt;
  const maxAgeMatch = /\bmax-age=(\d+)\b/i.exec(cc);
  if (!maxAgeMatch) return fetchedAt;
  const maxAgeMs = Math.min(KEYS_CACHE_TTL_MS, Number(maxAgeMatch[1]) * 1000);
  const ageHeader = headers?.get?.('age');
  const ageSec = ageHeader && /^\d+$/.test(ageHeader.trim()) ? Number(ageHeader.trim()) : 0;
  return fetchedAt + Math.max(0, maxAgeMs - ageSec * 1000);
}

class ResponseTooLargeError extends Error {
  constructor(maxBytes) {
    super(`API response exceeds maximum allowed size (${maxBytes} bytes).`);
    this.code = 'response_too_large';
  }
}

async function readBoundedText(response, maxBytes) {
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new ResponseTooLargeError(maxBytes);
  }
  if (!response.body) {
    const text = await response.text();
    if (Buffer.byteLength(text, 'utf8') > maxBytes) {
      throw new ResponseTooLargeError(maxBytes);
    }
    return text;
  }
  const chunks = [];
  let total = 0;
  for await (const chunk of response.body) {
    const buf = chunk instanceof Uint8Array ? chunk : Buffer.from(chunk);
    total += buf.byteLength;
    if (total > maxBytes) {
      throw new ResponseTooLargeError(maxBytes);
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks, total).toString('utf8');
}

export class PresencisApiClient {
  constructor({ apiBase, schemasBase = DEFAULT_SCHEMAS_BASE, apiKey, timeoutMs = DEFAULT_TIMEOUT_MS, fetchImpl = globalThis.fetch } = {}) {
    this.apiBase = resolveApiBase(apiBase, DEFAULT_API_BASE);
    this.schemasBase = resolveApiBase(schemasBase, DEFAULT_SCHEMAS_BASE);
    this._explicitApiKey = apiKey;
    this.timeoutMs = timeoutMs;
    this._fetch = fetchImpl;
    this._keysCache = null;
    this._observer = null;
  }

  // This client again, telling observer of each request at the moment it is handed to the transport, and of each HTTP response at
  // the moment it arrives. A request that is refused on this machine is never handed over, so nobody is told of it.
  observedBy(observer) {
    return Object.assign(Object.create(Object.getPrototypeOf(this)), this, { _observer: observer });
  }

  async _send(url, init) {
    this._observer?.onRequest();
    const response = await this._fetch(url, init);
    this._observer?.onResponse();
    return response;
  }

  hasApiKey() {
    return Boolean(readEnvApiKey(this._explicitApiKey));
  }

  listApis() {
    return {
      ok: true,
      api_base: this.apiBase,
      console_url: 'https://console.presencis.dev/login',
      library_url: 'https://presencis.dev/apis/',
      openapi_url: `${this.apiBase}/v1/openapi.json`,
      keys_url: `${this.apiBase}/.well-known/presencis-verify-keys.json`,
      pinned_wasm_sha256: WASM_SHA256,
      api_key_configured: this.hasApiKey(),
      apis: LIVE_APIS,
      offline_tools: ['verify_receipt_offline', 'verify_tape_offline', 'verify_tfpak_offline'],
    };
  }

  async _requestJson(method, path, {
    body = undefined,
    authMode = 'optional',
    maxRequestBytes = MAX_STANDARD_BODY_BYTES,
    maxResponseBytes = MAX_RESPONSE_BYTES,
    missingKeyError = LEDGER_KEY_REQUIRED,
    exactIntFields = null,
  } = {}) {
    const headers = {
      Accept: 'application/json',
      'User-Agent': `@presencis/mcp/${PACKAGE_VERSION}`,
    };
    if (authMode === 'required' || authMode === 'optional') {
      const apiKey = readEnvApiKey(this._explicitApiKey);
      if (authMode === 'required' && !apiKey) {
        return {
          ok: false,
          http_status: 0,
          code: 'missing_api_key',
          error: missingKeyError,
        };
      }
      if (apiKey) {
        headers.Authorization = `Bearer ${apiKey}`;
      }
    }

    let serialized;
    if (body !== undefined) {
      try {
        serialized = typeof body === 'string' ? body : JSON.stringify(body);
      } catch {
        return { ok: false, http_status: 0, code: 'invalid_request_body', error: 'Request body could not be serialized to JSON.' };
      }
      if (Buffer.byteLength(serialized, 'utf8') > maxRequestBytes) {
        return {
          ok: false,
          http_status: 0,
          code: 'payload_too_large',
          error: `Request body exceeds ${maxRequestBytes} bytes.`,
        };
      }
      headers['Content-Type'] = 'application/json';
    }

    let response;
    try {
      response = await this._send(this.apiBase + path, {
        method,
        headers,
        body: serialized,
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (err) {
      const isTimeout = err && (err.name === 'TimeoutError' || err.name === 'AbortError');
      return {
        ok: false,
        http_status: 0,
        code: isTimeout ? 'request_timeout' : 'network_error',
        error: isTimeout
          ? `Request to ${this.apiBase}${path} timed out after ${this.timeoutMs} ms.`
          : `Network error calling ${this.apiBase}${path} (redirects are disallowed for credential safety).`,
      };
    }

    let text;
    try {
      text = await readBoundedText(response, maxResponseBytes);
    } catch (err) {
      const isTooLarge = err instanceof ResponseTooLargeError;
      return {
        ok: false,
        http_status: response.status,
        code: isTooLarge ? 'response_too_large' : 'response_read_error',
        error: isTooLarge
          ? err.message
          : `Failed reading HTTP ${response.status} response body from ${this.apiBase}${path}.`,
      };
    }

    let parsed;
    try {
      // A number that is not exact makes the answer unusable. A member of another type is left to the caller, which names it.
      parsed = parseJsonStrict(text, {
        onNumber({ field, rawToken, value }) {
          if (exactIntFields?.has(field) && !isExactNonNegSafeIntegerToken(rawToken, value)) {
            throw new SyntaxError('invalid_exact_integer');
          }
        },
      });
    } catch {
      return {
        ok: false,
        http_status: response.status,
        code: 'invalid_json_response',
        error: `Upstream returned HTTP ${response.status} with non-strict or malformed JSON.`,
      };
    }

    return {
      ok: response.ok,
      http_status: response.status,
      headers: response.headers,
      data: parsed,
    };
  }

  async getKeysDocument({ forceRefresh = false } = {}) {
    const now = Date.now();
    if (!forceRefresh && this._keysCache && now < this._keysCache.expiresAt) {
      return { ok: true, cached: true, keys_document: this._keysCache.doc };
    }
    const res = await this._requestJson('GET', '/.well-known/presencis-verify-keys.json', {
      authMode: 'none',
      maxResponseBytes: 512 * 1024,
    });
    if (!res.ok) {
      return {
        ok: false,
        http_status: res.http_status,
        code: res.code ?? 'keys_fetch_failed',
        error: res.error ?? `HTTP ${res.http_status} fetching public verification keys.`,
      };
    }
    const validation = validateKeysDocument(res.data);
    if (!validation.ok) {
      return {
        ok: false,
        http_status: res.http_status,
        code: validation.code,
        error: validation.reason,
      };
    }
    const fetchedAt = Date.now();
    this._keysCache = {
      doc: res.data,
      expiresAt: computeKeysCacheExpiry(res.headers, fetchedAt),
    };
    return { ok: true, cached: false, keys_document: res.data };
  }

  async getOpenApiDocument() {
    const res = await this._requestJson('GET', '/v1/openapi.json', {
      authMode: 'none',
      maxResponseBytes: 512 * 1024,
    });
    if (!res.ok) {
      return {
        ok: false,
        http_status: res.http_status,
        code: res.code ?? 'openapi_fetch_failed',
        error: res.error ?? `HTTP ${res.http_status} fetching OpenAPI specification.`,
      };
    }
    return { ok: true, http_status: res.http_status, openapi: res.data };
  }

  async getSchemaDocument(slug) {
    if (!SCHEMA_SLUGS.includes(slug)) {
      return { ok: false, http_status: 0, code: 'unknown_schema', error: `Unknown Presencis JSON schema: ${String(slug)}` };
    }
    const url = `${this.schemasBase}/schemas/${slug}.schema.json`;
    let response;
    try {
      response = await this._send(url, {
        method: 'GET',
        headers: {
          Accept: 'application/schema+json, application/json',
          'User-Agent': `@presencis/mcp/${PACKAGE_VERSION}`,
        },
        redirect: 'error',
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (err) {
      const isTimeout = err && (err.name === 'TimeoutError' || err.name === 'AbortError');
      return {
        ok: false,
        http_status: 0,
        code: isTimeout ? 'request_timeout' : 'network_error',
        error: isTimeout ? `Schema request timed out after ${this.timeoutMs} ms.` : `Network error fetching ${url}.`,
      };
    }
    if (response.status !== 200) {
      return {
        ok: false,
        http_status: response.status,
        code: 'schema_fetch_failed',
        error: `HTTP ${response.status} fetching schema ${slug}.`,
      };
    }
    let text;
    try {
      text = await readBoundedText(response, 256 * 1024);
    } catch (err) {
      const tooLarge = err instanceof ResponseTooLargeError;
      return {
        ok: false,
        http_status: response.status,
        code: tooLarge ? 'response_too_large' : 'response_read_error',
        error: tooLarge ? err.message : `Failed reading schema ${slug} response body.`,
      };
    }
    let parsed;
    try {
      parsed = parseJsonStrict(text);
    } catch {
      return {
        ok: false,
        http_status: response.status,
        code: 'invalid_json_response',
        error: `Schema ${slug} returned malformed JSON.`,
      };
    }
    const expectedId = `https://presencis.dev/schemas/${slug}.schema.json`;
    if (
      !isPlainObject(parsed) ||
      parsed.$schema !== 'https://json-schema.org/draft/2020-12/schema' ||
      parsed.$id !== expectedId
    ) {
      return {
        ok: false,
        http_status: response.status,
        code: 'invalid_schema_document',
        error: `Schema ${slug} failed Draft 2020-12 $schema/$id verification.`,
      };
    }
    return { ok: true, http_status: response.status, slug, schema: parsed };
  }

  async health() {
    const [healthRes, keysRes, localWasm] = await Promise.all([
      this._requestJson('GET', '/v1/health', { authMode: 'none', maxResponseBytes: 128 * 1024 }),
      this.getKeysDocument({ forceRefresh: false }),
      measureLocalWasm(),
    ]);
    if (!healthRes.ok) {
      return {
        ok: false,
        http_status: healthRes.http_status,
        code: healthRes.code ?? 'health_failed',
        error: healthRes.error ?? `HTTP ${healthRes.http_status} calling /v1/health.`,
      };
    }
    const wasmPinMatches = Boolean(localWasm.ok && healthRes.data?.pinned_wasm_sha256 === localWasm.sha256);
    const keysValid = keysRes.ok;
    const signingActive = healthRes.data?.signing_configured === true;
    return {
      ok: Boolean(healthRes.data?.status === 'ok' && signingActive && wasmPinMatches && keysValid),
      http_status: healthRes.http_status,
      api_base: this.apiBase,
      health: healthRes.data,
      local_wasm_verified: localWasm.ok,
      local_wasm_bytes: localWasm.bytes,
      local_wasm_sha256: localWasm.sha256,
      wasm_pin_matches: wasmPinMatches,
      keys_valid: keysValid,
      active_key_id: keysValid ? keysRes.keys_document.active_key_id : null,
      ...(localWasm.ok ? {} : { local_wasm_error: localWasm.error }),
      ...(keysValid ? {} : { keys_error: keysRes.error }),
    };
  }

  // The workspace, plan, API scopes, and quota behind PRESENCIS_API_KEY. The answer is unsigned account metadata,
  // so only checked members are returned: the raw response is never echoed, in results or in errors.
  async whoami() {
    const apiKey = readEnvApiKey(this._explicitApiKey);
    const carriesCredential = (value) => typeof value === 'string' &&
      (value.includes(apiKey) || CREDENTIAL_RE.test(value));
    const res = await this._requestJson('GET', '/v1/whoami', {
      authMode: 'required',
      maxResponseBytes: 64 * 1024,
      missingKeyError: WHOAMI_KEY_REQUIRED,
      exactIntFields: WHOAMI_EXACT_INT_FIELDS,
    });
    if (res.http_status === 0 || res.code) return res;
    const { data, http_status } = res;
    const refuse = (code, error) => ({ ok: false, http_status, code, error });

    if (!res.ok) {
      const reason = isPlainObject(data) ? data.error : null;
      return WHOAMI_ERROR_CODES.has(reason)
        ? refuse(reason, `HTTP ${http_status} calling /v1/whoami: ${reason}.`)
        : refuse('whoami_failed', `HTTP ${http_status} calling /v1/whoami.`);
    }
    if (http_status !== 200) {
      return refuse('unexpected_http_status', `Unexpected HTTP ${http_status} from /v1/whoami (expected HTTP 200).`);
    }
    if (!isPlainObject(data) || data.ok !== true) {
      return refuse('invalid_response', 'The /v1/whoami response is not a JSON object with ok set to true.');
    }
    const names = Object.keys(WHOAMI_FIELDS);
    const invalid = names.filter((name) => !WHOAMI_FIELDS[name](data[name]));
    if (invalid.length > 0) {
      return refuse('invalid_response', `The /v1/whoami response has missing or malformed fields: ${invalid.join(', ')}.`);
    }
    // The API derives both flags from one decision, so any other combination is a wrong answer about production evidence.
    const { tier, test_billing, production_audit_eligible } = data;
    if ((tier === TEST_BILLING_TIER) !== test_billing ||
        production_audit_eligible !== (tier === LICENSED_TIER && !test_billing)) {
      return refuse('invalid_response', 'The /v1/whoami response has contradictory tier, test_billing, and production_audit_eligible values.');
    }
    // An evaluation key can call only the stateless APIs, so a ledger scope on one is a wrong answer.
    if (tier === EVALUATION_TIER && !data.allowed_apis.every((slug) => SANDBOX_APIS.includes(slug))) {
      return refuse('invalid_response', 'The /v1/whoami response has allowed_apis that its sandbox_key tier cannot call.');
    }
    const leaking = names.filter((name) => carriesCredential(data[name]));
    if (leaking.length > 0) {
      return refuse('invalid_response', `The /v1/whoami response carries an API key or other credential in: ${leaking.join(', ')}.`);
    }
    return { ok: true, http_status, api_base: this.apiBase, ...Object.fromEntries(names.map((name) => [name, data[name]])) };
  }

  async _verifyReceiptWithAutoRefresh(receipt, { expectedKeyId = null, keyIdPolicy = 'body' } = {}) {
    const firstKeys = await this.getKeysDocument({ forceRefresh: false });
    if (!firstKeys.ok) {
      return {
        ok: false,
        code: firstKeys.code,
        reason: firstKeys.error,
        wasmSha256: WASM_SHA256,
      };
    }
    let result = await verifyApiReceipt(receipt, firstKeys.keys_document, { expectedKeyId, keyIdPolicy });
    if (!result.ok && result.code === 'unknown_key_id' && firstKeys.cached) {
      const refreshed = await this.getKeysDocument({ forceRefresh: true });
      if (refreshed.ok) {
        result = await verifyApiReceipt(receipt, refreshed.keys_document, { expectedKeyId, keyIdPolicy });
      }
    }
    return result;
  }

  async _callSignedEndpoint(method, path, {
    body,
    authMode = 'optional',
    maxRequestBytes = MAX_STANDARD_BODY_BYTES,
    maxResponseBytes = MAX_RESPONSE_BYTES,
    keyIdPolicy = 'body',
    allowSigned422 = false,
    validateBinding = null,
    verifyArtifacts = null,
  } = {}) {
    const res = await this._requestJson(method, path, { body, authMode, maxRequestBytes, maxResponseBytes });
    if (res.http_status === 0 || res.code) return res;

    const hasReceipt = isPlainObject(res.data) && isPlainObject(res.data.receipt);
    const signedRefusal = allowSigned422 && res.http_status === 422 && hasReceipt;
    const expectedOkStatus = res.http_status === 200;

    if (!expectedOkStatus && !signedRefusal) {
      if (!res.ok) return unsignedApiError(res);
      return {
        ok: false,
        http_status: res.http_status,
        signed: false,
        code: 'unexpected_http_status',
        error: `Unexpected HTTP ${res.http_status} from signed endpoint (expected HTTP 200${allowSigned422 ? ' or signed 422' : ''}).`,
      };
    }

    if (!hasReceipt) {
      return {
        ok: false,
        http_status: res.http_status,
        signed: false,
        code: 'missing_receipt',
        error: 'API returned success without a signed receipt object.',
      };
    }

    const expectedKeyId = Object.hasOwn(res.data, 'key_id') ? res.data.key_id : null;
    const verification = await this._verifyReceiptWithAutoRefresh(res.data.receipt, {
      expectedKeyId,
      keyIdPolicy,
    });
    // Everything below this line handles an authentic receipt.
    if (!verification.ok) return unverifiedRefusal(res.http_status, verification);

    // An authentic receipt that still cannot be accepted for this request. It may be the answer to somebody else's, so it
    // is withheld, and so are its key_id, its digest, and everything that came beside it. offline_verification is built
    // member by member for that reason: the passing result names the receipt it was made for.
    const refuseAuthentic = (code, reason) => ({
      ok: false,
      http_status: res.http_status,
      signed: true,
      code,
      error: reason,
      offline_verification: {
        ok: false,
        code,
        reason,
        signature_valid: true,
        ed25519: verification.checks?.ed25519 === true,
        ml_dsa_65: verification.checks?.mldsa65 === true,
      },
    });

    const bindingError = typeof validateBinding === 'function' ? validateBinding(res.data.receipt, res.http_status) : null;
    if (bindingError) return refuseAuthentic('receipt_binding_mismatch', bindingError);

    const artifacts = verifyArtifacts ? verifyArtifacts(res.data.receipt, res.data) : null;
    if (artifacts && !artifacts.ok) return refuseAuthentic(artifacts.code, artifacts.reason);

    // For signed 422 TFPAK refusals, the cryptographic receipt itself may verify ok === true
    // while the pack acceptance verdict is false (http_status === 422). Surface both cleanly!
    const ok = signedRefusal ? false : Boolean(res.ok);

    return {
      ok,
      http_status: res.http_status,
      signed: true,
      ...(signedRefusal ? { signed_refusal: true } : {}),
      offline_verification: verification,
      // The envelope is unsigned, so its key_id is repeated only when it can be one.
      ...(isLowerHex(expectedKeyId, 64) ? { key_id: expectedKeyId } : {}),
      receipt: res.data.receipt,
      // Only an artifact that matched its signed digest is ever returned.
      ...(artifacts ? { artifact_verification: artifacts } : {}),
      ...Object.fromEntries((artifacts?.checked ?? []).map((field) => [field, res.data[field]])),
    };
  }

  async verifyBom(documentOrRawJson) {
    let parsedDoc;
    let exactRawText = null;
    if (typeof documentOrRawJson === 'string') {
      try {
        parsedDoc = parseJsonStrict(documentOrRawJson);
      } catch {
        return { ok: false, http_status: 0, code: 'invalid_argument', error: 'BOM raw_json must be valid strict RFC 8259 JSON.' };
      }
      if (!isPlainObject(parsedDoc)) {
        return { ok: false, http_status: 0, code: 'invalid_argument', error: 'BOM document must be a JSON object.' };
      }
      exactRawText = documentOrRawJson;
    } else if (isPlainObject(documentOrRawJson)) {
      parsedDoc = documentOrRawJson;
    } else {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'BOM document must be a JSON object or raw UTF-8 JSON string.' };
    }

    let expectedDocSha;
    try {
      expectedDocSha = documentHash(parsedDoc);
    } catch {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'BOM document contains values outside the JSON data model.' };
    }
    const isInventory = Object.hasOwn(parsedDoc, 'bomFormat') || Object.hasOwn(parsedDoc, 'spdxVersion');
    let bodyTextToSend;
    try {
      bodyTextToSend = exactRawText !== null ? exactRawText : JSON.stringify(parsedDoc);
    } catch {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'BOM document could not be serialized to JSON.' };
    }
    const expectedInventoryRoot = isInventory ? sha256Hex('\x00' + bodyTextToSend) : null;

    return this._callSignedEndpoint('POST', '/v1/verify/bom', {
      body: bodyTextToSend,
      authMode: 'optional',
      maxRequestBytes: MAX_STANDARD_BODY_BYTES,
      keyIdPolicy: 'body',
      validateBinding(receipt) {
        if (receipt.kind !== 'bom_verification') {
          return `Expected bom_verification receipt, got kind=${String(receipt.kind)}.`;
        }
        if (receipt.doc_sha256 !== expectedDocSha) {
          return 'Signed BOM receipt doc_sha256 does not match the submitted document.';
        }
        if (expectedInventoryRoot !== null) {
          const actualRoot = receipt.skeleton?.composition?.merkle_root_sha256;
          if (typeof actualRoot !== 'string' || actualRoot !== expectedInventoryRoot) {
            return 'Signed BOM inventory receipt is missing or disagrees with expected single-leaf SHA-256 merkle_root_sha256 over the exact submitted UTF-8 bytes.';
          }
        }
        return null;
      },
    });
  }

  async attestCompute(document) {
    if (!isPlainObject(document)) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'LIP-COMPUTE document must be a JSON object.' };
    }
    let expectedDocSha;
    try {
      expectedDocSha = documentHash(document);
    } catch {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'LIP-COMPUTE document contains values outside the JSON data model.' };
    }
    return this._callSignedEndpoint('POST', '/v1/compute/attest', {
      body: document,
      authMode: 'optional',
      maxRequestBytes: MAX_STANDARD_BODY_BYTES,
      keyIdPolicy: 'body',
      validateBinding(receipt) {
        if (receipt.kind !== 'compute_attestation') {
          return `Expected compute_attestation receipt, got kind=${String(receipt.kind)}.`;
        }
        if (receipt.doc_sha256 !== expectedDocSha) {
          return 'Signed compute receipt doc_sha256 does not match the submitted document.';
        }
        if (typeof document.subject === 'string' && receipt.subject !== document.subject) {
          return 'Signed compute receipt subject does not match the submitted document.';
        }
        if (typeof document.metering_class === 'string' && receipt.metering_class !== document.metering_class) {
          return 'Signed compute receipt metering_class does not match the submitted document.';
        }
        return null;
      },
    });
  }

  async verifyTfpak({ pack_base64, pins, require_human_crafted = true }) {
    if (typeof pack_base64 !== 'string' || !pack_base64.length) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'pack_base64 must be a non-empty base64 string.' };
    }
    const decodedPack = decodeStrictBase64(pack_base64);
    if (!decodedPack) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'pack_base64 must be a strict canonical base64 string.' };
    }
    if (!isPlainObject(pins)) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'pins must be a JSON object.' };
    }
    if (typeof require_human_crafted !== 'boolean') {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'require_human_crafted must be a boolean.' };
    }
    let expectedPinsSha;
    try {
      expectedPinsSha = documentHash(pins);
    } catch {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'pins contains values outside the JSON data model.' };
    }
    const expectedPackSha = sha256Hex(decodedPack);
    return this._callSignedEndpoint('POST', '/v1/verify/tfpak', {
      body: { pack_base64, pins, require_human_crafted },
      authMode: 'optional',
      maxRequestBytes: MAX_TFPAK_BODY_BYTES,
      keyIdPolicy: 'body',
      allowSigned422: true,
      validateBinding(receipt, httpStatus) {
        if (receipt.kind !== 'tfpak_verification') {
          return `Expected tfpak_verification receipt, got kind=${String(receipt.kind)}.`;
        }
        if (receipt.pack_sha256 !== expectedPackSha) {
          return 'Signed TFPAK receipt pack_sha256 does not match the submitted pack.';
        }
        if (receipt.pins_sha256 !== expectedPinsSha) {
          return 'Signed TFPAK receipt pins_sha256 does not match the submitted publisher pins.';
        }
        if (receipt.require_human_crafted !== require_human_crafted) {
          return 'Signed TFPAK receipt require_human_crafted policy disagrees with request.';
        }
        if (receipt.pinned_wasm_sha256 !== WASM_SHA256) {
          return 'Signed TFPAK receipt pinned_wasm_sha256 disagrees with local pinned WASM digest.';
        }
        const validPair = (httpStatus === 200 && receipt.accepted === true) ||
          (httpStatus === 422 && receipt.accepted === false);
        if (!validPair) {
          return `Signed TFPAK receipt requires HTTP 200 with accepted=true or HTTP 422 with accepted=false (got HTTP ${httpStatus}, accepted=${String(receipt.accepted)}).`;
        }
        return null;
      },
    });
  }

  async ratchetAppend(document) {
    if (!isPlainObject(document)) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'Living VSBOM document must be a JSON object.' };
    }
    let validSubject;
    try {
      validSubject = validatePathParam(document.subject, 'subject');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    let expectedDocSha;
    try {
      expectedDocSha = documentHash(document);
    } catch {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'Living VSBOM document contains values outside the JSON data model.' };
    }
    return this._callSignedEndpoint('POST', '/v1/vsbom/ratchet', {
      body: document,
      authMode: 'required',
      maxRequestBytes: MAX_STANDARD_BODY_BYTES,
      keyIdPolicy: 'body',
      validateBinding(receipt) {
        if (receipt.kind !== 'vsbom_ratchet') {
          return `Expected vsbom_ratchet receipt, got kind=${String(receipt.kind)}.`;
        }
        if (receipt.subject !== validSubject) {
          return 'Signed ratchet receipt subject disagrees with submitted document.';
        }
        if (receipt.doc_sha256 !== expectedDocSha) {
          return 'Signed ratchet receipt doc_sha256 disagrees with submitted document.';
        }
        if (Object.hasOwn(document, 'sequence') && receipt.sequence !== document.sequence) {
          return 'Signed ratchet receipt sequence disagrees with submitted document.';
        }
        if (Object.hasOwn(document, 'parent_vsbom_sha256') &&
            receipt.parent_vsbom_sha256 !== document.parent_vsbom_sha256) {
          return 'Signed ratchet receipt parent_vsbom_sha256 disagrees with submitted document.';
        }
        return null;
      },
    });
  }

  async ratchetHead(subject) {
    let validSubject;
    try {
      validSubject = validatePathParam(subject, 'subject');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    return this._callSignedEndpoint('GET', `/v1/vsbom/ratchet/${encodeURIComponent(validSubject)}`, {
      authMode: 'required',
      keyIdPolicy: 'body_or_legacy',
      validateBinding(receipt) {
        if (receipt.kind !== 'vsbom_ratchet') {
          return `Expected vsbom_ratchet receipt, got kind=${String(receipt.kind)}.`;
        }
        if (receipt.subject !== validSubject) {
          return 'Signed ratchet head receipt subject disagrees with requested subject.';
        }
        return null;
      },
    });
  }

  async mandateOpen({ mandate_id, principal_id_hash, currency, cap_minor_units, non_custodial = true }) {
    let validId;
    try {
      validId = validatePathParam(mandate_id, 'mandate_id');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    if (!isLowerHex(principal_id_hash, 64)) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'principal_id_hash must be a 64-character lowercase hex SHA-256 digest.' };
    }
    if (typeof currency !== 'string' || !/^[A-Z]{3}$/.test(currency)) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'currency must be a 3-letter uppercase ISO 4217 code (e.g. GBP, EUR, USD).' };
    }
    if (!Number.isSafeInteger(cap_minor_units) || cap_minor_units < 0) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'cap_minor_units must be a non-negative safe integer.' };
    }
    if (non_custodial !== true) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'non_custodial must be true.' };
    }
    return this._callSignedEndpoint('POST', '/v1/mandates', {
      body: { mandate_id: validId, principal_id_hash, currency, cap_minor_units, non_custodial: true },
      authMode: 'required',
      keyIdPolicy: 'envelope',
      validateBinding(receipt) {
        if (receipt.schema !== 'presencis-metered-receipt-v1') {
          return 'Expected presencis-metered-receipt-v1 receipt.';
        }
        if (receipt.mandate_id !== validId ||
            receipt.principal_id_hash !== principal_id_hash ||
            receipt.currency !== currency ||
            receipt.cap_minor_units !== cap_minor_units ||
            receipt.non_custodial !== true) {
          return 'Signed mandate open receipt fields disagree with requested mandate parameters.';
        }
        if (receipt.dvp_state !== 'reserved' || receipt.chain_prev_sha256 !== null ||
            receipt.reserved_minor_units !== 0 || receipt.settled_minor_units !== 0) {
          return 'Signed mandate open receipt must be genesis (dvp_state="reserved", reserved=0, settled=0, chain_prev_sha256=null).';
        }
        return null;
      },
    });
  }

  async _mandateTransition(mandateId, action, payload) {
    let validId;
    try {
      validId = validatePathParam(mandateId, 'mandate_id');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    if (!isPlainObject(payload) || typeof payload.reservation_id !== 'string' || !payload.reservation_id.trim()) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'reservation_id must be a non-empty string.' };
    }
    const expectedState = MANDATE_ACTION_STATE[action];
    return this._callSignedEndpoint('POST', `/v1/mandates/${encodeURIComponent(validId)}/${action}`, {
      body: payload,
      authMode: 'required',
      keyIdPolicy: 'envelope',
      validateBinding(receipt) {
        if (receipt.schema !== 'presencis-metered-receipt-v1') {
          return 'Expected presencis-metered-receipt-v1 receipt.';
        }
        if (receipt.mandate_id !== validId || receipt.non_custodial !== true) {
          return 'Signed mandate transition receipt mandate_id or custody flag disagrees with request.';
        }
        if (receipt.dvp_state !== expectedState) {
          return `Signed mandate ${action} receipt expected dvp_state=${expectedState}, got ${String(receipt.dvp_state)}.`;
        }
        if (!isLowerHex(receipt.chain_prev_sha256, 64)) {
          return 'Signed mandate transition receipt must link to a 64-hex chain_prev_sha256 predecessor.';
        }
        const { cap_minor_units: cap, reserved_minor_units: resv, settled_minor_units: setl } = receipt;
        if (!Number.isSafeInteger(cap) || cap < 0 ||
            !Number.isSafeInteger(resv) || resv < 0 ||
            !Number.isSafeInteger(setl) || setl < 0 ||
            resv + setl > cap) {
          return 'Signed mandate transition receipt violates non-negative integer balance or cap_minor_units invariants.';
        }
        if (action === 'reserve' && resv < payload.worst_case_minor_units) {
          return `Signed reserve receipt reserved_minor_units (${resv}) is smaller than requested worst_case_minor_units (${payload.worst_case_minor_units}).`;
        }
        if (action === 'settle' && setl < payload.actual_minor_units) {
          return `Signed settle receipt settled_minor_units (${setl}) is smaller than requested actual_minor_units (${payload.actual_minor_units}).`;
        }
        return null;
      },
    });
  }

  async mandateReserve(mandateId, { reservation_id, worst_case_minor_units }) {
    if (!Number.isSafeInteger(worst_case_minor_units) || worst_case_minor_units < 0) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'worst_case_minor_units must be a non-negative safe integer.' };
    }
    return this._mandateTransition(mandateId, 'reserve', { reservation_id, worst_case_minor_units });
  }

  async mandateSettle(mandateId, { reservation_id, actual_minor_units }) {
    if (!Number.isSafeInteger(actual_minor_units) || actual_minor_units < 0) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'actual_minor_units must be a non-negative safe integer.' };
    }
    return this._mandateTransition(mandateId, 'settle', { reservation_id, actual_minor_units });
  }

  async mandateAbort(mandateId, { reservation_id }) {
    return this._mandateTransition(mandateId, 'abort', { reservation_id });
  }

  async mandateRefund(mandateId, { reservation_id }) {
    return this._mandateTransition(mandateId, 'refund', { reservation_id });
  }

  // Tape option defaults fill in only omitted (undefined) options, exactly as the offline verifiers do. An
  // explicit null after or genesis_anchored is kept and refused, never read as 0 or as a boolean.
  async mandateTape(mandateId, { after = 0, expected_prev_sha256 = null, genesis_anchored = after === 0 } = {}) {
    let validId;
    try {
      validId = validatePathParam(mandateId, 'mandate_id');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    if (!Number.isSafeInteger(after) || after < 0) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'after must be a non-negative safe integer.' };
    }
    if (expected_prev_sha256 !== null && !isLowerHex(expected_prev_sha256, 64)) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'expected_prev_sha256 must be null or a 64-character lowercase hex digest.' };
    }
    const qs = after > 0 ? `?after=${after}` : '';
    const res = await this._requestJson('GET', `/v1/mandates/${encodeURIComponent(validId)}/tape${qs}`, {
      authMode: 'required',
    });
    if (!res.ok) {
      if (res.http_status === 0 || res.code) return res;
      return unsignedApiError(res);
    }

    const envelopeRefusal = tapeEnvelopeRefusal(res, MANDATE_TAPE_FIELDS);
    if (envelopeRefusal) return envelopeRefusal;

    const keysRes = await this.getKeysDocument({ forceRefresh: false });
    if (!keysRes.ok) {
      return {
        ok: false,
        http_status: res.http_status,
        signed: false,
        code: keysRes.code,
        error: keysRes.error,
      };
    }

    const opts = {
      mandateId: validId,
      after,
      expectedPrevSha256: expected_prev_sha256,
      genesisAnchored: genesis_anchored,
      nextAfter: res.data.next_after,
    };
    let verification = await verifyApiTape(res.data.tape, res.data.key_ids, keysRes.keys_document, opts);
    if (!verification.ok && verification.code === 'unknown_key_id' && keysRes.cached) {
      const refreshed = await this.getKeysDocument({ forceRefresh: true });
      if (refreshed.ok) {
        verification = await verifyApiTape(res.data.tape, res.data.key_ids, refreshed.keys_document, opts);
      }
    }
    if (!verification.ok) return unverifiedRefusal(res.http_status, verification);

    return {
      ok: true,
      http_status: res.http_status,
      signed: true,
      offline_verification: verification,
      tape: res.data.tape,
      key_ids: res.data.key_ids,
      next_after: res.data.next_after,
    };
  }

  async signRelease(document) {
    if (!isPlainObject(document)) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'Release payload must be a JSON object.' };
    }
    let expectedDocSha;
    try {
      expectedDocSha = documentHash(document);
    } catch {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'Release payload contains values outside the JSON data model.' };
    }
    return this._callSignedEndpoint('POST', '/v1/release/sign', {
      body: document,
      authMode: 'optional',
      maxRequestBytes: MAX_STANDARD_BODY_BYTES,
      keyIdPolicy: 'body',
      validateBinding(receipt) {
        if (receipt.kind !== 'release_attestation') {
          return `Expected release_attestation receipt, got kind=${String(receipt.kind)}.`;
        }
        if (receipt.doc_sha256 !== expectedDocSha) {
          return 'Signed release receipt doc_sha256 disagrees with submitted request.';
        }
        if (receipt.artifact_digest !== document.artifact_digest ||
            receipt.artifact_name !== document.artifact_name ||
            receipt.artifact_version !== document.artifact_version) {
          return 'Signed release receipt artifact fields disagree with submitted request.';
        }
        return null;
      },
    });
  }

  async verifyCausal(document) {
    if (!isPlainObject(document)) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'Causal query payload must be a JSON object.' };
    }
    let expectedDocSha;
    try {
      expectedDocSha = documentHash(document);
    } catch {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'Causal query payload contains values outside the JSON data model.' };
    }
    return this._callSignedEndpoint('POST', '/v1/causal/verify', {
      body: document,
      authMode: 'optional',
      maxRequestBytes: MAX_STANDARD_BODY_BYTES,
      keyIdPolicy: 'body',
      validateBinding(receipt) {
        if (receipt.kind !== 'causal_verification') {
          return `Expected causal_verification receipt, got kind=${String(receipt.kind)}.`;
        }
        if (receipt.doc_sha256 !== expectedDocSha) {
          return 'Signed causal receipt doc_sha256 disagrees with submitted request.';
        }
        if (receipt.treatment !== document.treatment || receipt.outcome !== document.outcome) {
          return 'Signed causal receipt treatment/outcome disagrees with submitted query.';
        }
        return null;
      },
    });
  }

  async provenanceAppend(chainId, document) {
    let validChain;
    try {
      validChain = validateStrictPathParam(chainId, 'chain_id');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    if (!isPlainObject(document)) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'Provenance event must be a JSON object.' };
    }
    let expectedDocSha;
    try {
      expectedDocSha = documentHash(document);
    } catch {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'Provenance event contains values outside the JSON data model.' };
    }
    return this._callSignedEndpoint('POST', `/v1/provenance/chains/${encodeURIComponent(validChain)}/events`, {
      body: document,
      authMode: 'required',
      maxRequestBytes: MAX_STANDARD_BODY_BYTES,
      keyIdPolicy: 'body',
      validateBinding(receipt) {
        if (receipt.kind !== 'provenance_event') {
          return `Expected provenance_event receipt, got kind=${String(receipt.kind)}.`;
        }
        if (receipt.doc_sha256 !== expectedDocSha) {
          return 'Signed provenance event receipt doc_sha256 disagrees with submitted request.';
        }
        if (receipt.chain_id !== validChain || receipt.subject_digest !== document.subject_digest ||
            receipt.actor_id !== document.actor_id || receipt.event_type !== document.event_type) {
          return 'Signed provenance event receipt disagrees with submitted event.';
        }
        if (!isLowerHex(receipt.merkle_root, 64) || !isLowerHex(receipt.leaf_sha256, 64)) {
          return 'Signed provenance event receipt is missing valid merkle_root or leaf_sha256.';
        }
        if (computeProvenanceLeafHash(receipt) !== receipt.leaf_sha256) {
          return 'Signed provenance event receipt leaf_sha256 disagrees with canonical RFC 6962 leaf digest.';
        }
        return null;
      },
    });
  }

  async provenanceHead(chainId) {
    let validChain;
    try {
      validChain = validateStrictPathParam(chainId, 'chain_id');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    return this._callSignedEndpoint('GET', `/v1/provenance/chains/${encodeURIComponent(validChain)}/head`, {
      authMode: 'required',
      keyIdPolicy: 'body',
      validateBinding(receipt) {
        if (receipt.kind !== 'provenance_event' || receipt.chain_id !== validChain) {
          return 'Signed provenance head receipt disagrees with requested chain_id.';
        }
        if (computeProvenanceLeafHash(receipt) !== receipt.leaf_sha256) {
          return 'Signed provenance head receipt leaf_sha256 disagrees with canonical RFC 6962 leaf digest.';
        }
        return null;
      },
    });
  }

  async provenanceProof(chainId, seq) {
    let validChain;
    try {
      validChain = validateStrictPathParam(chainId, 'chain_id');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    if (!Number.isSafeInteger(seq) || seq < 1) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'seq must be a positive safe integer.' };
    }
    return this._callSignedEndpoint('GET', `/v1/provenance/chains/${encodeURIComponent(validChain)}/proof/${seq}`, {
      authMode: 'required',
      keyIdPolicy: 'body',
      validateBinding(receipt) {
        if (receipt.kind !== 'provenance_inclusion_proof') {
          return `Expected provenance_inclusion_proof receipt, got kind=${String(receipt.kind)}.`;
        }
        if (receipt.chain_id !== validChain || receipt.seq !== seq) {
          return 'Signed provenance proof receipt chain_id or seq disagrees with request.';
        }
        const pathCheck = verifyProvenanceProofReceipt(receipt);
        if (!pathCheck.ok) {
          return `RFC 6962 inclusion proof failed offline verification: ${pathCheck.reason}`;
        }
        return null;
      },
    });
  }

  async _fetchSequentialTape(urlPath, {
    idField,
    expectedId,
    expectedKinds,
    genesisKind,
    subsequentKind,
    after = 0,
    expected_prev_sha256 = null,
    genesis_anchored = after === 0,
  }) {
    if (!Number.isSafeInteger(after) || after < 0) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'after must be a non-negative safe integer.' };
    }
    if (expected_prev_sha256 !== null && !isLowerHex(expected_prev_sha256, 64)) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'expected_prev_sha256 must be null or 64-character lowercase hex.' };
    }
    const qs = after > 0 ? `?after=${after}` : '';
    const res = await this._requestJson('GET', `${urlPath}${qs}`, { authMode: 'required' });
    if (!res.ok) {
      if (res.http_status === 0 || res.code) return res;
      return unsignedApiError(res);
    }
    const envelopeRefusal = tapeEnvelopeRefusal(res, SEQUENTIAL_TAPE_FIELDS);
    if (envelopeRefusal) return envelopeRefusal;
    const keysRes = await this.getKeysDocument({ forceRefresh: false });
    if (!keysRes.ok) {
      return { ok: false, http_status: res.http_status, signed: false, code: keysRes.code, error: keysRes.error };
    }
    const opts = {
      idField,
      expectedId,
      expectedKinds,
      genesisKind,
      subsequentKind,
      after,
      expectedPrevSha256: expected_prev_sha256,
      genesisAnchored: genesis_anchored,
      nextAfter: res.data.next_after,
    };
    let verification = await verifySequentialTape(res.data.tape, keysRes.keys_document, opts);
    if (!verification.ok && verification.code === 'unknown_key_id' && keysRes.cached) {
      const refreshed = await this.getKeysDocument({ forceRefresh: true });
      if (refreshed.ok) {
        verification = await verifySequentialTape(res.data.tape, refreshed.keys_document, opts);
      }
    }
    if (!verification.ok) return unverifiedRefusal(res.http_status, verification);
    return {
      ok: true,
      http_status: res.http_status,
      signed: true,
      offline_verification: verification,
      tape: res.data.tape,
      next_after: res.data.next_after,
    };
  }

  async provenanceTape(chainId, opts = {}) {
    let validChain;
    try {
      validChain = validateStrictPathParam(chainId, 'chain_id');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    return this._fetchSequentialTape(`/v1/provenance/chains/${encodeURIComponent(validChain)}/tape`, {
      ...opts,
      idField: 'chain_id',
      expectedId: validChain,
      expectedKinds: ['provenance_event'],
      genesisKind: 'provenance_event',
      subsequentKind: 'provenance_event',
    });
  }

  async privacyCreateBudget(document) {
    if (!isPlainObject(document)) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'Privacy budget payload must be a JSON object.' };
    }
    let validBudget;
    try {
      validBudget = validateStrictPathParam(document.budget_id, 'budget_id');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    let expectedDocSha;
    try {
      expectedDocSha = documentHash(document);
    } catch {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'Privacy budget payload contains values outside the JSON data model.' };
    }
    return this._callSignedEndpoint('POST', '/v1/privacy/budgets', {
      body: document,
      authMode: 'required',
      maxRequestBytes: MAX_STANDARD_BODY_BYTES,
      keyIdPolicy: 'body',
      validateBinding(receipt) {
        if (receipt.kind !== 'privacy_budget_created' || receipt.budget_id !== validBudget || receipt.seq !== 1) {
          return 'Signed privacy budget creation receipt disagrees with requested budget_id.';
        }
        if (receipt.doc_sha256 !== expectedDocSha) {
          return 'Signed privacy budget creation receipt doc_sha256 disagrees with submitted request.';
        }
        if (receipt.epsilon_max !== document.epsilon_max || receipt.delta_max !== document.delta_max) {
          return 'Signed privacy budget creation receipt epsilon_max or delta_max disagrees with submitted request.';
        }
        if (document.description !== undefined && receipt.description !== document.description) {
          return 'Signed privacy budget creation receipt description disagrees with submitted request.';
        }
        return null;
      },
    });
  }

  async privacyCharge(budgetId, document) {
    let validBudget;
    try {
      validBudget = validateStrictPathParam(budgetId, 'budget_id');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    if (!isPlainObject(document)) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'Privacy charge payload must be a JSON object.' };
    }
    let expectedDocSha;
    try {
      expectedDocSha = documentHash(document);
    } catch {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'Privacy charge payload contains values outside the JSON data model.' };
    }
    const inexact = documentIntegerRefusal('privacy_charge', document);
    if (inexact !== null) return { ok: false, http_status: 0, code: 'invalid_argument', error: inexact };
    const expectedSteps = document.steps === undefined ? 1 : document.steps;
    return this._callSignedEndpoint('POST', `/v1/privacy/budgets/${encodeURIComponent(validBudget)}/charge`, {
      body: document,
      authMode: 'required',
      maxRequestBytes: MAX_STANDARD_BODY_BYTES,
      keyIdPolicy: 'body',
      validateBinding(receipt) {
        if (receipt.kind !== 'privacy_budget_charge' || receipt.budget_id !== validBudget ||
            receipt.operation_id !== document.operation_id || receipt.mechanism !== document.mechanism) {
          return 'Signed privacy charge receipt disagrees with requested charge parameters.';
        }
        if (receipt.doc_sha256 !== expectedDocSha) {
          return 'Signed privacy charge receipt doc_sha256 disagrees with submitted request.';
        }
        if (receipt.sensitivity !== document.sensitivity || receipt.sigma_num !== document.sigma_num ||
            receipt.sigma_den !== document.sigma_den || receipt.steps !== expectedSteps) {
          return 'Signed privacy charge receipt sensitivity, sigma ratio, or steps disagrees with submitted request.';
        }
        if (typeof receipt.epsilon_spent !== 'number' || typeof receipt.epsilon_max !== 'number' ||
            !(receipt.epsilon_spent <= receipt.epsilon_max)) {
          return 'Signed privacy charge receipt violates epsilon_spent <= epsilon_max invariant.';
        }
        return null;
      },
    });
  }

  async privacyTape(budgetId, opts = {}) {
    let validBudget;
    try {
      validBudget = validateStrictPathParam(budgetId, 'budget_id');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    return this._fetchSequentialTape(`/v1/privacy/budgets/${encodeURIComponent(validBudget)}/tape`, {
      ...opts,
      idField: 'budget_id',
      expectedId: validBudget,
      expectedKinds: ['privacy_budget_created', 'privacy_budget_charge'],
      genesisKind: 'privacy_budget_created',
      subsequentKind: 'privacy_budget_charge',
    });
  }

  async verifyAttestation(document) {
    if (!isPlainObject(document)) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'Attestation payload must be a JSON object.' };
    }
    let expectedDocSha;
    try {
      expectedDocSha = documentHash(document);
    } catch {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'Attestation payload contains values outside the JSON data model.' };
    }
    const inexact = documentIntegerRefusal('verify_attestation', document);
    if (inexact !== null) return { ok: false, http_status: 0, code: 'invalid_argument', error: inexact };
    const expectedMode = document.quote_payload_hex === undefined ? 'policy_assertion_only' : 'cryptographic_ed25519_quote';
    const result = await this._callSignedEndpoint('POST', '/v1/attestation/verify', {
      body: document,
      authMode: 'optional',
      maxRequestBytes: MAX_STANDARD_BODY_BYTES,
      keyIdPolicy: 'body',
      validateBinding(receipt) {
        if (receipt.kind !== 'attestation_verification') {
          return `Expected attestation_verification receipt, got kind=${String(receipt.kind)}.`;
        }
        if (receipt.doc_sha256 !== expectedDocSha) {
          return 'Signed attestation receipt doc_sha256 disagrees with submitted request.';
        }
        if (receipt.tee_type !== document.tee_type || receipt.measurement !== document.measurement) {
          return 'Signed attestation receipt tee_type or measurement disagrees with submitted request.';
        }
        if (receipt.verification_mode !== expectedMode) {
          return `Signed attestation receipt expected verification_mode=${expectedMode}, got ${String(receipt.verification_mode)}.`;
        }
        return null;
      },
    });
    // A rejected attestation arrives as HTTP 200 with an authentic signed refusal. As with signed pack
    // refusals, the receipt verifies while ok stays false, so exit codes never report it as a pass.
    if (result.ok && result.receipt.verdict !== 'verified') {
      const { reasons } = result.receipt;
      return {
        ...result,
        ok: false,
        signed_refusal: true,
        code: 'attestation_rejected',
        error: `Attestation rejected: ${Array.isArray(reasons) && reasons.length > 0 ? reasons.join(', ') : 'no reason given'}.`,
      };
    }
    return result;
  }

  // Submit one write to a sequential ledger and bind the signed receipt to the request: kind, ledger
  // identifier, canonical document digest, echoed members, and position (opensLedger: true requires
  // seq 1, false requires a later entry, null accepts either). tool names the exact-integer policy of the write, if it has one.
  async _ledgerWrite(urlPath, document, { kind, idField, expectedId, echoedFields, opensLedger = null, tool = null }) {
    let expectedDocSha;
    try {
      expectedDocSha = documentHash(document);
    } catch {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'Request payload contains values outside the JSON data model.' };
    }
    const inexact = documentIntegerRefusal(tool, document);
    if (inexact !== null) return { ok: false, http_status: 0, code: 'invalid_argument', error: inexact };
    return this._callSignedEndpoint('POST', urlPath, {
      body: document,
      authMode: 'required',
      maxRequestBytes: MAX_STANDARD_BODY_BYTES,
      keyIdPolicy: 'body',
      validateBinding(receipt) {
        const receiptError = ledgerReceiptError(receipt, { kind, idField, expectedId });
        if (receiptError) return receiptError;
        if (receipt.doc_sha256 !== expectedDocSha) {
          return `Signed ${kind} receipt doc_sha256 disagrees with submitted request.`;
        }
        const mismatched = echoedFields.find((field) => receipt[field] !== document[field]);
        if (mismatched !== undefined) {
          return `Signed ${kind} receipt ${mismatched} disagrees with submitted request.`;
        }
        if (opensLedger !== null && (receipt.seq === 1) !== opensLedger) {
          return `Signed ${kind} receipt has unexpected seq=${receipt.seq}.`;
        }
        return null;
      },
    });
  }

  async procurementScreen(ledgerId, document) {
    let validLedger;
    try {
      validLedger = validateStrictPathParam(ledgerId, 'ledger_id');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    if (!isPlainObject(document)) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'Procurement record must be a JSON object.' };
    }
    return this._ledgerWrite(`/v1/procurement/ledgers/${encodeURIComponent(validLedger)}/screen`, document, {
      tool: 'procurement_screen',
      kind: 'procurement_screening',
      idField: 'ledger_id',
      expectedId: validLedger,
      echoedFields: ['record_id', 'record_type', 'supplier_id', 'supplier_bank_hash', 'currency', 'amount_minor_units'],
    });
  }

  async procurementHead(ledgerId) {
    let validLedger;
    try {
      validLedger = validateStrictPathParam(ledgerId, 'ledger_id');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    return this._callSignedEndpoint('GET', `/v1/procurement/ledgers/${encodeURIComponent(validLedger)}/head`, {
      authMode: 'required',
      keyIdPolicy: 'body',
      validateBinding(receipt) {
        return ledgerReceiptError(receipt, {
          kind: 'procurement_screening',
          idField: 'ledger_id',
          expectedId: validLedger,
        });
      },
    });
  }

  async procurementTape(ledgerId, opts = {}) {
    let validLedger;
    try {
      validLedger = validateStrictPathParam(ledgerId, 'ledger_id');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    return this._fetchSequentialTape(`/v1/procurement/ledgers/${encodeURIComponent(validLedger)}/tape`, {
      ...opts,
      idField: 'ledger_id',
      expectedId: validLedger,
    });
  }

  async policyCreateBaseline(document) {
    if (!isPlainObject(document)) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'Policy baseline must be a JSON object.' };
    }
    let validBaseline;
    try {
      validBaseline = validateStrictPathParam(document.baseline_id, 'baseline_id');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    return this._ledgerWrite('/v1/policy/baselines', document, {
      kind: 'policy_baseline_created',
      idField: 'baseline_id',
      expectedId: validBaseline,
      echoedFields: ['framework', 'system_id'],
      opensLedger: true,
    });
  }

  async policyCheckDrift(baselineId, document) {
    let validBaseline;
    try {
      validBaseline = validateStrictPathParam(baselineId, 'baseline_id');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    if (!isPlainObject(document)) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'Policy drift check must be a JSON object.' };
    }
    return this._ledgerWrite(`/v1/policy/baselines/${encodeURIComponent(validBaseline)}/check`, document, {
      kind: 'policy_drift_check',
      idField: 'baseline_id',
      expectedId: validBaseline,
      echoedFields: ['check_id'],
      opensLedger: false,
    });
  }

  async policyTape(baselineId, opts = {}) {
    let validBaseline;
    try {
      validBaseline = validateStrictPathParam(baselineId, 'baseline_id');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    return this._fetchSequentialTape(`/v1/policy/baselines/${encodeURIComponent(validBaseline)}/tape`, {
      ...opts,
      idField: 'baseline_id',
      expectedId: validBaseline,
    });
  }

  async vcgClear(clearingId, document) {
    let validClearing;
    try {
      validClearing = validateStrictPathParam(clearingId, 'clearing_id');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    if (!isPlainObject(document)) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'VCG clearing round must be a JSON object.' };
    }
    return this._ledgerWrite(`/v1/commerce/clearings/${encodeURIComponent(validClearing)}/vcg`, document, {
      tool: 'vcg_clear',
      kind: 'vcg_clearing',
      idField: 'clearing_id',
      expectedId: validClearing,
      echoedFields: ['round_id', 'currency', 'capacity'],
    });
  }

  async spatialTaxCalculate(clearingId, document) {
    let validClearing;
    try {
      validClearing = validateStrictPathParam(clearingId, 'clearing_id');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    if (!isPlainObject(document)) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'Tax calculation must be a JSON object.' };
    }
    return this._ledgerWrite(`/v1/commerce/clearings/${encodeURIComponent(validClearing)}/tax`, document, {
      tool: 'spatial_tax_calculate',
      kind: 'spatial_tax_calculation',
      idField: 'clearing_id',
      expectedId: validClearing,
      echoedFields: ['tx_id', 'currency', 'jurisdiction', 'net_minor_units', 'buyer_vat_registered'],
    });
  }

  async commerceTape(clearingId, opts = {}) {
    let validClearing;
    try {
      validClearing = validateStrictPathParam(clearingId, 'clearing_id');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    return this._fetchSequentialTape(`/v1/commerce/clearings/${encodeURIComponent(validClearing)}/tape`, {
      ...opts,
      idField: 'clearing_id',
      expectedId: validClearing,
    });
  }

  async custodyOpenCeremony(document) {
    if (!isPlainObject(document)) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'Custody ceremony must be a JSON object.' };
    }
    let validCeremony;
    try {
      validCeremony = validateStrictPathParam(document.ceremony_id, 'ceremony_id');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    return this._ledgerWrite('/v1/custody/ceremonies', document, {
      tool: 'custody_open_ceremony',
      kind: 'custody_ceremony_opened',
      idField: 'ceremony_id',
      expectedId: validCeremony,
      echoedFields: ['threshold', 'payload_sha256', 'purpose', 'expires_at'],
      opensLedger: true,
    });
  }

  async custodyApproveCeremony(ceremonyId, document) {
    let validCeremony;
    try {
      validCeremony = validateStrictPathParam(ceremonyId, 'ceremony_id');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    if (!isPlainObject(document)) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: 'Custody approval must be a JSON object.' };
    }
    return this._ledgerWrite(`/v1/custody/ceremonies/${encodeURIComponent(validCeremony)}/approve`, document, {
      kind: 'custody_ceremony_approval',
      idField: 'ceremony_id',
      expectedId: validCeremony,
      echoedFields: ['participant_id'],
      opensLedger: false,
    });
  }

  async custodyTape(ceremonyId, opts = {}) {
    let validCeremony;
    try {
      validCeremony = validateStrictPathParam(ceremonyId, 'ceremony_id');
    } catch (err) {
      return { ok: false, http_status: 0, code: 'invalid_argument', error: err.message };
    }
    return this._fetchSequentialTape(`/v1/custody/ceremonies/${encodeURIComponent(validCeremony)}/tape`, {
      ...opts,
      idField: 'ceremony_id',
      expectedId: validCeremony,
    });
  }

  // One stateless compute request. The canonical text that is hashed is also the text that is sent, and everything
  // the answer is checked against is read from the request before it leaves.
  async _compute(method, payload) {
    const operation = COMPUTE_BY_METHOD.get(method);
    const { path, maxResponseBytes } = operation;
    const { error, body, requested, refusalFor } = requestBinding(operation, payload);
    if (error !== null) return { ok: false, http_status: 0, code: 'invalid_argument', error };
    return this._callSignedEndpoint('POST', path, {
      body,
      authMode: 'optional',
      maxRequestBytes: MAX_STANDARD_BODY_BYTES,
      maxResponseBytes,
      keyIdPolicy: 'body',
      validateBinding: refusalFor,
      verifyArtifacts: (receipt, response) => verifyReceiptArtifacts(receipt, response, { requested }),
    });
  }

  // On every compute method, ok means the receipt is authentic, answers this request, and matches any artifact
  // returned with it. The finding itself is in the receipt (verdict, overall_verdict, risk_flags, and so on).

  // Returns redacted_text and redacted_dicom_tags beside the receipt, for whichever of the two inputs was sent, and
  // rehydration_map only when include_rehydration_map is true. That map holds the raw values.
  async scrubPii(payload) {
    return this._compute('scrubPii', payload);
  }

  // Returns the n shards beside the receipt.
  async disperseErasure(payload) {
    return this._compute('disperseErasure', payload);
  }

  // Returns payload_b64 beside the receipt. A payload that does not match expected_payload_sha256 arrives as HTTP 200
  // with an authentic signed refusal and no payload, so it is reported like a rejected attestation.
  async reconstructErasure(payload) {
    const result = await this._compute('reconstructErasure', payload);
    if (result.ok && result.receipt.verdict !== 'reconstructed') {
      return {
        ...result,
        ok: false,
        signed_refusal: true,
        code: 'payload_digest_mismatch',
        error: 'The reconstructed payload does not match expected_payload_sha256, so no payload was returned.',
      };
    }
    return result;
  }

  async resolveResidency(payload) {
    return this._compute('resolveResidency', payload);
  }

  // Returns export_payload beside the receipt: a list for ocsf, an object for sarif, text for cef.
  async exportSiem(payload) {
    return this._compute('exportSiem', payload);
  }

  async resolveKyb(payload) {
    return this._compute('resolveKyb', payload);
  }

  async screenPolypharmacy(payload) {
    return this._compute('screenPolypharmacy', payload);
  }

  async triageClinical(payload) {
    return this._compute('triageClinical', payload);
  }

  async propagateRegImpact(payload) {
    return this._compute('propagateRegImpact', payload);
  }

  async reportFairness(payload) {
    return this._compute('reportFairness', payload);
  }

  // Returns blind_mapping beside the receipt when blind_mode is true.
  async compareVendorMatrix(payload) {
    return this._compute('compareVendorMatrix', payload);
  }

  // Returns the compiled pack beside the receipt.
  async compileKnowledgePack(payload) {
    return this._compute('compileKnowledgePack', payload);
  }

  // Returns review_envelope beside the receipt. The receipt and the envelope both state authoritative: false and
  // applied_to_record: false, and an answer that says otherwise is refused. Decision support only: nothing is written to
  // a record, whatever the review decided.
  async reviewAiProposal(payload) {
    return this._compute('reviewAiProposal', payload);
  }

  // Resolves who holds a role on the submitted rota. It sends no message and notifies nobody.
  async routeDutyEscalation(payload) {
    return this._compute('routeDutyEscalation', payload);
  }

  // Checks a dossier. The permit decision stays with the national Health Data Access Body.
  async assessEhdsAccess(payload) {
    return this._compute('assessEhdsAccess', payload);
  }

  // Screens by fixed rules. The receipt states llm_invoked: false, and an answer that says otherwise is refused. A text
  // with no match has not been found safe.
  async checkLifeSafetyRedirect(payload) {
    return this._compute('checkLifeSafetyRedirect', payload);
  }

  // Reads the declared header, metadata, opcodes, and tokenizer. The model is not run and its weights are not inspected.
  async screenModelAdmission(payload) {
    return this._compute('screenModelAdmission', payload);
  }

  // Returns cbom, a CycloneDX 1.6 document, beside the receipt.
  async auditPqcCbom(payload) {
    return this._compute('auditPqcCbom', payload);
  }

  async analyzeGraphPhi(payload) {
    return this._compute('analyzeGraphPhi', payload);
  }

  // Evaluates pinned rules in software. The receipt states hardware_synthesized: false and inputs_verified_externally:
  // false: the inputs are the caller's own statements. An input outside a rule's proved range gives refuse_out_of_domain.
  async evaluateDecisionGate(payload) {
    return this._compute('evaluateDecisionGate', payload);
  }

  // Recalculates the submitted cells. No workbook file is opened and no macro is run.
  async auditSpreadsheet(payload) {
    return this._compute('auditSpreadsheet', payload);
  }

  // Screens what the caller extracted from a document. The file itself is never seen, so admit means only that none of the
  // listed hazards was found.
  async quarantineDocument(payload) {
    return this._compute('quarantineDocument', payload);
  }

  // Starts no payment and asks no bank. A receipt that repeats a bank coordinate of the payee is refused.
  async checkPayeeShield(payload) {
    return this._compute('checkPayeeShield', payload);
  }

  // Returns a decision. The calling runtime still has to enforce it.
  async checkSovereigntyDial(payload) {
    return this._compute('checkSovereigntyDial', payload);
  }

  // Moves no money. The verdict is about the figures submitted, and a line without a landed cost gives unknown_cost_refused.
  async auditCommerceMargin(payload) {
    return this._compute('auditCommerceMargin', payload);
  }

  // Compares submitted results. Neither the old program nor the new one is read or run.
  async checkDecimalMigration(payload) {
    return this._compute('checkDecimalMigration', payload);
  }

  // Returns redacted_payloads beside the receipt, an empty list when no payload was submitted. Runs nothing and contacts no
  // host, so the calling runtime still has to stop what is denied.
  async checkAgentShield(payload) {
    return this._compute('checkAgentShield', payload);
  }

  // Returns a plan. Nothing is reverted.
  async planCausalUndo(payload) {
    return this._compute('planCausalUndo', payload);
  }

  // Ranks and checks. A person still has to decide.
  async arbitrateDecision(payload) {
    return this._compute('arbitrateDecision', payload);
  }

  // Works on sizes, digests, and labels. The calling runtime still has to trim the call and to withhold what is refused.
  async planTokenDiet(payload) {
    return this._compute('planTokenDiet', payload);
  }

  // The issuer key is part of the request, so valid proves the issuer only to a caller who already held that key.
  async verifyLicence(payload) {
    return this._compute('verifyLicence', payload);
  }

  // Speaks for the submitted events only. No rule is put into use.
  async replayPolicy(payload) {
    return this._compute('replayPolicy', payload);
  }
}

export { canonicalize };
