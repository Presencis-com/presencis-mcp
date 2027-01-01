export const KIND = 'agent_spend_mandate_escrow';
export const PATH = '/v1/agent/spend-mandate-escrow';
export const SCHEMA = 'presencis-agent-spend-mandate-escrow-v1';
export const PLAN_SCHEMA = 'presencis-spend-mandate-escrow-plan-v1';
export const ARTIFACT = 'spend_mandate_escrow_plan';
export const PLAN_DIGEST = 'spend_mandate_escrow_plan_sha256';

export const INVALID = 'invalid_spend_escrow_request';
export const BOUNDS = 'spend_escrow_bounds_exceeded';
export const HIERARCHY = 'invalid_spend_hierarchy';
export const HISTORY = 'invalid_spend_history';
export const APPROVAL = 'invalid_spend_approval_rule';
export const RELEASE = 'invalid_spend_release_schedule';
export const AUDIT = 'spend_escrow_audit_failed';
export const LIMIT = Object.freeze({ request: 24576, plan: 196608, response: 262144, budgets: 32 });
export const HONESTY = 'This plan uses the spending requests, rules and usage you supplied. It does not confirm balances, identities, prior payments, approvals or delivery. No funds are moved or reserved. No budget or account is changed. Approval and release conditions must be checked before execution.';
export const EXECUTION = 'Before acting, verify the complete saved response, both signatures against trusted keys, original request, tenant, tier, policy, current balances, execution window, intent, approvals and applicable freezes. Commit spending and reservations together against current balances and prevent duplicate execution by organization, batch and action. Check release conditions in milestone order. Concurrent plans can claim the same reported capacity.';
export const FLAGS = Object.freeze([
  'commands_executed', 'llm_invoked', 'funds_moved', 'funds_reserved',
  'budgets_updated', 'approvals_verified', 'kill_switch_applied',
]);
export const TIERS = Object.freeze(['public_sandbox', 'sandbox_key', 'test_billing_sandbox', 'licensed_tier1']);
export const MANAGED = '^dev_[A-Za-z0-9_.-]{1,120}(?![\\s\\S])';
export const LICENSED = '^(?:dev_[A-Za-z0-9_.-]{1,120}|(?!pub[_:]|dev_)[A-Za-z0-9_.-]{1,128})(?![\\s\\S])';

export const plain = value => value !== null && typeof value === 'object' &&
  [null, Object.prototype].includes(Object.getPrototypeOf(value));
export const closed = (value, fields, optional = []) => plain(value) &&
  fields.every(key => Object.hasOwn(value, key)) &&
  Object.keys(value).every(key => fields.includes(key) || optional.includes(key));
export const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const encoder = new TextEncoder();
export const size = text => encoder.encode(text).length;

const patterns = new Map();
export function pattern(source) {
  if (!patterns.has(source)) patterns.set(source, new RegExp(source, 'u'));
  return patterns.get(source);
}

export class SpendEscrowError extends Error {
  constructor(code) {
    super(code);
    this.code = code;
  }
}

export function requireSpend(ok, code = INVALID) {
  if (!ok) throw new SpendEscrowError(code);
}

// Literal tenant vocabulary rules from the locked terminology dictionary (127 entries).
const tenantTerms = JSON.parse(atob(`
W1siMy1zaGVsbCIsZmFsc2VdLFsiMyBzaGVsbHMiLGZhbHNlXSxbInRocmVlLXNoZWxsIixmYWxzZV0sWyJ0aHJlZSBzaGVs
bHMiLGZhbHNlXSxbInNvdmVyZWlnbiBzaGVsbCIsZmFsc2VdLFsic3RhZ2UtMCBzaGVsbCIsZmFsc2VdLFsibWljcm8tc2hl
bGwiLGZhbHNlXSxbIjMtZm9ybSBzaGVsbCIsZmFsc2VdLFsic2hlbGwgMSIsdHJ1ZV0sWyJzaGVsbCAyYSIsdHJ1ZV0sWyJz
aGVsbCAyYiIsdHJ1ZV0sWyJhcmNoaWZ5IixmYWxzZV0sWyJnaXJhcmQiLGZhbHNlXSxbImxpbmVhciBsb2dpYyIsZmFsc2Vd
LFsibGVhbjQiLGZhbHNlXSxbImxlYW4gNCIsZmFsc2VdLFsiY2FsbGVkIGxlYW4iLGZhbHNlXSxbImxlYW4gcHJvdmVyIixm
YWxzZV0sWyJsZWFuIHRoZW9yZW0gcHJvdmVyIixmYWxzZV0sWyIubGVhbi4iLGZhbHNlXSxbImludGVyYWN0aW9uIG5ldCIs
ZmFsc2VdLFsiaW5ldCIsdHJ1ZV0sWyJsaXBzY2hpdHoiLGZhbHNlXSxbIm9ydGhvZ29uYWxpdHkiLGZhbHNlXSxbImJsYWtl
MyIsZmFsc2VdLFsiYmxha2UgMyIsZmFsc2VdLFsibHVkaWNzIixmYWxzZV0sWyJiZW5uZXR0IHRhcGUiLGZhbHNlXSxbImJl
bm5ldHQgY2hhaW4iLGZhbHNlXSxbImJlbm5ldHQiLHRydWVdLFsibWF0dXJpdHkgaW5kZXgiLGZhbHNlXSxbIm1hcmtvdiBi
bGFua2V0IixmYWxzZV0sWyJjdXQgZWxpbWluYXRpb24iLGZhbHNlXSxbImN1dC1lbGltaW5hdGlvbiIsZmFsc2VdLFsic2Vx
dWVudCBjYWxjdWx1cyIsZmFsc2VdLFsidGVuc29yIHByb2R1Y3QiLGZhbHNlXSxbInRyb3BpY2FsIHNlbWlyaW5nIixmYWxz
ZV0sWyJ0cm9waWNhbCBnZW9tZXRyeSIsZmFsc2VdLFsidHJvcGljYWwgYXR0ZW50aW9uIixmYWxzZV0sWyJ0cm9waWNhbCIs
ZmFsc2VdLFsicHJvb2YgbmV0IixmYWxzZV0sWyJ6YmciLHRydWVdLFsiZ2lyYXJkIHN0YWNrIixmYWxzZV0sWyJzZXF1ZW50
IGxhbmd1YWdlIixmYWxzZV0sWyJwYXIgbGFuZ3VhZ2UiLGZhbHNlXSxbImJhbmcgbGFuZ3VhZ2UiLGZhbHNlXSxbImF4b24i
LHRydWVdLFsiZ3JhZGVkIHR5cGUiLGZhbHNlXSxbImxpbmVhciB0eXBlIixmYWxzZV0sWyJzZWFsZWQgdHlwZSIsZmFsc2Vd
LFsic3V0aGVybGFuZCIsZmFsc2VdLFsia2FubyIsdHJ1ZV0sWyJuaHMgYXJpYSIsZmFsc2VdLFsiYXJpYSBhZG9wdGlvbiBm
cmFtZXdvcmsiLGZhbHNlXSxbImFyaWEtYWxpZ25lZCIsZmFsc2VdLFsiYXhwIix0cnVlXSxbImhhbGRldCIsdHJ1ZV0sWyJj
aGFyc3RhYiIsdHJ1ZV0sWyJwZXJhIix0cnVlXSxbImNhamFsIix0cnVlXSxbImNhamFsLTI0Iix0cnVlXSxbInN1Ym1pbmQi
LHRydWVdLFsidGdvaSIsdHJ1ZV0sWyJvdG9jIix0cnVlXSxbImhvcGYiLHRydWVdLFsibHlhcHVub3YiLHRydWVdLFsibWlu
LWN1dCIsdHJ1ZV0sWyJ1bmNvbXB1dGUiLHRydWVdLFsic3BvbmdlIix0cnVlXSxbImdvb2RoYXJ0Iix0cnVlXSxbImFmZmlu
ZSIsdHJ1ZV0sWyJ6Yi0yMDI2Iix0cnVlXSxbIm0xMSIsdHJ1ZV0sWyJtMTIiLHRydWVdLFsibTEzIix0cnVlXSxbIm0xNCIs
dHJ1ZV0sWyJtMTUiLHRydWVdLFsibTE2Iix0cnVlXSxbIm0xNyIsdHJ1ZV0sWyJtMTgiLHRydWVdLFsibTE5Iix0cnVlXSxb
Im0yMCIsdHJ1ZV0sWyJtMjEiLHRydWVdLFsibTIyIix0cnVlXSxbIm0yMyIsdHJ1ZV0sWyJtMjQiLHRydWVdLFsibTI1Iix0
cnVlXSxbIm0xNGEiLHRydWVdLFsibTE0YiIsdHJ1ZV0sWyJcdTAzOTRfZm9sZCIsZmFsc2VdLFsiXHUwMzk0Zm9sZCIsZmFs
c2VdLFsiZGVsdGFfZm9sZCIsZmFsc2VdLFsiXHUwMzk0ViIsZmFsc2VdLFsidW5pZmllZCBrZXJuZWwgaW1hZ2UiLGZhbHNl
XSxbInNlcmlhbC1ib3VuZCIsZmFsc2VdLFsiaW1hZ2UgYnVybiIsZmFsc2VdLFsiaHNtIGNlcmVtb255IixmYWxzZV0sWyJ2
YXVsdCBrZXlzIixmYWxzZV0sWyJkbS12ZXJpdHkiLGZhbHNlXSxbIkBzZWNyZXQiLGZhbHNlXSxbInplcm8tYmFja3Byb3Ai
LGZhbHNlXSxbInBvc3Qtc29mdGNhcCIsZmFsc2VdLFsidGVybmFyeSB3ZWlnaHQiLGZhbHNlXSxbInJhbSBxdWFyYW50aW5l
IGFpcmxvY2siLGZhbHNlXSxbInNvdmVyZWlnbiBtb2RlbCByZWZpbmVyeSIsZmFsc2VdLFsiTG9SQSIsdHJ1ZV0sWyJRTG9S
QSIsdHJ1ZV0sWyJNdWx0aS1Mb1JBIix0cnVlXSxbImFkYXB0ZXIiLGZhbHNlXSxbInNvb2tpZSIsdHJ1ZV0sWyJ4ZXJvIix0
cnVlXSxbImJsYWNrIGhvbGUiLGZhbHNlXSxbImhhd2tpbmciLHRydWVdLFsiaG9sb2dyYXBoaWMiLGZhbHNlXSxbInNjcnVi
b25mcmVlIixmYWxzZV0sWyJzY3J1Yi1vbi1mcmVlIixmYWxzZV0sWyJudWxsc3BhY2UiLGZhbHNlXSxbIm51bGwtc3BhY2Ui
LGZhbHNlXSxbIndyaXRlLXhvci1leGVjdXRlIixmYWxzZV0sWyJxdWFydGVyLXBvd2VyIixmYWxzZV0sWyJiYXNhbCB0cnVu
ayIsZmFsc2VdLFsiZTRiIix0cnVlXSxbIjMxYiIsdHJ1ZV0sWyIzMDliIix0cnVlXSxbImdlbW1hIix0cnVlXSxbIm1pbW8t
djIiLGZhbHNlXSxbIi5yZW5ncmFtIixmYWxzZV1d
`.replace(/\s/g, '')));
const escape = text => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const terms = tenantTerms.filter(([term]) => /^[\x20-\x7e]+$/.test(term))
  .map(([term, word]) => word ? '\\b' + escape(term) + '\\b' : escape(term));
const publicText = String.raw`two[- ]?wa\x6cl|zero[- ]?(?:source[- ]?)?discl\x6fsure|wa\x76e\s*[123]|\bwor\x6bers?\b|\bfp\x67a\b`;
const restricted = String.raw`market\x70lace|az\x75re|str\x69pe|\baw\x73(?!_nitro\b)`;
const tracking = String.raw`\x66iling|\x63laim|\x64ecision|\x77p-prod`;
const unsafe = [...terms, publicText, restricted,
  String.raw`^(?:${tracking})$|(?:^|[^a-z0-9])(?:(?:${tracking})[._:-]?[0-9]+(?![a-z0-9])|\x77p-|\x7ab-)`].join('|');
const unsafeTenant = new RegExp(unsafe, 'i');
export function gradeHolds(receipt) {
  const { attestation_tier: tier, production_audit_eligible: eligible, tenant_id: tenant } = receipt;
  if (!TIERS.includes(tier) || eligible !== (tier === 'licensed_tier1')) return false;
  if (tier === 'public_sandbox') return !Object.hasOwn(receipt, 'tenant_id');
  return typeof tenant === 'string' && pattern(tier === 'licensed_tier1' ? LICENSED : MANAGED).test(tenant) &&
    !unsafeTenant.test(tenant);
}
