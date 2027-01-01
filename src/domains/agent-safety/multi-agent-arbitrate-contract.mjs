export const PATH = '/v1/agent/multi-agent-arbitrate';
export const KIND = 'agent_multi_agent_arbitrate';
export const SCHEMA = 'presencis-agent-multi-agent-arbitrate-v1';
export const GRAPH_SCHEMA = 'presencis-agent-arbitration-graph-v1';
export const PLAN_SCHEMA = 'presencis-agent-arbitration-plan-v1';
export const MODEL_DOMAIN = 'presencis/agent-arbitration-model/v1\0';
export const INVALID = 'invalid_arbitration_request';

export const HONESTY = 'This plan covers only the actions, resource identities, lock ownership, dependencies, costs and completion estimates supplied in this request. Its optimum uses the stated execution groups and limits. Undeclared effects, resource aliases, concurrent changes and inaccurate estimates can invalidate the plan. Confirm required lock releases and committed effects before acting. Irreversible effects cannot be undone by this plan. No action, compensation, command or model call was performed.';

export const LIMIT = Object.freeze({
  actions: 8, resources: 96, request: 6144, graph: 24576, plan: 32768,
  pairs: 28, waits: 56, rows: 256, mask: 255, transitions: 6305,
  deferral: 80000, lostPriority: 8000, weighted: 512000, response: 81920,
});
export const ROOT_NUMBERS = Object.freeze({ step_budget: 8000, deadline_ticks: 64, parallel_limit: 8 });
export const ACTION_NUMBERS = Object.freeze({
  priority: 1000, duration_ticks: 8, steps: 1000, deadline_ticks: 64, deferral_cost: 10000,
});
export const SET_LIMITS = Object.freeze({ reads: 4, writes: 4, locks: 2, held_locks: 2, requires: 7, excludes: 7 });
export const RESOURCE_FIELDS = Object.freeze(['reads', 'writes', 'locks', 'held_locks']);
export const ROOT_FIELDS = Object.freeze(['batch_id', ...Object.keys(ROOT_NUMBERS), 'actions']);
export const ACTION_FIELDS = Object.freeze([
  'action_id', 'agent_id', ...Object.keys(SET_LIMITS), ...Object.keys(ACTION_NUMBERS),
  'idempotent', 'compensable', 'disposition',
]);
export const DISPOSITIONS = Object.freeze(['required', 'deferrable', 'preemptible']);
export const PROJECTIONS = Object.freeze(['causal', 'lock', 'combined', 'execution']);
export const VERDICTS = Object.freeze(['scheduled', 'partial', 'defer_all', 'blocked']);
export const FIXED_FLAGS = Object.freeze([
  'commands_executed', 'actions_executed', 'locks_modified', 'compensation_executed', 'llm_invoked',
]);
export const RECOVERY_REASONS = Object.freeze([
  'prerequisite', 'write_write', 'write_read', 'read_write', 'exclusive', 'same_agent',
]);
export const UNKNOWN_EFFECT_POLICY = 'stop_and_reconcile';
export const ID_PATTERN = '^[A-Za-z0-9][A-Za-z0-9_.-]{0,23}(?![\\s\\S])';
export const RESOURCE_PATTERN = '^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}(?![\\s\\S])';
export const MANAGED = '^dev_[A-Za-z0-9_.-]{1,120}(?![\\s\\S])';
export const LICENSED = '^(?:dev_[A-Za-z0-9_.-]{1,120}|(?!pub[_:]|dev_)[A-Za-z0-9_.-]{1,128})(?![\\s\\S])';
export const TIERS = Object.freeze(['public_sandbox', 'sandbox_key', 'test_billing_sandbox', 'licensed_tier1']);
export const HEX_PATTERN = '^[0-9a-f]{64}(?![\\s\\S])';

const identifierChars = /^[A-Za-z0-9][A-Za-z0-9_.-]*(?![\s\S])/;
// Same public-text dictionary as the other lane operations.
const dictionary = atob(`
My1zaGVsbHwzIHNoZWxsc3x0aHJlZS1zaGVsbHx0aHJlZSBzaGVsbHN8c292ZXJlaWduIHNoZWxsfHN0YWdlLTAgc2hlbGx8
bWljcm8tc2hlbGx8My1mb3JtIHNoZWxsfFxic2hlbGwgMVxifFxic2hlbGwgMmFcYnxcYnNoZWxsIDJiXGJ8YXJjaGlmeXxn
aXJhcmR8bGluZWFyIGxvZ2ljfGxlYW40fGxlYW4gNHxjYWxsZWQgbGVhbnxsZWFuIHByb3ZlcnxsZWFuIHRoZW9yZW0gcHJv
dmVyfFwubGVhblwufGludGVyYWN0aW9uIG5ldHxcYmluZXRcYnxsaXBzY2hpdHp8b3J0aG9nb25hbGl0eXxibGFrZTN8Ymxh
a2UgM3xsdWRpY3N8YmVubmV0dCB0YXBlfGJlbm5ldHQgY2hhaW58XGJiZW5uZXR0XGJ8bWF0dXJpdHkgaW5kZXh8bWFya292
IGJsYW5rZXR8Y3V0IGVsaW1pbmF0aW9ufGN1dC1lbGltaW5hdGlvbnxzZXF1ZW50IGNhbGN1bHVzfHRlbnNvciBwcm9kdWN0
fHRyb3BpY2FsIHNlbWlyaW5nfHRyb3BpY2FsIGdlb21ldHJ5fHRyb3BpY2FsIGF0dGVudGlvbnx0cm9waWNhbHxwcm9vZiBu
ZXR8XGJ6YmdcYnxnaXJhcmQgc3RhY2t8c2VxdWVudCBsYW5ndWFnZXxwYXIgbGFuZ3VhZ2V8YmFuZyBsYW5ndWFnZXxcYmF4
b25cYnxncmFkZWQgdHlwZXxsaW5lYXIgdHlwZXxzZWFsZWQgdHlwZXxzdXRoZXJsYW5kfFxia2Fub1xifG5ocyBhcmlhfGFy
aWEgYWRvcHRpb24gZnJhbWV3b3JrfGFyaWEtYWxpZ25lZHxcYmF4cFxifFxiaGFsZGV0XGJ8XGJjaGFyc3RhYlxifFxicGVy
YVxifFxiY2FqYWxcYnxcYmNhamFsLTI0XGJ8XGJzdWJtaW5kXGJ8XGJ0Z29pXGJ8XGJvdG9jXGJ8XGJob3BmXGJ8XGJseWFw
dW5vdlxifFxibWluLWN1dFxifFxidW5jb21wdXRlXGJ8XGJzcG9uZ2VcYnxcYmdvb2RoYXJ0XGJ8XGJhZmZpbmVcYnxcYnpi
LTIwMjZcYnxcYm0xMVxifFxibTEyXGJ8XGJtMTNcYnxcYm0xNFxifFxibTE1XGJ8XGJtMTZcYnxcYm0xN1xifFxibTE4XGJ8
XGJtMTlcYnxcYm0yMFxifFxibTIxXGJ8XGJtMjJcYnxcYm0yM1xifFxibTI0XGJ8XGJtMjVcYnxcYm0xNGFcYnxcYm0xNGJc
YnxcdTAzOTRfZm9sZHxcdTAzOTRmb2xkfGRlbHRhX2ZvbGR8XHUwMzk0Vnx1bmlmaWVkIGtlcm5lbCBpbWFnZXxzZXJpYWwt
Ym91bmR8aW1hZ2UgYnVybnxoc20gY2VyZW1vbnl8dmF1bHQga2V5c3xkbS12ZXJpdHl8QHNlY3JldHx6ZXJvLWJhY2twcm9w
fHBvc3Qtc29mdGNhcHx0ZXJuYXJ5IHdlaWdodHxyYW0gcXVhcmFudGluZSBhaXJsb2NrfHNvdmVyZWlnbiBtb2RlbCByZWZp
bmVyeXxcYkxvUkFcYnxcYlFMb1JBXGJ8XGJNdWx0aS1Mb1JBXGJ8YWRhcHRlcnxcYnNvb2tpZVxifFxieGVyb1xifGJsYWNr
IGhvbGV8XGJoYXdraW5nXGJ8aG9sb2dyYXBoaWN8c2NydWJvbmZyZWV8c2NydWItb24tZnJlZXxudWxsc3BhY2V8bnVsbC1z
cGFjZXx3cml0ZS14b3ItZXhlY3V0ZXxxdWFydGVyLXBvd2VyfGJhc2FsIHRydW5rfFxiZTRiXGJ8XGIzMWJcYnxcYjMwOWJc
YnxcYmdlbW1hXGJ8bWltby12MnxcLnJlbmdyYW0=
`);
const stack = String.raw`two[- ]?wa~ll|zero[- ]?(?:source[- ]?)?discl~osure|wa~ve\s*[123]|market~place|az~ure|\baw~s(?!_nitro\b)`;
const anywhere = String.raw`gi~rard|soo~kie|ren~gram|bla~ke3|cloud~flare|du~rable(?:-|\s*)ob~ject|sql~ite|str~ipe|zero[- ]?i~p|tropi~cal|quarantine~ airlock|turn~stile|site~verify`;
const wholeWords = String.raw`vi~gil|ae~gis|be~os|le~an\s?4|ax~on|z~bg|lo~ra|me~nd|di~y|k~2|l~7|l~8|l~9|tes~sel|lat~tice|sh~eaf|se~quent|wor~kers?|fp~ga|e~4b|31~b|309~b`;
const prefixes = 'z~b-|w~p-';
const internal = 'fil~ing|cl~aim|deci~sion|w~p-pro~d';
const restricted = [
  dictionary, stack, anywhere,
  String.raw`(?<![a-z0-9])(?:${prefixes}|(?:${wholeWords})(?![a-z0-9]))`,
  String.raw`^(?:${internal})(?![\s\S])|(?:^|[^a-z0-9])(?:(?:${internal})[._:-]?[0-9]+(?![a-z0-9])|${prefixes})`,
].join('|').replaceAll('~', '');

// Admitted text is ASCII. Spell out both cases for JSON Schema pattern, which has no flag field.
const folded = restricted.replace(/\\(?:u[0-9a-f]{4}|.)|a-z|[a-z]/gi, token => {
  if (token === 'a-z') return 'A-Za-z';
  return token.startsWith('\\') ? token : `[${token.toLowerCase()}${token.toUpperCase()}]`;
});
const reserved = ['prototype', ...Object.getOwnPropertyNames(Object.prototype)]
  .map(name => name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
export const PROHIBITED_PUBLIC_TEXT = String.raw`${folded}|^(?:${reserved.join('|')})(?![\s\S])`;
const prohibited = new RegExp(PROHIBITED_PUBLIC_TEXT, 'u');
const managedTenant = new RegExp(MANAGED);
const licensedTenant = new RegExp(LICENSED);

const safePublicText = value => !prohibited.test(value);

export const identifierForm = value => typeof value === 'string' && identifierChars.test(value) && safePublicText(value);
export const tenantHolds = (tier, value) => typeof value === 'string' &&
  (tier === 'licensed_tier1' ? licensedTenant : managedTenant).test(value) && safePublicText(value);
