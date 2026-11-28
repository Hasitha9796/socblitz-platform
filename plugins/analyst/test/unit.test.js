// Offline checks of the analyst's pure logic, run against the BUILT plugin
// (server/*.js from the zip): entity extraction, verdict normalisation and
// the client email. No network, no indexer.
const assert = require('assert');
const root = process.argv[2];
const { entityOf } = require(`${root}/server/services/engine.js`);
const { toVerdict } = require(`${root}/server/services/llm.js`);
const { clientEmail } = require(`${root}/server/services/email.js`);
const { DEFAULT_SETTINGS } = require(`${root}/common/index.js`);
let n = 0;
const t = (name, fn) => { fn(); n++; console.log(`ok - ${name}`); };

t('entity: source IP first', () => assert.deepStrictEqual(entityOf({ data: { srcip: '1.2.3.4', dstuser: 'root' } }), { type: 'ip', value: '1.2.3.4' }));
t('entity: windows ipAddress', () => assert.deepStrictEqual(entityOf({ data: { win: { eventdata: { ipAddress: '5.6.7.8', targetUserName: 'Administrator' } } } }), { type: 'ip', value: '5.6.7.8' }));
t('entity: loopback / "-" fall through to the user', () => assert.deepStrictEqual(entityOf({ data: { win: { eventdata: { ipAddress: '-', targetUserName: 'Administrator' } } } }), { type: 'user', value: 'administrator' }));
t('entity: machine accounts are ignored', () => assert.deepStrictEqual(entityOf({ data: { win: { eventdata: { subjectUserName: 'HOST$' } } } }), { type: 'none', value: '' }));

t('verdict: clamps confidence, keeps a valid shape', () => {
  const v = toVerdict({ classification: 'false_positive', confidence: 1.7, severity: 'nope', category: 'bogus', title: '', iocs: [{ type: 'ip' }, { type: 'ip', value: '1.1.1.1' }], mitre: ['T1110.001', 'not-mitre'] });
  assert.strictEqual(v.confidence, 1);
  assert.strictEqual(v.severity, 'medium');
  assert.strictEqual(v.category, 'other');
  assert.strictEqual(v.title, 'Untitled incident');
  assert.deepStrictEqual(v.iocs, [{ type: 'ip', value: '1.1.1.1' }]);
  assert.deepStrictEqual(v.mitre, ['T1110.001']);
});
t('verdict: unknown classification is treated as suspicious (never silently closed)', () => assert.strictEqual(toVerdict({ classification: 'ignore me' }).classification, 'suspicious'));

t('email: escapes attacker-controlled text and carries the case reference', () => {
  const now = new Date().toISOString();
  const inc = { id: 'x', agent: { id: '001', name: '<script>alert(1)</script>', ip: '10.0.0.1' }, first_seen: now, last_seen: now, case: { id: 'c', case_number: 'CASE-2026-0042' } };
  const v = toVerdict({ classification: 'true_positive', confidence: 0.9, severity: 'high', title: 'Login from <b>evil</b>', client_summary: 'x', recommended_actions: ['Reset <password>'] });
  const m = clientEmail(inc, v, { name: 'Acme', emails: [] }, DEFAULT_SETTINGS);
  assert.ok(m.subject.startsWith('[High] Security incident CASE-2026-0042'));
  assert.ok(!m.html.includes('<script>') && m.html.includes('&lt;script&gt;'));
  assert.ok(!m.html.includes('<b>evil</b>'));
  assert.ok(m.text.includes('1. Reset <password>'));
});

// ---------------------------------------------------------------- stage 2: response guardrails
const { validatePlan, autoEligible, stepFor, fromRun } = require(`${root}/server/services/response.js`);
const { toInvestigation } = require(`${root}/server/services/llm.js`);
const at = (name, fn) => fn().then(() => { n++; console.log(`ok - ${name}`); });

const inc = {
  id: 'i1', agent: { id: '001', name: 'web01' }, client: 'Acme', entity: { type: 'ip', value: '203.0.113.66' },
  verdict: { classification: 'true_positive', confidence: 0.9 }, sample: {},
};
const agents = [
  { id: '001', name: 'web01', ip: '10.0.0.5', os: { platform: 'ubuntu' } },
  { id: '002', name: 'db01', ip: '10.0.0.6', os: { platform: 'ubuntu' } },
  { id: '003', name: 'other-client-host', ip: '10.9.0.1', os: { platform: 'ubuntu' } },
  { id: '004', name: 'win01', ip: '10.0.0.7', os: { platform: 'windows', name: 'Microsoft Windows Server' } },
];
const clientOf = async (a) => (a.id === '003' || a.name === 'other-client-host' ? { name: 'Globex' } : { name: 'Acme' });
const evidence = 'web01 db01 win01 other-client-host 203.0.113.66 jsmith 8.8.4.4'.toLowerCase();
const ctx = { incident: inc, evidence, agents, clientOf };
const P = (o) => ({ action: 'block_ip', ip: '', user: '', agent: 'web01', duration_minutes: 1440, reason: 'r', risk: 'low', ...o });

(async () => {
  await at('response: external attacker IP in evidence is proposed', async () => {
    const [a] = await validatePlan([P({ ip: '203.0.113.66' })], ctx);
    assert.strictEqual(a.status, 'proposed'); assert.strictEqual(a.duration_s, 86400); assert.strictEqual(a.agent.id, '001');
  });
  await at('response: private IPs are never blocked', async () => {
    const [a] = await validatePlan([P({ ip: '10.0.0.99' })], { ...ctx, evidence: evidence + ' 10.0.0.99' });
    assert.strictEqual(a.status, 'blocked');
  });
  await at('response: an IP that is not in the evidence is blocked (injection / hallucination)', async () => {
    const [a] = await validatePlan([P({ ip: '1.1.1.1' })], ctx);
    assert.strictEqual(a.status, 'blocked'); assert.ok(/evidence/.test(a.detail));
  });
  await at('response: cross-client endpoint is refused', async () => {
    const [a] = await validatePlan([P({ action: 'isolate_host', agent: 'other-client-host', risk: 'high' })], ctx);
    assert.strictEqual(a.status, 'blocked'); assert.ok(/cross-client/.test(a.detail));
  });
  await at('response: same-client second host from the evidence is allowed', async () => {
    const [a] = await validatePlan([P({ action: 'collect_triage', agent: 'db01' })], ctx);
    assert.strictEqual(a.status, 'proposed');
  });
  await at('response: built-in accounts and Windows hosts are not disabled', async () => {
    const r = await validatePlan([P({ action: 'disable_account', user: 'root' }), P({ action: 'disable_account', user: 'jsmith', agent: 'win01' }), P({ action: 'disable_account', user: 'jsmith' })], { ...ctx, evidence: evidence + ' root' });
    assert.deepStrictEqual(r.map((x) => x.status), ['blocked', 'blocked', 'proposed']);
  });
  await at('response: duplicate proposals are collapsed, unknown actions blocked', async () => {
    const r = await validatePlan([P({ ip: '203.0.113.66' }), P({ ip: '203.0.113.66' }), P({ action: 'rm_rf' })], ctx);
    assert.strictEqual(r.length, 2); assert.strictEqual(r[1].status, 'blocked');
  });
  await at('auto: only the incident source IP, timed, on a confident true positive', async () => {
    const [ok] = await validatePlan([P({ ip: '203.0.113.66' })], ctx);
    assert.ok(autoEligible(ok, inc));
    const [perm] = await validatePlan([P({ ip: '203.0.113.66', duration_minutes: 0 })], ctx);
    assert.ok(!autoEligible(perm, inc));
    const [other] = await validatePlan([P({ ip: '8.8.4.4' })], ctx);
    assert.ok(!autoEligible(other, inc));
    assert.ok(!autoEligible(ok, { ...inc, verdict: { classification: 'suspicious', confidence: 0.95 } }));
    const [iso] = await validatePlan([P({ action: 'isolate_host', risk: 'low' })], ctx);
    assert.ok(!autoEligible(iso, inc));
    const [col] = await validatePlan([P({ action: 'collect_triage' })], ctx);
    assert.ok(autoEligible(col, inc));
  });
  await at('step: block_ip maps to a Workflows block on the incident endpoint', async () => {
    const [a] = await validatePlan([P({ ip: '203.0.113.66' })], ctx);
    const st = stepFor(a, DEFAULT_SETTINGS);
    assert.strictEqual(st.type, 'contain.block_ip'); assert.deepStrictEqual(st.params, { ip: '203.0.113.66', scope: 'agents', agents: '001', timeout_s: 86400 });
  });
  await at('run result: simulated / skipped / failed are reported as such', async () => {
    const a = { status: 'running' };
    assert.strictEqual(fromRun(a, { status: 'success', results: [{ status: 'simulated', summary: 'Would block' }] }).status, 'simulated');
    assert.strictEqual(fromRun(a, { status: 'success', results: [{ status: 'skipped', summary: 'protected' }] }).status, 'skipped');
    assert.strictEqual(fromRun(a, { status: 'failed', error: 'x', results: [] }).status, 'failed');
    assert.strictEqual(fromRun(a, { status: 'running' }).status, 'running');
  });
  await at('investigation: normalised, invalid values replaced', async () => {
    const r = toInvestigation({ attack_status: 'pwned', confidence: 3, mitre: ['T1110', 'x'], timeline: [{ ts: 't', host: 'h', event: 'e', significance: 'nope' }, { ts: 't' }], response_plan: [{ action: 'block_ip', risk: 'huge', duration_minutes: -5 }] });
    assert.strictEqual(r.report.attack_status, 'unknown'); assert.strictEqual(r.report.confidence, 1); assert.deepStrictEqual(r.report.mitre, ['T1110']);
    assert.strictEqual(r.report.timeline.length, 1); assert.strictEqual(r.report.timeline[0].significance, 'other');
    assert.strictEqual(r.plan[0].risk, 'high'); assert.strictEqual(r.plan[0].duration_minutes, 0);
  });
  console.log(`${n} passed`);
})().catch((e) => { console.error(e); process.exit(1); });
