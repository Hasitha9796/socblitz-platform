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
console.log(`${n} passed`);
