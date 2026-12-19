const test = require('node:test');
const assert = require('node:assert');
const { decideWithModel } = require('../server/services/modelClient');
const okFetch = body => async () => ({ ok: true, json: async () => body });

test('no model url -> rule fallback', async () => {
  const d = await decideWithModel({ title: 'Malware reverse shell', severity: 'critical' }, { url: '' });
  assert.equal(d.decision, 'escalate'); assert.equal(d.engine, 'keyword-rules-prototype');
});
test('model decision used when service up', async () => {
  const d = await decideWithModel({ title: 'x', severity: 'low' },
    { url: 'http://m:8000', fetchImpl: okFetch({ decision: 'escalate', confidence: 0.91, probabilities: { escalate: 0.91 }, engine: 'siem-185m-v1' }) });
  assert.equal(d.decision, 'escalate'); assert.equal(d.engine, 'siem-185m-v1'); assert.ok(d.playbook.length);
});
test('model auto_close blocked on critical', async () => {
  const d = await decideWithModel({ title: 'health check', severity: 'critical' },
    { url: 'http://m', fetchImpl: okFetch({ decision: 'auto_close', confidence: 0.95, probabilities: {} }) });
  assert.equal(d.decision, 'human_review');
});
test('service down -> rule fallback, no crash', async () => {
  const d = await decideWithModel({ title: 'Routine backup known good', severity: 'low' },
    { url: 'http://m', fetchImpl: async () => { throw new Error('down'); } });
  assert.ok(['auto_close', 'human_review'].includes(d.decision));
  assert.match(d.reasons.join(' '), /rule fallback/);
});
test('invalid model response -> fallback', async () => {
  const d = await decideWithModel({ title: 'Malware', severity: 'high' },
    { url: 'http://m', fetchImpl: okFetch({ decision: 'delete_everything', confidence: 1 }) });
  assert.equal(d.engine, 'keyword-rules-prototype');
});
