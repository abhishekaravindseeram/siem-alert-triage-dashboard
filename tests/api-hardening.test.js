const test = require('node:test');
const assert = require('node:assert');
const jwt = require('jsonwebtoken');

let srv, base, token;
const uniq = () => Math.random().toString(36).slice(2, 10);

test.before(async () => {
  const store = require('../server/store');
  await store.init();
  const app = require('../server/index');
  srv = app.listen(0);
  base = `http://127.0.0.1:${srv.address().port}`;
  const r = await fetch(`${base}/api/auth/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'analyst@demo.local', password: 'demo1234' })
  });
  token = (await r.json()).token;
});
test.after(() => srv.close());

const req = (path, opts = {}) => fetch(`${base}${path}`, {
  ...opts,
  headers: { 'Content-Type': 'application/json', ...(opts.auth ? { Authorization: `Bearer ${token}` } : {}), ...(opts.headers || {}) }
});
const post = (path, body, opts = {}) => req(path, { method: 'POST', body: JSON.stringify(body), ...opts });

test('health shape: status, storage, engine, parseable time', async () => {
  const h = await (await req('/api/health')).json();
  assert.equal(h.status, 'ok'); assert.equal(h.storage, 'memory');
  assert.ok(h.engine); assert.ok(!Number.isNaN(Date.parse(h.time)));
});

test('login success issues analyst JWT with expiry', async () => {
  const r = await post('/api/auth/login', { email: 'analyst@demo.local', password: 'demo1234' });
  assert.equal(r.status, 200);
  const { token: t, email } = await r.json();
  assert.equal(email, 'analyst@demo.local');
  const payload = JSON.parse(Buffer.from(t.split('.')[1], 'base64url').toString());
  assert.equal(payload.role, 'analyst'); assert.ok(payload.exp > payload.iat);
});

test('login wrong password is 401 with no token', async () => {
  const r = await post('/api/auth/login', { email: 'analyst@demo.local', password: 'wrong' });
  assert.equal(r.status, 401); assert.equal((await r.json()).token, undefined);
});

test('login missing, non-string and NoSQL-injection credentials are 401', async () => {
  for (const body of [{}, { email: 'analyst@demo.local' }, { email: { $gt: '' }, password: { $gt: '' } },
                      { email: ['analyst@demo.local'], password: 'demo1234' }, { email: 'analyst@demo.local', password: 1234 }]) {
    assert.equal((await post('/api/auth/login', body)).status, 401, JSON.stringify(body));
  }
});

test('protected routes reject missing auth', async () => {
  assert.equal((await req('/api/alerts')).status, 401);
  assert.equal((await req('/api/stats')).status, 401);
  assert.equal((await post('/api/alerts', { title: 'x' })).status, 401);
  assert.equal((await post('/api/alerts/upload', [{ title: 'x' }])).status, 401);
  assert.equal((await post('/api/alerts/1/feedback', { analystDecision: 'escalate' })).status, 401);
});

test('malformed Authorization schemes are 401', async () => {
  for (const h of ['Bearer', 'Bearer ', 'Basic abc', 'bearer ' + token, 'Bearer not.a.token', token]) {
    const r = await req('/api/alerts', { headers: { Authorization: h } });
    assert.equal(r.status, 401, h.slice(0, 20));
  }
});

test('tampered token payload is 401', async () => {
  const [head, , sig] = token.split('.');
  const forged = Buffer.from(JSON.stringify({ email: 'attacker@evil.local', role: 'admin', exp: 9999999999 })).toString('base64url');
  const r = await req('/api/alerts', { headers: { Authorization: `Bearer ${head}.${forged}.${sig}` } });
  assert.equal(r.status, 401);
});

test('expired token is 401', async () => {
  const expired = jwt.sign({ email: 'analyst@demo.local', exp: Math.floor(Date.now() / 1000) - 60 }, 'dev-secret');
  assert.equal((await req('/api/alerts', { headers: { Authorization: `Bearer ${expired}` } })).status, 401);
});

test('wrong-secret and alg=none tokens are 401', async () => {
  const wrong = jwt.sign({ email: 'analyst@demo.local', role: 'analyst' }, 'attacker-secret');
  assert.equal((await req('/api/alerts', { headers: { Authorization: `Bearer ${wrong}` } })).status, 401);
  const none = `${Buffer.from('{"alg":"none","typ":"JWT"}').toString('base64url')}.${Buffer.from('{"email":"a@b.c","role":"admin"}').toString('base64url')}.`;
  assert.equal((await req('/api/alerts', { headers: { Authorization: `Bearer ${none}` } })).status, 401);
});

test('decide is public, escalates critical, rejects bad titles', async () => {
  const ok = await post('/api/decide', { title: 'Ransomware exfiltration', severity: 'critical' });
  assert.equal(ok.status, 200); assert.equal((await ok.json()).decision, 'escalate');
  for (const body of [{}, { title: '' }, { title: '   ' }, { title: 42 }, { title: { $gt: '' } }, []]) {
    assert.equal((await post('/api/decide', body)).status, 400, JSON.stringify(body));
  }
});

test('decide rejects invalid severity and non-string fields, accepts uppercase severity', async () => {
  assert.equal((await post('/api/decide', { title: 'x', severity: 'urgent' })).status, 400);
  assert.equal((await post('/api/decide', { title: 'x', severity: 5 })).status, 400);
  assert.equal((await post('/api/decide', { title: 'x', description: { a: 1 } })).status, 400);
  const r = await post('/api/decide', { title: 'benign known good false positive health check', severity: 'CRITICAL' });
  assert.equal(r.status, 200); assert.notEqual((await r.json()).decision, 'auto_close');
});

test('create + get roundtrip with defaults', async () => {
  const title = `Odd event ${uniq()}`;
  const r = await post('/api/alerts', { title }, { auth: true });
  assert.equal(r.status, 201);
  const created = await r.json();
  assert.equal(created.title, title); assert.equal(created.severity, 'medium');
  assert.equal(created.source, 'manual'); assert.equal(created.status, 'open');
  assert.equal(created.decision, 'human_review');
  const got = await (await req(`/api/alerts/${created._id}`, { auth: true })).json();
  assert.equal(got._id, created._id); assert.equal(got.title, title);
});

test('create validation: blank/long title, bad severity, numeric field create nothing', async () => {
  const marker = uniq();
  for (const body of [{ title: '  ' }, { title: 'x'.repeat(501) }, { title: `bad ${marker}`, severity: 'severe' },
                      { title: `bad ${marker}`, description: 7 }, { title: `bad ${marker}`, source: ['Splunk'] }]) {
    assert.equal((await post('/api/alerts', body, { auth: true })).status, 400, JSON.stringify(body).slice(0, 60));
  }
  const found = await (await req(`/api/alerts?q=${marker}`, { auth: true })).json();
  assert.equal(found.length, 0);
});

test('create cannot force id, decision, confidence, status or feedback', async () => {
  const r = await post('/api/alerts', {
    _id: '999999', title: `Malware reverse shell ${uniq()}`, severity: 'critical',
    decision: 'auto_close', confidence: 0.01, riskScore: 0, status: 'closed',
    feedback: { analystDecision: 'auto_close', by: 'attacker' }
  }, { auth: true });
  assert.equal(r.status, 201);
  const a = await r.json();
  assert.notEqual(a._id, '999999'); assert.equal(a.decision, 'escalate');
  assert.ok(a.confidence > 0.6); assert.equal(a.status, 'open'); assert.equal(a.feedback, undefined);
});

test('get unknown and injection-like ids is 404', async () => {
  for (const id of ['424242', '..%2F..%2Fetc%2Fpasswd', '%7B%22%24gt%22%3A%22%22%7D', '1%20OR%201%3D1']) {
    assert.equal((await req(`/api/alerts/${id}`, { auth: true })).status, 404, id);
  }
});

test('search q is case-insensitive and injection q matches nothing extra', async () => {
  const marker = `Zebra${uniq()}`;
  await post('/api/alerts', { title: `${marker} event` }, { auth: true });
  const found = await (await req(`/api/alerts?q=${marker.toLowerCase()}`, { auth: true })).json();
  assert.equal(found.length, 1); assert.ok(found[0].title.includes(marker));
  const inj = await (await req(`/api/alerts?q=${encodeURIComponent("' OR 1=1 --")}`, { auth: true })).json();
  assert.equal(inj.length, 0);
});

test('combined filters match exactly; invalid filter values are 400', async () => {
  const rows = await (await req('/api/alerts?decision=escalate&severity=high&source=Splunk', { auth: true })).json();
  assert.ok(rows.length >= 1);
  for (const a of rows) { assert.equal(a.decision, 'escalate'); assert.equal(a.severity, 'high'); assert.equal(a.source, 'Splunk'); }
  assert.equal((await req('/api/alerts?decision=close_it', { auth: true })).status, 400);
  assert.equal((await req('/api/alerts?severity=severe', { auth: true })).status, 400);
  assert.equal((await req('/api/alerts?q%5B%24gt%5D=', { auth: true })).status, 400);
});

test('upload JSON array creates decided alerts', async () => {
  const marker = uniq();
  const r = await post('/api/alerts/upload', [
    { title: `Phishing ${marker}`, severity: 'high', source: 'Splunk' },
    { title: `Routine backup ${marker}`, description: 'routine backup expected behaviour known good', severity: 'low' }
  ], { auth: true });
  assert.equal(r.status, 201);
  const body = await r.json();
  assert.equal(body.created, 2);
  assert.equal(body.alerts[0].decision, 'escalate');
  assert.equal(body.alerts[1].decision, 'auto_close');
});

test('upload JSON invalid batch is all-or-nothing', async () => {
  const marker = uniq();
  assert.equal((await post('/api/alerts/upload', [], { auth: true })).status, 400);
  assert.equal((await post('/api/alerts/upload', { nope: true }, { auth: true })).status, 400);
  const r = await post('/api/alerts/upload', [{ title: `Good ${marker}` }, { severity: 'low' }], { auth: true });
  assert.equal(r.status, 400);
  const found = await (await req(`/api/alerts?q=${marker}`, { auth: true })).json();
  assert.equal(found.length, 0, 'valid row of a rejected batch must not be created');
});

test('upload CSV handles quoted commas, escaped quotes and CRLF', async () => {
  const marker = uniq();
  const csv = 'title,type,severity,source,description\r\n' +
    `"Phishing, urgent ${marker}",phishing,high,Splunk,"user said ""clicked"" the link"\r\n` +
    `"Routine backup ${marker}",benign,low,Wazuh,"routine backup, expected behaviour, known good"\r\n`;
  const r = await post('/api/alerts/upload', { csv }, { auth: true });
  assert.equal(r.status, 201);
  const body = await r.json();
  assert.equal(body.created, 2);
  assert.ok(body.alerts[0].title.includes('Phishing, urgent'));
  assert.ok(body.alerts[0].description.includes('"clicked"'));
});

test('upload CSV rejects missing title header, header-only, bad quoting, column mismatch', async () => {
  const bad = [
    'name,severity\nfoo,low',
    'title,severity',
    'title,severity\n"unterminated,low',
    'title,severity,source\nonly-title,low',
    '',
    '   \n  '
  ];
  for (const csv of bad) {
    assert.equal((await post('/api/alerts/upload', { csv }, { auth: true })).status, 400, JSON.stringify(csv));
  }
  assert.equal((await post('/api/alerts/upload', { csv: 123 }, { auth: true })).status, 400);
});

test('feedback approving the model decision records approved + analyst', async () => {
  const created = await (await post('/api/alerts',
    { title: `Routine backup ${uniq()}`, description: 'routine backup expected behaviour known good', severity: 'low' },
    { auth: true })).json();
  assert.equal(created.decision, 'auto_close');
  const r = await post(`/api/alerts/${created._id}/feedback`, { analystDecision: 'auto_close', note: 'confirmed' }, { auth: true });
  assert.equal(r.status, 200);
  const a = await r.json();
  assert.equal(a.status, 'approved');
  assert.equal(a.feedback.analystDecision, 'auto_close');
  assert.equal(a.feedback.by, 'analyst@demo.local');
  assert.equal(a.feedback.note, 'confirmed');
});

test('feedback override records overridden; invalid feedback is rejected', async () => {
  const created = await (await post('/api/alerts',
    { title: `Malware ${uniq()}`, severity: 'critical' }, { auth: true })).json();
  assert.equal(created.decision, 'escalate');
  const r = await post(`/api/alerts/${created._id}/feedback`, { analystDecision: 'human_review' }, { auth: true });
  assert.equal((await r.json()).status, 'overridden');
  assert.equal((await post(`/api/alerts/${created._id}/feedback`, { analystDecision: 'close' }, { auth: true })).status, 400);
  assert.equal((await post(`/api/alerts/${created._id}/feedback`, { analystDecision: 'ESCALATE' }, { auth: true })).status, 400);
  assert.equal((await post(`/api/alerts/${created._id}/feedback`, { analystDecision: 'escalate', note: 5 }, { auth: true })).status, 400);
  assert.equal((await post('/api/alerts/424242/feedback', { analystDecision: 'escalate' }, { auth: true })).status, 404);
});

test('stats totals are internally consistent and grow with creates', async () => {
  const before = await (await req('/api/stats', { auth: true })).json();
  await post('/api/alerts', { title: `Stats probe ${uniq()}`, severity: 'low', source: 'StatsProbe' }, { auth: true });
  const after = await (await req('/api/stats', { auth: true })).json();
  assert.equal(after.total, before.total + 1);
  assert.equal(after.bySource.StatsProbe, (before.bySource.StatsProbe || 0) + 1);
  const sum = obj => Object.values(obj).reduce((a, b) => a + b, 0);
  assert.equal(sum(after.byDecision), after.total);
  assert.equal(sum(after.bySeverity), after.total);
  assert.equal(sum(after.byStatus), after.total);
});

test('malformed JSON is 400, unknown API route is 404, wrong content-type is 400', async () => {
  const malformed = await fetch(`${base}/api/decide`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"title": '
  });
  assert.equal(malformed.status, 400);
  const unknown = await req('/api/definitely-not-a-route', { auth: true });
  assert.equal(unknown.status, 404); assert.ok((await unknown.json()).error);
  const wrongType = await fetch(`${base}/api/decide`, {
    method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: JSON.stringify({ title: 'malware' })
  });
  assert.equal(wrongType.status, 400);
});
