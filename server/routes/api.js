const express = require('express');
const jwt = require('jsonwebtoken');
const store = require('../store');
const { decide } = require('../services/decisionEngine');
const { decideWithModel } = require('../services/modelClient');

const router = express.Router();
const DEMO_EMAIL = process.env.DEMO_EMAIL || 'analyst@demo.local';
const DEMO_PASSWORD = process.env.DEMO_PASSWORD || 'demo1234';
const SEVERITIES = ['low', 'medium', 'high', 'critical'];
const DECISIONS = ['escalate', 'auto_close', 'human_review'];
const STRING_FIELDS = ['type', 'source', 'description', 'asset', 'user'];

function auth(req, res, next) {
  const h = req.headers.authorization || '';
  if (!h.startsWith('Bearer ') || !h.slice(7).trim()) return res.status(401).json({ error: 'login required' });
  try { req.user = jwt.verify(h.slice(7).trim(), process.env.JWT_SECRET || 'dev-secret'); next(); }
  catch { res.status(401).json({ error: 'invalid token' }); }
}

// Returns an error string, or null when the alert payload is usable.
function validateAlert(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return 'alert object is required';
  if (typeof body.title !== 'string' || !body.title.trim()) return 'title is required';
  if (body.title.length > 500) return 'title too long (max 500)';
  for (const f of STRING_FIELDS) if (body[f] !== undefined && typeof body[f] !== 'string') return `${f} must be a string`;
  if (body.severity !== undefined &&
      (typeof body.severity !== 'string' || !SEVERITIES.includes(body.severity.trim().toLowerCase())))
    return `severity must be ${SEVERITIES.join('|')}`;
  return null;
}

// Minimal RFC4180-style CSV parser: quoted fields, escaped quotes, CRLF.
function parseCsv(text) {
  const rows = []; let row = [], field = '', quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') { field += '"'; i++; }
      else if (c === '"') quoted = false;
      else field += c;
    } else if (c === '"') quoted = true;
    else if (c === ',') { row.push(field); field = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(field); field = ''; rows.push(row); row = [];
    } else field += c;
  }
  if (quoted) return null; // unterminated quote
  if (field !== '' || row.length) { row.push(field); rows.push(row); }
  return rows.filter(r => r.some(v => v.trim() !== ''));
}

router.get('/health', (req, res) => res.json({ status: 'ok', storage: store.getMode(), engine: process.env.MODEL_SERVICE_URL ? 'siem-185m-v1 (rule fallback)' : 'keyword-rules-prototype', time: new Date().toISOString() }));

router.post('/auth/login', (req, res) => {
  const { email, password } = req.body || {};
  if (typeof email !== 'string' || typeof password !== 'string' || email !== DEMO_EMAIL || password !== DEMO_PASSWORD)
    return res.status(401).json({ error: 'invalid credentials (demo: analyst@demo.local / demo1234)' });
  res.json({ token: jwt.sign({ email, role: 'analyst' }, process.env.JWT_SECRET || 'dev-secret', { expiresIn: '8h' }), email });
});

router.post('/decide', async (req, res) => {
  const err = validateAlert(req.body);
  if (err) return res.status(400).json({ error: err });
  res.json(await decideWithModel(req.body)); // model service, rule fallback
});

router.get('/alerts', auth, async (req, res) => {
  const { q, decision, severity, source } = req.query;
  for (const [k, v] of Object.entries({ q, decision, severity, source }))
    if (v !== undefined && typeof v !== 'string') return res.status(400).json({ error: `${k} must be a string` });
  if (decision && !DECISIONS.includes(decision)) return res.status(400).json({ error: `decision must be ${DECISIONS.join('|')}` });
  if (severity && !SEVERITIES.includes(severity.toLowerCase())) return res.status(400).json({ error: `severity must be ${SEVERITIES.join('|')}` });
  let alerts = await store.list();
  if (q) alerts = alerts.filter(a => JSON.stringify(a).toLowerCase().includes(q.toLowerCase()));
  if (decision) alerts = alerts.filter(a => a.decision === decision);
  if (severity) alerts = alerts.filter(a => a.severity === severity.toLowerCase());
  if (source) alerts = alerts.filter(a => a.source === source);
  res.json(alerts);
});

router.get('/alerts/:id', auth, async (req, res) => {
  const a = await store.get(req.params.id);
  a ? res.json(a) : res.status(404).json({ error: 'alert not found' });
});

router.post('/alerts', auth, async (req, res) => {
  const err = validateAlert(req.body);
  if (err) return res.status(400).json({ error: err });
  res.status(201).json(await store.create(req.body));
});

router.post('/alerts/upload', auth, async (req, res) => { // JSON array or {csv:"title,type,severity,source,description"}
  let rows = Array.isArray(req.body) ? req.body : null;
  if (req.body && typeof req.body.csv === 'string') {
    const parsed = parseCsv(req.body.csv);
    if (!parsed || parsed.length < 2) return res.status(400).json({ error: 'csv needs a header row and at least one data row' });
    const cols = parsed[0].map(s => s.trim());
    if (!cols.includes('title')) return res.status(400).json({ error: 'csv header must include title' });
    if (parsed.slice(1).some(r => r.length !== cols.length)) return res.status(400).json({ error: 'csv row column count does not match header' });
    rows = parsed.slice(1).map(r => Object.fromEntries(cols.map((c, i) => [c, r[i].trim()])));
  }
  if (!rows || !rows.length) return res.status(400).json({ error: 'provide JSON array or {csv}' });
  if (rows.length > 1000) return res.status(400).json({ error: 'max 1000 alerts per upload' });
  // All-or-nothing: one bad row rejects the batch, nothing half-imported.
  for (let i = 0; i < rows.length; i++) {
    const err = validateAlert(rows[i]);
    if (err) return res.status(400).json({ error: `row ${i + 1}: ${err}` });
  }
  const created = [];
  for (const r of rows) created.push(await store.create(r));
  res.status(201).json({ created: created.length, alerts: created });
});

router.post('/alerts/:id/feedback', auth, async (req, res) => {
  const { analystDecision, note } = req.body || {};
  if (!DECISIONS.includes(analystDecision)) return res.status(400).json({ error: 'analystDecision must be escalate|auto_close|human_review' });
  if (note !== undefined && typeof note !== 'string') return res.status(400).json({ error: 'note must be a string' });
  const existing = await store.get(req.params.id);
  if (!existing) return res.status(404).json({ error: 'alert not found' });
  const status = analystDecision === existing.decision ? 'approved' : 'overridden';
  res.json(await store.update(req.params.id, { status, feedback: { analystDecision, note: note || '', by: req.user.email, at: new Date() } }));
});

router.get('/stats', auth, async (req, res) => {
  const alerts = await store.list();
  const count = k => alerts.reduce((m, a) => (m[a[k]] = (m[a[k]] || 0) + 1, m), {});
  res.json({ total: alerts.length, byDecision: count('decision'), bySeverity: count('severity'), bySource: count('source'), byStatus: count('status') });
});

router.use((req, res) => res.status(404).json({ error: 'not found' }));
module.exports = router;
