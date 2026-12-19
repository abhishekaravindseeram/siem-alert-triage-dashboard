// Node -> Python model service, with rule-engine fallback.
// MODEL_SERVICE_URL unset/down/slow/invalid => decide() rules, never crash.
const { decide, playbookFor } = require('./decisionEngine');
const DECISIONS = ['escalate', 'auto_close', 'human_review'];

async function decideWithModel(alert, opts = {}) {
  const url = opts.url ?? process.env.MODEL_SERVICE_URL;
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  if (!url || typeof fetchImpl !== 'function') return { ...decide(alert), engine: 'keyword-rules-prototype' };
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), opts.timeoutMs || 3000);
    let res;
    try {
      res = await fetchImpl(`${url.replace(/\/$/, '')}/predict`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify(alert || {}), signal: ctrl.signal,
      });
    } finally { clearTimeout(timer); }
    if (!res.ok) throw new Error(`model service ${res.status}`);
    const m = await res.json();
    if (!DECISIONS.includes(m.decision) || typeof m.confidence !== 'number')
      throw new Error('invalid model response');
    let { decision, confidence } = m;
    const reasons = [`185M model v1 probabilities: ${JSON.stringify(m.probabilities || {})}`];
    if (m.routed_to_human_review) reasons.push('low confidence (tau=0.4): human review');
    const sev = String(alert?.severity || '').trim().toLowerCase();
    if (decision === 'auto_close' && (sev === 'high' || sev === 'critical')) {
      decision = 'human_review'; reasons.push('safety: high/critical never auto-close');
    }
    const risk = decision === 'escalate' ? Math.round(confidence * 100)
      : decision === 'human_review' ? 50 : Math.round((1 - confidence) * 40);
    return { decision, confidence, riskScore: risk, reasons,
             playbook: playbookFor(alert?.type, alert?.title),
             probabilities: m.probabilities || null, engine: m.engine || 'siem-185m-v1' };
  } catch (e) {
    return { ...decide(alert), engine: 'keyword-rules-prototype',
             reasons: [...decide(alert).reasons, `model service unavailable, rule fallback (${e.message})`] };
  }
}
module.exports = { decideWithModel };
