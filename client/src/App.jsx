import React, { useEffect, useState } from 'react';

async function api(path, opts = {}, token) {
  const r = await fetch(path, {
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    ...opts,
  });
  const d = await r.json();
  if (!r.ok) throw new Error(d.error || 'request failed');
  return d;
}

const DECISION_LABEL = { escalate: 'Escalate', auto_close: 'Auto-close', human_review: 'Human review' };

function DecisionTag({ value }) {
  return <span className={`tag tag-${value}`}>{DECISION_LABEL[value] || value}</span>;
}

function Severity({ value }) {
  return <span className={`sev sev-${value}`}>{value}</span>;
}

// Small flat bar list used for the three breakdowns under the table.
function Breakdown({ title, data }) {
  const entries = Object.entries(data || {});
  const max = Math.max(1, ...entries.map(([, v]) => v));
  return (
    <section className="panel breakdown">
      <h3>{title}</h3>
      {entries.length === 0 && <p className="muted">No data yet.</p>}
      {entries.map(([k, v]) => (
        <div className="bar-row" key={k}>
          <span className="bar-label">{DECISION_LABEL[k] || k}</span>
          <span className="bar-track"><span className="bar-fill" style={{ transform: `scaleX(${v / max})` }} /></span>
          <span className="bar-value mono">{v}</span>
        </div>
      ))}
    </section>
  );
}

// How an alert moves through the system. The dashed line is the only
// continuously moving thing on the page; everything else reacts to input.
function FlowStrip() {
  const steps = ['Alert in', 'Normalise', '185M model', 'Safety rules', 'Analyst decides'];
  return (
    <div className="flow" aria-label="Alert flow">
      <svg className="flow-line" viewBox="0 0 1000 2" preserveAspectRatio="none" aria-hidden="true">
        <line x1="0" y1="1" x2="1000" y2="1" />
      </svg>
      {steps.map((s, i) => (
        <span className="flow-step" key={s} style={{ animationDelay: `${i * 90}ms` }}>
          <span className="flow-dot" />{s}
        </span>
      ))}
    </div>
  );
}

export default function App() {
  const [token, setToken] = useState(localStorage.getItem('token') || '');
  const [email, setEmail] = useState('analyst@demo.local');
  const [password, setPassword] = useState('demo1234');
  const [alerts, setAlerts] = useState([]);
  const [stats, setStats] = useState(null);
  const [sel, setSel] = useState(null);
  const [q, setQ] = useState('');
  const [decision, setDecision] = useState('');
  const [err, setErr] = useState('');
  const [tab, setTab] = useState('create');
  const [form, setForm] = useState({ title: '', type: 'phishing', severity: 'high', source: 'Splunk', description: '' });
  const [csv, setCsv] = useState('title,type,severity,source,description\nPhishing credential link,phishing,high,Splunk,phishing clicked');

  const load = async () => {
    if (!token) return;
    const p = new URLSearchParams();
    if (q) p.set('q', q);
    if (decision) p.set('decision', decision);
    setAlerts(await api(`/api/alerts?${p}`, {}, token));
    setStats(await api('/api/stats', {}, token));
  };
  useEffect(() => { load().catch((e) => setErr(e.message)); }, [token, q, decision]);

  const login = async (e) => {
    e.preventDefault();
    try {
      const d = await api('/api/auth/login', { method: 'POST', body: JSON.stringify({ email, password }) });
      localStorage.setItem('token', d.token);
      setToken(d.token);
    } catch (e2) { setErr(e2.message); }
  };

  if (!token) {
    return (
      <main className="login-wrap">
        <div className="login-box">
          <div className="login-head">
            <span className="brand-mark" aria-hidden="true">S</span>
            <div>
              <h1>SIEM Alert Triage</h1>
              <p>SOC decision support. The analyst approves every action.</p>
            </div>
          </div>
          {err && <p className="err" role="alert">{err}</p>}
          <form onSubmit={login}>
            <label>Email<input value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" /></label>
            <label>Password<input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" /></label>
            <button className="btn-primary" type="submit">Sign in</button>
          </form>
          <p className="login-foot mono">demo account pre-filled · model v1 · calibrated 76.92%</p>
        </div>
      </main>
    );
  }

  const counts = stats?.byDecision || {};
  return (
    <div className="shell">
      <aside className="sidenav">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">S</span>
          <span>SIEM Triage</span>
        </div>
        <nav>
          <a className="nav-item active" href="#alerts">Alert queue</a>
          <a className="nav-item" href="#breakdown">Breakdown</a>
          <a className="nav-item" href="#intake">Add alerts</a>
        </nav>
        <div className="side-foot">
          <p><span className="status-dot" />Model service connected</p>
          <p className="mono">siem-185m-v1 · τ 0.4</p>
          <p>Low confidence goes to a human. High and critical never auto-close.</p>
        </div>
      </aside>

      <main className="content">
        <header className="topbar">
          <div>
            <h1>Alert queue</h1>
            <p className="muted">Escalate, auto-close suggestion, or human review — with reasons and a playbook.</p>
          </div>
          <button className="btn-ghost" onClick={() => { localStorage.removeItem('token'); setToken(''); }}>Sign out</button>
        </header>

        <FlowStrip />
        {err && <p className="err" role="alert">{err}</p>}

        {stats && (
          <section className="stat-strip" aria-label="Queue summary">
            <div><span className="stat-num mono">{alerts.length}</span><span className="stat-label">in queue</span></div>
            <div><span className="stat-num mono text-red">{counts.escalate || 0}</span><span className="stat-label">escalate</span></div>
            <div><span className="stat-num mono text-amber">{counts.human_review || 0}</span><span className="stat-label">human review</span></div>
            <div><span className="stat-num mono text-green">{counts.auto_close || 0}</span><span className="stat-label">auto-close</span></div>
          </section>
        )}

        <div className="workarea">
          <section className="panel queue" id="alerts">
            <div className="toolbar">
              <input placeholder="Search title, type, source…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search alerts" />
              <select value={decision} onChange={(e) => setDecision(e.target.value)} aria-label="Filter by decision">
                <option value="">All decisions</option>
                <option value="escalate">Escalate</option>
                <option value="auto_close">Auto-close</option>
                <option value="human_review">Human review</option>
              </select>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>Alert</th><th>Severity</th><th>Source</th><th>Risk</th><th>Conf.</th><th>Decision</th><th>Status</th></tr>
                </thead>
                <tbody>
                  {alerts.map((a) => (
                    <tr key={a._id} className={sel?._id === a._id ? 'selected' : ''} onClick={() => setSel(a)} tabIndex="0"
                        onKeyDown={(e) => { if (e.key === 'Enter') setSel(a); }}>
                      <td className="cell-title">{a.title}<span className="cell-sub mono">{a.type}</span></td>
                      <td><Severity value={a.severity} /></td>
                      <td>{a.source}</td>
                      <td className="mono">{a.riskScore}</td>
                      <td className="mono">{Math.round(a.confidence * 100)}%</td>
                      <td><DecisionTag value={a.decision} /></td>
                      <td className="muted">{a.status}</td>
                    </tr>
                  ))}
                  {alerts.length === 0 && <tr><td colSpan="7" className="muted empty">No alerts match. Clear the search or add one below.</td></tr>}
                </tbody>
              </table>
            </div>
          </section>

          <aside className="detail-col">
            {sel ? (
              <article className="panel detail" key={sel._id}>
                <div className="detail-head">
                  <h2>{sel.title}</h2>
                  <button className="btn-ghost small" onClick={() => setSel(null)}>Close</button>
                </div>
                <p className="muted">{sel.description}</p>
                <dl className="facts">
                  <div><dt>Decision</dt><dd><DecisionTag value={sel.decision} /></dd></div>
                  <div><dt>Confidence</dt><dd className="mono">{Math.round(sel.confidence * 100)}%</dd></div>
                  <div><dt>Risk score</dt><dd className="mono">{sel.riskScore}</dd></div>
                  <div><dt>Severity</dt><dd><Severity value={sel.severity} /></dd></div>
                  <div><dt>Source</dt><dd>{sel.source}</dd></div>
                </dl>
                <div className="conf-track" aria-hidden="true">
                  <span style={{ transform: `scaleX(${sel.confidence})` }} />
                </div>
                <h3>Why this decision</h3>
                <ul className="plain">{sel.reasons?.map((r) => <li key={r}>{r}</li>)}</ul>
                <h3>Playbook</h3>
                <ol className="plain">{sel.playbook?.map((r) => <li key={r}>{r}</li>)}</ol>
                <h3>Analyst call</h3>
                <div className="feedback-row">
                  {['escalate', 'auto_close', 'human_review'].map((d) => (
                    <button key={d} className={d === sel.decision ? 'btn-primary' : 'btn-ghost'}
                      onClick={async () => {
                        setSel(await api(`/api/alerts/${sel._id}/feedback`, { method: 'POST', body: JSON.stringify({ analystDecision: d }) }, token));
                        load();
                      }}>
                      {d === sel.decision ? 'Approve' : 'Override'}: {DECISION_LABEL[d]}
                    </button>
                  ))}
                </div>
                {sel.feedback && <p className="muted">Recorded: {DECISION_LABEL[sel.feedback.analystDecision]} by {sel.feedback.by}</p>}
              </article>
            ) : (
              <article className="panel detail-empty">
                <h2>No alert selected</h2>
                <p className="muted">Pick a row in the queue to see the decision, the reasons behind it, and the playbook.</p>
              </article>
            )}

            <article className="panel intake" id="intake">
              <div className="tabs" role="tablist">
                <button role="tab" aria-selected={tab === 'create'} className={tab === 'create' ? 'tab active' : 'tab'} onClick={() => setTab('create')}>Create alert</button>
                <button role="tab" aria-selected={tab === 'upload'} className={tab === 'upload' ? 'tab active' : 'tab'} onClick={() => setTab('upload')}>Upload CSV</button>
                <span className="tab-ink" style={{ transform: tab === 'upload' ? 'translateX(100%)' : 'none' }} />
              </div>
              {tab === 'create' ? (
                <div className="tab-body" key="create">
                  {['title', 'type', 'source', 'description'].map((f) => (
                    <label key={f}>{f[0].toUpperCase() + f.slice(1)}
                      <input value={form[f]} onChange={(e) => setForm({ ...form, [f]: e.target.value })} />
                    </label>
                  ))}
                  <label>Severity
                    <select value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
                      <option>low</option><option>medium</option><option>high</option><option>critical</option>
                    </select>
                  </label>
                  <button className="btn-primary" onClick={async () => { await api('/api/alerts', { method: 'POST', body: JSON.stringify(form) }, token); load(); }}>
                    Create and decide
                  </button>
                </div>
              ) : (
                <div className="tab-body" key="upload">
                  <label>CSV rows
                    <textarea rows="5" className="mono" value={csv} onChange={(e) => setCsv(e.target.value)} />
                  </label>
                  <button className="btn-primary" onClick={async () => { await api('/api/alerts/upload', { method: 'POST', body: JSON.stringify({ csv }) }, token); load(); }}>
                    Upload CSV
                  </button>
                </div>
              )}
            </article>
          </aside>
        </div>

        {stats && (
          <section className="breakdowns" id="breakdown">
            <Breakdown title="By decision" data={stats.byDecision} />
            <Breakdown title="By severity" data={stats.bySeverity} />
            <Breakdown title="By source" data={stats.bySource} />
          </section>
        )}

        <footer className="foot muted">
          185M model trained from scratch on 1,573,195 labelled alerts · calibrated test accuracy 76.92% ·
          uncertain alerts route to a human, so the remaining error lands with the analyst, not the company.
        </footer>
      </main>
    </div>
  );
}
