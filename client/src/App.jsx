import React,{useEffect,useState} from 'react';
const api=async(path,opts={},token)=>{const r=await fetch(path,{headers:{'Content-Type':'application/json',...(token?{Authorization:`Bearer ${token}`}:{})},...opts});const d=await r.json();if(!r.ok)throw new Error(d.error||'request failed');return d;};
const badge=d=>({escalate:'#c0392b',auto_close:'#1e8449',human_review:'#b7950b'}[d]||'#555');
function Bars({title,data}){const max=Math.max(1,...Object.values(data||{}));return <div className="card"><h3>{title}</h3>{Object.entries(data||{}).map(([k,v])=><div key={k} className="bar-row"><span>{k}</span><div className="bar"><div style={{width:`${v/max*100}%`}}/></div><b>{v}</b></div>)}</div>;}
export default function App(){
 const [token,setToken]=useState(localStorage.getItem('token')||'');const [email,setEmail]=useState('analyst@demo.local');const [password,setPassword]=useState('demo1234');
 const [alerts,setAlerts]=useState([]);const [stats,setStats]=useState(null);const [sel,setSel]=useState(null);const [q,setQ]=useState('');const [decision,setDecision]=useState('');const [err,setErr]=useState('');
 const [form,setForm]=useState({title:'',type:'phishing',severity:'high',source:'Splunk',description:''});const [csv,setCsv]=useState('title,type,severity,source,description\nPhishing credential link,phishing,high,Splunk,phishing clicked');
 const load=async()=>{if(!token)return;const p=new URLSearchParams();if(q)p.set('q',q);if(decision)p.set('decision',decision);
   setAlerts(await api(`/api/alerts?${p}`,{},token));setStats(await api('/api/stats',{},token));};
 useEffect(()=>{load().catch(e=>setErr(e.message));},[token,q,decision]);
 const login=async e=>{e.preventDefault();try{const d=await api('/api/auth/login',{method:'POST',body:JSON.stringify({email,password})});localStorage.setItem('token',d.token);setToken(d.token);}catch(e){setErr(e.message);}};
 if(!token)return <main className="login"><h1>SIEM Alert Triage</h1><p>Decision support for SOC analysts. Human approves every action.</p>{err&&<p className="err">{err}</p>}
  <form onSubmit={login}><input value={email} onChange={e=>setEmail(e.target.value)}/><input type="password" value={password} onChange={e=>setPassword(e.target.value)}/><button>Login (demo)</button></form></main>;
 return <main>
  <header><div><h1>SIEM Alert Triage</h1><p className="sub"><span className="live"><span className="dot"/>SOC decision support</span> · 185M model v1 · calibrated 76.92% · human approves every action</p></div><button onClick={()=>{localStorage.removeItem('token');setToken('');}}>Logout</button></header>
  <p className="note">Model + rule fallback: low confidence always goes to human review. High/critical never auto-close.</p>{err&&<p className="err">{err}</p>}
  {stats&&<section className="kpis">{[['Alerts',alerts.length],['Escalate',stats.byDecision?.escalate||0],['Human review',stats.byDecision?.human_review||0],['Auto-close',stats.byDecision?.auto_close||0]].map(([k,v])=><div key={k} className="card kpi"><span>{k}</span><b>{v}</b></div>)}</section>}
  {stats&&<section className="grid"><Bars title="By decision" data={stats.byDecision}/><Bars title="By severity" data={stats.bySeverity}/><Bars title="By source" data={stats.bySource}/></section>}
  <section className="toolbar"><input placeholder="Search alerts" value={q} onChange={e=>setQ(e.target.value)}/>
   <select value={decision} onChange={e=>setDecision(e.target.value)}><option value="">All decisions</option><option>escalate</option><option>auto_close</option><option>human_review</option></select></section>
  <section className="layout"><div>{alerts.map((a,i)=><article key={a._id} style={{animationDelay:`${i*60}ms`}} className={'card alert'+(sel?._id===a._id?' sel':'')} onClick={()=>setSel(a)}>
    <b>{a.title}</b><span className="badge" style={{background:badge(a.decision)}}>{a.decision}</span>
    <p>{a.severity} · {a.source} · risk {a.riskScore} · confidence {Math.round(a.confidence*100)}% · {a.status}</p></article>)}</div>
   <div>{sel&&<article className="card detail"><h2>{sel.title}</h2><p>{sel.description}</p><p style={{display:'flex',gap:14,alignItems:'center'}}><span className="ring" style={{'--p':Math.round(sel.confidence*100)}}><i>{Math.round(sel.confidence*100)}%</i></span><span><b>Decision:</b> {sel.decision}<br/><span className="meta">confidence · risk {sel.riskScore}</span></span></p>
    <h3>Why</h3><ul>{sel.reasons?.map(r=><li key={r}>{r}</li>)}</ul><h3>Playbook</h3><ol>{sel.playbook?.map(r=><li key={r}>{r}</li>)}</ol>
    {['escalate','auto_close','human_review'].map(d=><button key={d} onClick={async()=>{setSel(await api(`/api/alerts/${sel._id}/feedback`,{method:'POST',body:JSON.stringify({analystDecision:d})},token));load();}}>{d===sel.decision?'Approve: ':'Override: '}{d}</button>)}
    {sel.feedback&&<p>Feedback: {sel.feedback.analystDecision} by {sel.feedback.by}</p>}</article>}
    <article className="card"><h3>Create alert</h3>{['title','type','source','description'].map(f=><input key={f} placeholder={f} value={form[f]} onChange={e=>setForm({...form,[f]:e.target.value})}/>)}
     <select value={form.severity} onChange={e=>setForm({...form,severity:e.target.value})}><option>low</option><option>medium</option><option>high</option><option>critical</option></select>
     <button onClick={async()=>{await api('/api/alerts',{method:'POST',body:JSON.stringify(form)},token);load();}}>Create + decide</button>
     <h3>Upload CSV</h3><textarea rows="4" value={csv} onChange={e=>setCsv(e.target.value)}/>
     <button onClick={async()=>{await api('/api/alerts/upload',{method:'POST',body:JSON.stringify({csv})},token);load();}}>Upload CSV</button></article>
   </div></section></main>;
}
