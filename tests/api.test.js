const test=require('node:test');const assert=require('node:assert');
test('health + decide endpoints',async()=>{process.env.PORT='0';const store=require('../server/store');await store.init();
 const app=require('../server/index');const srv=app.listen(0);const base=`http://127.0.0.1:${srv.address().port}`;
 try{const h=await (await fetch(`${base}/api/health`)).json();assert.equal(h.status,'ok');
 const d=await (await fetch(`${base}/api/decide`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({title:'Phishing malware',severity:'high'})})).json();
 assert.equal(d.decision,'escalate');}finally{srv.close();}});
