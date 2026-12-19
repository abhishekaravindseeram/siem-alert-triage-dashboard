const test=require('node:test');const assert=require('node:assert');const {decide}=require('../server/services/decisionEngine');
test('critical malware escalates',()=>{const d=decide({title:'Malware reverse shell',type:'malware',severity:'critical',description:'malware credential dumping'});assert.equal(d.decision,'escalate');assert.ok(d.confidence>0.6);assert.ok(d.playbook.length>=3);});
test('benign routine auto-closes only when confident',()=>{const d=decide({title:'Routine backup',type:'benign',severity:'low',description:'routine backup expected behaviour known good'});assert.equal(d.decision,'auto_close');});
test('unknown signal goes to human review',()=>{assert.equal(decide({title:'Unusual login',severity:'medium'}).decision,'human_review');});
test('high severity never auto-closes',()=>{const d=decide({title:'Health check',type:'benign',severity:'critical',description:'health check known good false positive'});assert.notEqual(d.decision,'auto_close');});

const { playbookFor } = require('../server/services/decisionEngine');
const STRONG_BENIGN = 'benign expected behaviour known good false positive health check routine backup software update scheduled task';

test('null/undefined/array/string/number inputs never crash, go to human review', () => {
  for (const bad of [null, undefined, [], 'malware', 42, true]) {
    const d = decide(bad);
    assert.equal(d.decision, 'human_review'); assert.equal(d.confidence, 0.40); assert.equal(d.riskScore, 0);
  }
});

test('non-string fields are ignored, not crashed on', () => {
  const d = decide({ title: 123, type: 456, description: { x: 1 }, source: ['Splunk'], severity: 9 });
  assert.equal(d.decision, 'human_review'); assert.ok(d.playbook.length >= 3);
});

test('substring traps do not count: malwarebytes and abc2def are not signals', () => {
  assert.equal(decide({ title: 'Malwarebytes update finished', severity: 'low' }).decision, 'human_review');
  assert.equal(decide({ title: 'host abc2def checked in', severity: 'low' }).decision, 'human_review');
});

test('keywords beside punctuation and standalone c2 still count', () => {
  assert.equal(decide({ title: 'Alert: malware, host isolated', severity: 'low' }).decision, 'escalate');
  assert.equal(decide({ title: 'beaconing to c2 server', severity: 'low' }).decision, 'escalate');
});

test('repeated keyword is counted once, not per occurrence', () => {
  const d = decide({ title: 'malware malware malware malware', description: 'benign expected behaviour', severity: 'low' });
  assert.equal(d.decision, 'human_review'); // 4 vs 8 = mixed, repetition must not force escalate
  assert.equal(d.reasons.filter(r => r === 'risk keyword: malware').length, 1);
});

test('boundary pEsc exactly 0.65 escalates at confidence 0.55', () => {
  const d = decide({ title: 'ransomware malware phishing', description: 'benign software update', severity: 'medium' });
  assert.equal(d.decision, 'escalate'); assert.equal(d.confidence, 0.55);
});

test('just below 0.65 boundary is mixed-signal human review', () => {
  const d = decide({ title: 'ransomware malware phishing', description: 'benign software update', severity: 'low' });
  assert.equal(d.decision, 'human_review'); assert.equal(d.confidence, 0.50);
  assert.ok(d.reasons.some(r => r.includes('mixed signals')));
});

test('boundary pEsc exactly 0.30 cannot auto-close: confidence 0.55 is below safety floor', () => {
  const d = decide({ title: 'phishing', description: 'benign software update', severity: 'low' });
  assert.equal(d.decision, 'human_review'); assert.equal(d.confidence, 0.55);
  assert.ok(d.reasons.some(r => r.includes('safety: auto-close blocked')));
});

test('boundary confidence exactly 0.70 may auto-close', () => {
  const d = decide({ title: 'phishing', description: 'benign expected behaviour software update scheduled task', severity: 'low' });
  assert.equal(d.confidence, 0.70); assert.equal(d.decision, 'auto_close');
});

test('confidence 0.68 just below floor is blocked to human review', () => {
  const d = decide({ title: 'phishing', description: 'benign expected behaviour known good', severity: 'low' });
  assert.equal(d.confidence, 0.68); assert.equal(d.decision, 'human_review');
});

test('critical severity never auto-closes even with overwhelming benign signal', () => {
  const d = decide({ title: 'benign', description: STRONG_BENIGN, severity: 'critical' });
  assert.equal(d.decision, 'human_review'); assert.ok(d.confidence >= 0.70);
  assert.ok(d.reasons.some(r => r.includes('safety: auto-close blocked')));
});

test('high severity never auto-closes even with overwhelming benign signal', () => {
  const d = decide({ title: 'benign', description: STRONG_BENIGN, severity: 'high' });
  assert.equal(d.decision, 'human_review'); assert.ok(d.confidence >= 0.70);
});

test('medium severity strong benign may auto-close', () => {
  const d = decide({ title: 'benign', description: STRONG_BENIGN, severity: 'medium' });
  assert.equal(d.decision, 'auto_close'); assert.ok(d.confidence >= 0.70);
});

test('unknown critical alert: human review, risk from severity only', () => {
  const d = decide({ title: 'something odd happened', severity: 'critical' });
  assert.equal(d.decision, 'human_review'); assert.equal(d.confidence, 0.40); assert.equal(d.riskScore, 32);
});

test('unknown low alert: human review, zero risk', () => {
  const d = decide({ title: 'something odd happened', severity: 'low' });
  assert.equal(d.decision, 'human_review'); assert.equal(d.riskScore, 0);
});

test('severity is case/whitespace-insensitive', () => {
  const d = decide({ title: 'benign', description: STRONG_BENIGN, severity: '  CRITICAL ' });
  assert.equal(d.decision, 'human_review');
  assert.ok(d.reasons.includes('severity weight: critical'));
});

test('invalid severity gets no weight and no crash', () => {
  const d = decide({ title: 'something odd', severity: 'urgent!!' });
  assert.equal(d.decision, 'human_review'); assert.equal(d.riskScore, 0);
});

test('equal risk and benign signals are mixed human review', () => {
  const d = decide({ title: 'malware', description: 'benign', severity: 'low' });
  assert.equal(d.decision, 'human_review'); assert.equal(d.confidence, 0.50);
});

test('confidence and risk are capped with every risk keyword at critical', () => {
  const d = decide({ title: 'ransomware exfiltration webshell reverse shell privilege escalation malware credential dumping phishing brute force command and control beaconing', severity: 'critical' });
  assert.equal(d.decision, 'escalate'); assert.equal(d.confidence, 0.95); assert.ok(d.confidence <= 0.97); assert.equal(d.riskScore, 100);
});

test('playbook selected per known type', () => {
  assert.match(playbookFor('phishing')[0], /mailbox/);
  assert.match(playbookFor('brute force')[0], /successful logins/);
  assert.match(playbookFor('malware')[0], /Isolate host/);
  assert.match(playbookFor('exfiltration')[0], /Block destination/);
  assert.match(playbookFor('webshell')[0], /snapshot/);
  assert.match(playbookFor('benign')[0], /Record analyst/);
});

test('playbook falls back to title when type is unknown', () => {
  const d = decide({ title: 'Phishing email reported', type: 'anomaly', severity: 'high' });
  assert.match(d.playbook[0], /mailbox/);
});

test('playbook default for unknown or non-string type', () => {
  assert.match(playbookFor('anomaly')[0], /Validate alert/);
  assert.match(playbookFor(123, null)[0], /Validate alert/);
  assert.match(playbookFor()[0], /Validate alert/);
});

test('injection-like strings are treated as plain text', () => {
  for (const title of ["' OR 1=1 --", '<script>alert(1)</script>', '${process.exit(1)}', '{"$gt":""}', '../../etc/passwd']) {
    const d = decide({ title, severity: 'low' });
    assert.equal(d.decision, 'human_review');
  }
});

test('very long repeated input stays capped and deduplicated', () => {
  const d = decide({ title: 'malware '.repeat(20000), severity: 'critical' });
  assert.equal(d.decision, 'escalate'); assert.ok(d.confidence <= 0.97); assert.equal(d.riskScore, 100);
  assert.equal(d.reasons.filter(r => r === 'risk keyword: malware').length, 1);
});

test('unicode/emoji around a real keyword still escalates', () => {
  const d = decide({ title: '🚨 Phishing — café user clicked 🔗', severity: 'high' });
  assert.equal(d.decision, 'escalate');
});

test('invariant sweep: ranges hold and auto-close only when safe', () => {
  const texts = ['', 'malware', 'benign known good', 'phishing benign', STRONG_BENIGN, 'ransomware benign software update'];
  for (const severity of ['low', 'medium', 'high', 'critical', 'bogus', undefined])
    for (const title of texts) {
      const d = decide({ title, severity });
      assert.ok(['escalate', 'auto_close', 'human_review'].includes(d.decision));
      assert.ok(d.confidence >= 0.40 && d.confidence <= 0.97, `confidence ${d.confidence}`);
      assert.ok(d.riskScore >= 0 && d.riskScore <= 100, `risk ${d.riskScore}`);
      assert.ok(Array.isArray(d.reasons) && Array.isArray(d.playbook) && d.playbook.length >= 3);
      if (d.decision === 'auto_close') {
        assert.ok(d.confidence >= 0.70);
        assert.ok(!['high', 'critical'].includes(severity));
      }
    }
});
