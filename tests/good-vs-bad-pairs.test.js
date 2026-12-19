// Good vs bad pairs: the SAME activity, legal/authorized vs illegal/unauthorized.
// Legal = approval ticket / change window / verified identity on record, so it
// must leave the analyst queue (auto_close, never escalate for the activity alone).
// Bad = same activity with no approval, so it must never auto_close.
// Each bad test also asserts its risk score beats its legal twin.
const test = require('node:test');
const assert = require('node:assert');
const { decide } = require('../server/services/decisionEngine');

const PAIRS = [
  {
    activity: 'vulnerability scan',
    legal: { title: 'Authorized vulnerability scan of server VLAN', type: 'authorized vulnerability scan', severity: 'medium', source: 'Wazuh', description: 'Scanner IP on approved change ticket, approved change window, verified identity of secops operator, expected behaviour', asset: 'SRV-VLAN-10', user: 'secops.scanner' },
    legalExpect: { decision: 'auto_close', maxRisk: 25, playbook: /scan ticket/, reason: 'benign keyword: authorized vulnerability scan' },
    bad: { title: 'Unauthorized vulnerability scan of server VLAN', type: 'unauthorized vulnerability scan', severity: 'high', source: 'Wazuh', description: 'Unknown host scanning 200 servers, no ticket, no approval, followed by login attempts', asset: 'SRV-VLAN-10', user: 'unknown' },
    badExpect: { decision: 'escalate', minRisk: 60, playbook: /Identify scanner/, reason: 'risk keyword: unauthorized vulnerability scan' },
  },
  {
    activity: 'password reset',
    legal: { title: 'Verified password reset completed by helpdesk', type: 'verified password reset', severity: 'low', source: 'Splunk', description: 'Helpdesk verified password reset after manager approval, verified identity on video call, known good device', asset: 'M365', user: 'priya.k' },
    legalExpect: { decision: 'auto_close', maxRisk: 20, playbook: /identity-check/, reason: 'benign keyword: verified password reset' },
    bad: { title: 'Unauthorized password reset for finance account', type: 'unauthorized password reset', severity: 'high', source: 'Microsoft Sentinel', description: 'Password reset without approval from new country, identity check failed, mailbox rules changed minutes later', asset: 'M365', user: 'finance.head' },
    badExpect: { decision: 'escalate', minRisk: 60, playbook: /Revoke sessions/, reason: 'risk keyword: unauthorized password reset' },
  },
  {
    activity: 'bulk download',
    legal: { title: 'Approved bulk download for audit evidence', type: 'approved bulk download', severity: 'medium', source: 'Splunk', description: 'Approved bulk download of audit logs under change ticket, approved change window, verified identity of auditor, expected behaviour', asset: 'FILE-SRV-02', user: 'auditor.ext' },
    legalExpect: { decision: 'auto_close', maxRisk: 25, playbook: /audit ticket/, reason: 'authorized context cancels: bulk download' },
    bad: { title: 'Unauthorized bulk download from HR share', type: 'unauthorized bulk download', severity: 'high', source: 'Splunk', description: 'Departing employee bulk download of salary files at midnight, no ticket, personal drive attached', asset: 'FILE-SRV-02', user: 'hr.exec' },
    badExpect: { decision: 'escalate', minRisk: 80, playbook: /Suspend account/, reason: 'risk keyword: unauthorized bulk download' },
  },
  {
    activity: 'admin privilege change',
    legal: { title: 'Approved admin privilege change for new sysadmin', type: 'approved admin privilege change', severity: 'medium', source: 'Microsoft Sentinel', description: 'Approved admin privilege change under change ticket, manager approval recorded, verified identity, approved change window', asset: 'AD-DC-01', user: 'it.admin' },
    legalExpect: { decision: 'auto_close', maxRisk: 25, playbook: /change ticket/, reason: 'authorized context cancels: admin privilege change' },
    bad: { title: 'Unauthorized privilege change grants domain admin', type: 'unauthorized privilege change', severity: 'critical', source: 'Microsoft Sentinel', description: 'Admin privilege change at 3AM by dormant account, no ticket, new domain admin membership', asset: 'AD-DC-01', user: 'dormant.svc' },
    badExpect: { decision: 'escalate', minRisk: 80, playbook: /Revert the privilege/, reason: 'risk keyword: unauthorized privilege change' },
  },
  {
    activity: 'software install',
    legal: { title: 'Approved software install of signed agent', type: 'approved software install', severity: 'low', source: 'Elastic', description: 'Approved software install from internal repository, signed package, approved change window, expected behaviour, known good hash', asset: 'WS-1042', user: 'system' },
    legalExpect: { decision: 'auto_close', maxRisk: 20, playbook: /signed package/, reason: 'authorized context cancels: software install' },
    bad: { title: 'Unauthorized software install of remote tool', type: 'unauthorized software install', severity: 'high', source: 'Elastic', description: 'Unapproved software installed from personal USB, unsigned binary, persistence service created', asset: 'WS-1042', user: 'rahul.s' },
    badExpect: { decision: 'escalate', minRisk: 60, playbook: /Remove the software/, reason: 'risk keyword: unauthorized software install' },
  },
  {
    activity: 'remote access',
    legal: { title: 'Authorized remote access by vendor engineer', type: 'authorized remote access', severity: 'medium', source: 'Splunk', description: 'Authorized remote access through jump host under change ticket, verified identity with MFA, approved change window, session recorded', asset: 'JUMP-01', user: 'vendor.eng' },
    legalExpect: { decision: 'auto_close', maxRisk: 25, playbook: /jump host/, reason: 'authorized context cancels: remote access' },
    bad: { title: 'Unauthorized remote access to database server', type: 'unauthorized remote access', severity: 'high', source: 'Splunk', description: 'Remote access from unknown external IP bypassing jump host, no ticket, database queries followed', asset: 'DB-SRV-03', user: 'unknown' },
    badExpect: { decision: 'escalate', minRisk: 60, playbook: /Terminate the session/, reason: 'risk keyword: unauthorized remote access' },
  },
  {
    activity: 'data export',
    legal: { title: 'Approved data export for regulator', type: 'approved data export', severity: 'medium', source: 'Elastic', description: 'Approved data export to regulator portal under legal ticket, verified identity of compliance officer, approved change window, expected behaviour', asset: 'DB-SRV-03', user: 'compliance.officer' },
    legalExpect: { decision: 'auto_close', maxRisk: 25, playbook: /regulator ticket/, reason: 'authorized context cancels: data export' },
    bad: { title: 'Unauthorized data export to personal account', type: 'unauthorized data export', severity: 'high', source: 'Elastic', description: 'Data export of customer table to personal cloud at 2AM, no ticket, large upload followed', asset: 'DB-SRV-03', user: 'dev.ops' },
    badExpect: { decision: 'escalate', minRisk: 80, playbook: /Block the destination/, reason: 'risk keyword: unauthorized data export' },
  },
  {
    activity: 'penetration test',
    legal: { title: 'Authorized penetration test of web application', type: 'authorized penetration test', severity: 'medium', source: 'Wazuh', description: 'Authorized penetration test under signed rules of engagement, approved change window, verified identity of tester, source IP on ticket', asset: 'WEB-01', user: 'pentester.ext' },
    legalExpect: { decision: 'auto_close', maxRisk: 25, playbook: /rules of engagement/, reason: 'authorized context cancels: penetration test' },
    bad: { title: 'Unauthorized penetration test against production', type: 'unauthorized penetration test', severity: 'high', source: 'Wazuh', description: 'Penetration test tooling from unknown host against production, no rules of engagement, exploitation attempts logged', asset: 'WEB-01', user: 'unknown' },
    badExpect: { decision: 'escalate', minRisk: 60, playbook: /Treat as an attack/, reason: 'risk keyword: unauthorized penetration test' },
  },
  {
    activity: 'account creation',
    legal: { title: 'Approved account creation for new joiner', type: 'approved account creation', severity: 'low', source: 'Microsoft Sentinel', description: 'Approved account creation from HR onboarding ticket, manager approval recorded, verified identity documents checked, expected behaviour', asset: 'AD-DC-01', user: 'it.admin' },
    legalExpect: { decision: 'auto_close', maxRisk: 20, playbook: /onboarding ticket/, reason: 'authorized context cancels: account creation' },
    bad: { title: 'Unauthorized account creation with admin rights', type: 'unauthorized account creation', severity: 'high', source: 'Microsoft Sentinel', description: 'Account creation at 3AM by dormant service account, new user added to admin group, no HR ticket', asset: 'AD-DC-01', user: 'dormant.svc' },
    badExpect: { decision: 'escalate', minRisk: 60, playbook: /Disable the new account/, reason: 'risk keyword: unauthorized account creation' },
  },
  {
    activity: 'file encryption / backup',
    legal: { title: 'Approved file encryption for backup archive', type: 'approved file encryption', severity: 'medium', source: 'Wazuh', description: 'Approved file encryption of backup archive under change ticket, routine backup job, approved change window, known good backup agent', asset: 'BACKUP-01', user: 'svc_backup' },
    legalExpect: { decision: 'auto_close', maxRisk: 25, playbook: /backup job/, reason: 'authorized context cancels: file encryption' },
    bad: { title: 'Unauthorized file encryption across shared drives', type: 'unauthorized file encryption', severity: 'critical', source: 'Wazuh', description: 'File encryption with new extension on shared drives, shadow copies deleted, no backup job scheduled', asset: 'FILE-SRV-02', user: 'unknown' },
    badExpect: { decision: 'escalate', minRisk: 80, playbook: /Isolate affected hosts/, reason: 'risk keyword: unauthorized file encryption' },
  },
];

for (const pair of PAIRS) {
  test(`good/legal: ${pair.activity} with approval leaves the queue`, () => {
    const d = decide(pair.legal);
    assert.equal(d.decision, pair.legalExpect.decision);
    assert.notEqual(d.decision, 'escalate', 'legal activity must never escalate on its own');
    assert.ok(d.riskScore <= pair.legalExpect.maxRisk, `risk ${d.riskScore} <= ${pair.legalExpect.maxRisk}`);
    assert.match(d.playbook.join(' | '), pair.legalExpect.playbook);
    assert.ok(d.reasons.includes(pair.legalExpect.reason), `reasons ${JSON.stringify(d.reasons)} include "${pair.legalExpect.reason}"`);
    if (d.decision === 'auto_close') {
      assert.ok(d.confidence >= 0.70, 'auto-close only when confident');
      assert.ok(!['high', 'critical'].includes(pair.legal.severity), 'never auto-close high/critical');
    }
  });

  test(`bad/illegal: ${pair.activity} without approval is caught`, () => {
    const d = decide(pair.bad);
    const legal = decide(pair.legal);
    assert.equal(d.decision, pair.badExpect.decision);
    assert.notEqual(d.decision, 'auto_close', 'unauthorized activity must never auto-close');
    assert.ok(d.riskScore >= pair.badExpect.minRisk, `risk ${d.riskScore} >= ${pair.badExpect.minRisk}`);
    assert.ok(d.riskScore > legal.riskScore, `bad risk ${d.riskScore} > legal risk ${legal.riskScore}`);
    assert.match(d.playbook.join(' | '), pair.badExpect.playbook);
    assert.ok(d.reasons.includes(pair.badExpect.reason), `reasons ${JSON.stringify(d.reasons)} include "${pair.badExpect.reason}"`);
  });
}

test('guard: authorized activity does not whitewash real malware', () => {
  const d = decide({ title: 'Authorized vulnerability scan found webshell', type: 'authorized vulnerability scan', severity: 'critical', source: 'Wazuh', description: 'Authorized vulnerability scan in approved change window, but webshell with reverse shell found on web server', asset: 'WEB-01', user: 'secops.scanner' });
  assert.equal(d.decision, 'escalate');
  assert.ok(d.reasons.includes('risk keyword: webshell'));
});
