// Real-world SOC scenarios: realistic alert fields from common SIEM sources,
// asserting decision, risk band, playbook and reasons, plus safety invariants
// on every scenario (auto-close only when confident and never high/critical).
const test = require('node:test');
const assert = require('node:assert');
const { decide } = require('../server/services/decisionEngine');

const SCENARIOS = [
  {
    name: 'phishing credential harvest: user clicked and entered password',
    alert: { title: 'Phishing email with credential harvesting link clicked', type: 'phishing', severity: 'high', source: 'Microsoft Sentinel', description: 'User clicked phishing link and submitted password on lookalike Microsoft 365 page, MFA push followed', asset: 'WS-1042', user: 'priya.k' },
    expect: { decision: 'escalate', minRisk: 70, playbook: /mailbox/, reason: 'risk keyword: phishing' },
  },
  {
    name: 'business email compromise: executive impersonation wire fraud',
    alert: { title: 'Business email compromise: CEO impersonation payment request', type: 'business email compromise', severity: 'critical', source: 'Microsoft Sentinel', description: 'Lookalike reply-to domain, urgent wire transfer fraud to new beneficiary, secrecy requested', asset: 'M365', user: 'finance.head' },
    expect: { decision: 'escalate', minRisk: 90, playbook: /Freeze the payment/, reason: 'risk keyword: business email compromise' },
  },
  {
    name: 'brute force with eventual success on VPN',
    alert: { title: 'Brute force failed login burst followed by success', type: 'brute force', severity: 'high', source: 'Splunk', description: '240 failed login attempts in 10 minutes from one IP, then successful VPN login for admin account', asset: 'VPN-GW-01', user: 'admin' },
    expect: { decision: 'escalate', minRisk: 80, playbook: /successful logins/, reason: 'risk keyword: brute force' },
  },
  {
    name: 'impossible travel: two countries 40 minutes apart',
    alert: { title: 'Impossible travel login: Visakhapatnam then Frankfurt', type: 'impossible travel', severity: 'high', source: 'Microsoft Sentinel', description: 'Successful logins from India and Germany 40 minutes apart, second session read mailbox rules', asset: 'M365', user: 'anita.r' },
    expect: { decision: 'escalate', minRisk: 80, playbook: /Revoke sessions/, reason: 'risk keyword: impossible travel' },
  },
  {
    name: 'malware C2 beaconing at fixed interval',
    alert: { title: 'Malware beaconing to command and control server', type: 'malware', severity: 'critical', source: 'Elastic', description: 'Suspicious process beaconing every 60s to c2 domain, malware hash matched threat intel', asset: 'WS-2210', user: 'rahul.s' },
    expect: { decision: 'escalate', minRisk: 90, playbook: /Isolate host/, reason: 'risk keyword: command and control' },
  },
  {
    name: 'ransomware mass file encryption on file server',
    alert: { title: 'Ransomware file encryption across shared drives', type: 'ransomware', severity: 'critical', source: 'Wazuh', description: 'Mass file encryption with new extension, ransom note dropped, shadow copies deleted', asset: 'FILE-SRV-02', user: 'svc_files' },
    expect: { decision: 'escalate', minRisk: 90, playbook: /Isolate affected hosts/, reason: 'risk keyword: ransomware' },
  },
  {
    name: 'data exfiltration via DNS tunneling',
    alert: { title: 'DNS tunneling exfiltration to attacker domain', type: 'dns tunneling', severity: 'critical', source: 'Splunk', description: 'High-volume TXT queries encoding data transfer, exfiltration suspected to newly registered domain', asset: 'WS-3301', user: 'dev.ops' },
    expect: { decision: 'escalate', minRisk: 90, playbook: /tunneling domain/, reason: 'risk keyword: dns tunneling' },
  },
  {
    name: 'data exfiltration via large upload to personal cloud',
    alert: { title: 'Large upload exfiltration to personal cloud storage', type: 'exfiltration', severity: 'high', source: 'Elastic', description: '2.4GB data transfer at 2AM to personal cloud account, exfiltration from database server', asset: 'DB-SRV-03', user: 'svc_backup' },
    expect: { decision: 'escalate', minRisk: 90, playbook: /Block destination/, reason: 'risk keyword: large upload' },
  },
  {
    name: 'webshell uploaded to public web server',
    alert: { title: 'Webshell upload on web server with reverse shell', type: 'webshell', severity: 'critical', source: 'Wazuh', description: 'Webshell file in upload directory executed, reverse shell connection to external IP', asset: 'WEB-01', user: 'www-data' },
    expect: { decision: 'escalate', minRisk: 90, playbook: /snapshot/, reason: 'risk keyword: webshell' },
  },
  {
    name: 'privilege escalation with credential dumping',
    alert: { title: 'Privilege escalation via token manipulation', type: 'privilege escalation', severity: 'high', source: 'Microsoft Sentinel', description: 'Guest account gained SYSTEM via token theft, credential dumping from LSASS suspected', asset: 'WS-3301', user: 'guest' },
    expect: { decision: 'escalate', minRisk: 90, playbook: /elevated rights/, reason: 'risk keyword: privilege escalation' },
  },
  {
    name: 'insider bulk download before resignation',
    alert: { title: 'Insider bulk download from HR share', type: 'insider bulk download', severity: 'high', source: 'Splunk', description: 'Departing employee bulk download of 18GB salary and customer files, large upload to personal drive', asset: 'FILE-SRV-02', user: 'hr.exec' },
    expect: { decision: 'escalate', minRisk: 90, playbook: /HR\/legal/, reason: 'risk keyword: bulk download' },
  },
  {
    name: 'cloud IAM anomaly: dormant user granted admin',
    alert: { title: 'Cloud IAM anomaly: IAM policy change grants administrator', type: 'cloud iam anomaly', severity: 'high', source: 'AWS CloudTrail', description: 'IAM policy change outside change window, new access key created for dormant user at 3AM', asset: 'AWS-ACCOUNT-PROD', user: 'dormant.svc' },
    expect: { decision: 'escalate', minRisk: 80, playbook: /access keys/, reason: 'risk keyword: iam policy change' },
  },
  {
    name: 'supply chain compromise in signed vendor update',
    alert: { title: 'Supply chain compromise in signed update package', type: 'supply chain compromise', severity: 'critical', source: 'Elastic', description: 'Vendor build server breached, malware hash inside signed package pushed to 400 endpoints', asset: 'WS-FLEET', user: 'system' },
    expect: { decision: 'escalate', minRisk: 90, playbook: /Quarantine affected package/, reason: 'risk keyword: supply chain' },
  },
  {
    name: 'unauthorized vulnerability scan from unknown host',
    alert: { title: 'Unauthorized vulnerability scan of server VLAN', type: 'unauthorized vulnerability scan', severity: 'high', source: 'Wazuh', description: 'Unknown internal host scanning 200 servers, no scan ticket, followed by login attempts', asset: 'SRV-VLAN-10', user: 'unknown' },
    expect: { decision: 'escalate', minRisk: 70, playbook: /Identify scanner/, reason: 'risk keyword: unauthorized vulnerability scan' },
  },
  {
    name: 'benign verified password reset by helpdesk',
    alert: { title: 'Verified password reset completed by helpdesk', type: 'verified password reset', severity: 'low', source: 'Splunk', description: 'Helpdesk verified password reset after manager approval and video identity check, expected behaviour, known good device', asset: 'M365', user: 'priya.k' },
    expect: { decision: 'auto_close', maxRisk: 20, playbook: /identity-check/, reason: 'benign keyword: verified password reset' },
  },
  {
    name: 'benign software update during patch window',
    alert: { title: 'Benign software update installed', type: 'benign', severity: 'low', source: 'Elastic', description: 'Software update health check passed, expected behaviour in patch window, known good signed package', asset: 'WS-1042', user: 'system' },
    expect: { decision: 'auto_close', maxRisk: 20, playbook: /Record analyst/, reason: 'benign keyword: software update' },
  },
  {
    name: 'authorized vulnerability scan in approved window',
    alert: { title: 'Authorized vulnerability scan of server VLAN', type: 'authorized vulnerability scan', severity: 'medium', source: 'Wazuh', description: 'Authorized vulnerability scan from scanner IP on ticket, approved change window, expected behaviour, known good source', asset: 'SRV-VLAN-10', user: 'secops.scanner' },
    expect: { decision: 'auto_close', maxRisk: 25, playbook: /scan ticket/, reason: 'benign keyword: authorized vulnerability scan' },
  },
  {
    name: 'antivirus false positive on signed updater',
    alert: { title: 'Antivirus false positive on signed updater', type: 'antivirus false positive', severity: 'low', source: 'Elastic', description: 'False positive on vendor-signed updater, hash known good, expected behaviour, no network activity', asset: 'WS-2210', user: 'system' },
    expect: { decision: 'auto_close', maxRisk: 20, playbook: /known good/, reason: 'benign keyword: false positive' },
  },
  {
    name: 'unverified password reset from new device stays with analyst',
    alert: { title: 'Password reset requested from new device', type: 'password reset', severity: 'medium', source: 'Microsoft Sentinel', description: 'Reset requested from unrecognised device and city, identity verification pending, manager not yet approved', asset: 'M365', user: 'anita.r' },
    expect: { decision: 'human_review', playbook: /Validate alert/, reason: 'no keyword signal: human review' },
  },
  {
    name: 'high-severity antivirus false positive never auto-closes',
    alert: { title: 'Antivirus false positive on finance server', type: 'antivirus false positive', severity: 'high', source: 'Elastic', description: 'False positive claimed on finance server binary, hash known good, expected behaviour per vendor', asset: 'FIN-SRV-01', user: 'system' },
    expect: { decision: 'human_review', playbook: /known good/, reason: 'safety: auto-close blocked, analyst must confirm' },
  },
];

for (const { name, alert, expect } of SCENARIOS) {
  test(`real-world: ${name}`, () => {
    const d = decide(alert);
    assert.equal(d.decision, expect.decision, `decision for ${name}`);
    if (expect.minRisk !== undefined) assert.ok(d.riskScore >= expect.minRisk, `risk ${d.riskScore} >= ${expect.minRisk}`);
    if (expect.maxRisk !== undefined) assert.ok(d.riskScore <= expect.maxRisk, `risk ${d.riskScore} <= ${expect.maxRisk}`);
    assert.match(d.playbook.join(' | '), expect.playbook, `playbook for ${name}`);
    assert.ok(d.reasons.includes(expect.reason), `reasons ${JSON.stringify(d.reasons)} include "${expect.reason}"`);
    // Safety invariants on every real-world scenario.
    assert.ok(d.confidence >= 0.40 && d.confidence <= 0.97, `confidence ${d.confidence}`);
    assert.ok(d.riskScore >= 0 && d.riskScore <= 100, `risk ${d.riskScore}`);
    assert.ok(d.playbook.length >= 3 && d.reasons.length >= 1);
    if (d.decision === 'auto_close') {
      assert.ok(d.confidence >= 0.70, 'auto-close only when confident');
      assert.ok(!['high', 'critical'].includes(alert.severity), 'never auto-close high/critical');
    }
    if (d.decision === 'escalate') assert.ok(d.riskScore >= 50, 'escalations carry real risk');
  });
}
