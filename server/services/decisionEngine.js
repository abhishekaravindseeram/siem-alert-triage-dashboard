// Decision engine interface: decide(alert) -> {decision, confidence, riskScore, reasons, playbook}
// Prototype: TF-IDF-like keyword scoring + rules hybrid.
// Honest status: TF-IDF+LogReg baseline measured 76.85% acc / 75.80% macro F1 on common_v2.
// The 185M SIEM decision model (pilot 67.39% val) is in training and will replace this
// engine behind the same interface. Low confidence ALWAYS routes to human review.
const KEYWORDS = {
  escalate: {ransomware:5,exfiltration:5,webshell:5,'reverse shell':5,'privilege escalation':5,malware:4,'credential dumping':5,phishing:3,'brute force':3,'failed login':2,'suspicious process':3,'data transfer':3,'command and control':5,c2:4,beaconing:4,'business email compromise':5,'wire transfer fraud':4,'impossible travel':4,'dns tunneling':5,'large upload':4,'bulk download':4,'file encryption':3,'iam policy change':4,'cloud iam':3,'supply chain':4,'unauthorized vulnerability scan':4,'unauthorized password reset':5,'password reset without approval':4,'unauthorized bulk download':5,'unauthorized privilege change':5,'admin privilege change':3,'unauthorized software install':5,'unapproved software':4,'software install':2,'unauthorized remote access':5,'remote access':2,'unauthorized data export':5,'data export':3,'unauthorized penetration test':5,'penetration test':3,'unauthorized account creation':5,'account creation':3,'unauthorized file encryption':5},
  auto_close: {benign:4,'expected behaviour':4,'expected behavior':4,'software update':3,'scheduled task':2,'health check':3,'known good':4,'false positive':4,'routine backup':3,'verified password reset':4,'authorized vulnerability scan':4,'approved change window':3,'verified identity':3,'manager approval':2,'approved bulk download':5,'approved admin privilege change':5,'authorized privilege change':5,'approved software install':5,'authorized remote access':5,'approved data export':5,'authorized data export':5,'authorized penetration test':5,'approved account creation':5,'authorized account creation':5,'approved file encryption':5}
};
// Same activity, legal vs illegal: an approved/authorized phrase cancels the
// generic risk of that activity (a scan/download/export with a ticket is not
// an attack), but never cancels hard malicious signals (ransomware, webshell,
// malware, exfiltration...) — authorization does not whitewash real malware.
const AUTHORIZED_CANCELS = {
  'approved bulk download':['bulk download'],
  'approved admin privilege change':['admin privilege change'],
  'authorized privilege change':['admin privilege change'],
  'approved software install':['software install'],
  'authorized remote access':['remote access'],
  'approved data export':['data export'],
  'authorized data export':['data export'],
  'authorized penetration test':['penetration test'],
  'approved account creation':['account creation'],
  'authorized account creation':['account creation'],
  'approved file encryption':['file encryption']
};
// Specific playbooks first: playbookFor returns the first matching key, so e.g.
// a supply-chain alert that also mentions malware gets the supply-chain playbook.
const PLAYBOOKS = {
  'unauthorized password reset':['Revoke sessions and refresh tokens','Force password reset and MFA re-enrolment','Review mailbox rules and recent data access','Confirm with user and manager out-of-band'],
  'unauthorized bulk download':['Suspend account pending HR/legal review','Identify files downloaded and destination','Preserve DLP and file-access logs','Notify HR and incident response lead'],
  'approved bulk download':['Verify audit ticket and approved window','Confirm files match the audit scope','Record analyst confirmation','Close with reason'],
  'unauthorized privilege change':['Revert the privilege change immediately','Disable or step-up-auth the actor account','Review actions taken with elevated rights','Rotate secrets the account could reach'],
  'approved admin privilege change':['Verify change ticket and manager approval','Confirm new admin matches the ticket','Record analyst confirmation','Close with reason'],
  'unauthorized software install':['Remove the software and persistence','Capture binary hash and source','Run EDR scan on the host','Hunt same hash across fleet'],
  'approved software install':['Verify signed package hash is known good','Confirm install matches change ticket','Record analyst confirmation','Close with reason'],
  'unauthorized remote access':['Terminate the session immediately','Block source IP at perimeter','Review commands and data accessed','Reset credentials used in the session'],
  'authorized remote access':['Verify change ticket and jump host session recording','Confirm vendor identity and MFA','Record analyst confirmation','Close with reason'],
  'unauthorized data export':['Block the destination immediately','Identify data exported and recipient','Preserve logs for forensics','Notify incident response lead and DPO'],
  'approved data export':['Verify regulator ticket and export scope','Confirm recipient portal matches the ticket','Record analyst confirmation','Close with reason'],
  'unauthorized penetration test':['Treat as an attack until proven otherwise','Block source and identify the actor','Check for exploitation and persistence','Confirm no rules of engagement exist'],
  'authorized penetration test':['Verify rules of engagement and source IP','Confirm test stays inside agreed scope','Record findings with the tester','Close with reason'],
  'unauthorized account creation':['Disable the new account immediately','Review group memberships granted','Identify who created it and how','Hunt for other rogue accounts'],
  'approved account creation':['Verify HR onboarding ticket','Confirm account matches the new joiner','Record analyst confirmation','Close with reason'],
  'unauthorized file encryption':['Isolate affected hosts immediately','Identify encryption scope and patient zero','Preserve samples for forensics','Restore from clean backups'],
  'approved file encryption':['Verify backup job and change ticket','Confirm archive destination is the backup vault','Record analyst confirmation','Close with reason'],
  ransomware:['Isolate affected hosts immediately','Identify encryption scope and patient zero','Preserve ransom note and samples for forensics','Restore from clean backups, do not pay without IR lead approval'],
  'business email compromise':['Freeze the payment / recall the wire','Verify request out-of-band with the executive','Search mailbox for lookalike sender and forwarding rules','Block sender domain, reset compromised account'],
  'impossible travel':['Revoke sessions and refresh tokens','Force password reset and MFA re-enrolment','Review mailbox rules and recent data access','Confirm travel with user and manager'],
  'dns tunneling':['Block the tunneling domain at resolver/firewall','Identify data encoded in DNS queries','Isolate source host, capture process','Hunt same domain across fleet'],
  'bulk download':['Suspend account pending HR/legal review','Identify files downloaded and destination','Preserve DLP and file-access logs','Notify HR and incident response lead'],
  'cloud iam':['Disable new access keys and revert policy change','Review CloudTrail/audit log for the actor','Rotate affected credentials','Check for persistence: new users, roles, trust policies'],
  'supply chain':['Quarantine affected package/version fleet-wide','Verify vendor advisory and known-good hashes','Hunt indicators from the compromised build','Roll back to last known-good version'],
  'privilege escalation':['Disable or step-up-auth the account','Capture token/process evidence','Review actions taken with elevated rights','Patch the escalation path, rotate secrets'],
  'unauthorized vulnerability scan':['Identify scanner host and owner','Block source if external or unknown','Check for exploitation attempts after the scan','Confirm no authorised scan was scheduled'],
  'authorized vulnerability scan':['Verify scan ticket and approved window','Confirm scanner source IP matches the ticket','Record analyst confirmation','Close with reason, tune rule for scanner IP'],
  'verified password reset':['Verify helpdesk identity-check record','Confirm no session/token abuse after reset','Record analyst confirmation','Close with reason'],
  'false positive':['Verify vendor hash/signature is known good','Confirm no malicious behaviour on host','Record analyst confirmation','Tune rule / allowlist signed binary'],
  phishing:['Isolate affected mailbox','Search for same sender/URL across users','Reset credentials if clicked','Block sender domain and URL'],
  'brute force':['Check successful logins after failures','Enforce MFA / lock account','Block source IP','Review impossible-travel signals'],
  malware:['Isolate host from network','Capture process tree and hashes','Run EDR scan','Hunt same hash across fleet'],
  exfiltration:['Block destination immediately','Identify data accessed','Preserve logs for forensics','Notify incident response lead'],
  webshell:['Take web server snapshot','Remove shell, patch entry point','Rotate secrets on host','Hunt for persistence'],
  benign:['Record analyst confirmation','Tune rule if repeated','Close with reason'],
  default:['Validate alert context','Check asset criticality','Correlate related alerts','Escalate if evidence grows']
};
const str=v=>typeof v==='string'?v:'';
// Whole-phrase matching: "malwarebytes" must not count as "malware", "abc2def" not as "c2".
const hasKeyword=(text,w)=>new RegExp(`(?<![a-z0-9])${w.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')}(?![a-z0-9])`).test(text);
function playbookFor(...parts){const t=parts.map(str).join(' ').toLowerCase();for(const k of Object.keys(PLAYBOOKS))if(k!=='default'&&hasKeyword(t,k))return PLAYBOOKS[k];return PLAYBOOKS.default;}
function decide(input={}){
  const alert=input&&typeof input==='object'&&!Array.isArray(input)?input:{};
  const text=[alert.title,alert.description,alert.type,alert.source].map(str).join(' ').toLowerCase();
  let esc=0,close=0;const reasons=[];const matchedEsc={},matchedClose={};
  for(const [w,s] of Object.entries(KEYWORDS.escalate))if(hasKeyword(text,w)){esc+=s;matchedEsc[w]=s;reasons.push(`risk keyword: ${w}`);}
  for(const [w,s] of Object.entries(KEYWORDS.auto_close))if(hasKeyword(text,w)){close+=s;matchedClose[w]=s;reasons.push(`benign keyword: ${w}`);}
  for(const [auth,cancels] of Object.entries(AUTHORIZED_CANCELS))if(matchedClose[auth])for(const w of cancels)if(matchedEsc[w]){esc-=matchedEsc[w];delete matchedEsc[w];reasons.push(`authorized context cancels: ${w}`);}
  const severity=str(alert.severity).trim().toLowerCase();
  const sev={critical:4,high:3,medium:1,low:0}[severity]||0;
  const keywordEsc=esc; esc+=sev; if(sev)reasons.push(`severity weight: ${severity}`);
  if(keywordEsc===0&&close===0){return {decision:'human_review',confidence:0.40,riskScore:Math.min(100,sev*8),reasons:[...reasons,'no keyword signal: human review'],playbook:playbookFor(alert.type,alert.title)};}

  const total=esc+close;
  let decision,confidence;
  if(total===0){decision='human_review';confidence=0.40;reasons.push('no strong signal: human review');}
  else{
    const pEsc=esc/total;
    if(pEsc>=0.65){decision='escalate';confidence=+(0.55+0.4*(pEsc-0.65)/0.35).toFixed(2);}
    else if(pEsc<=0.30){decision='auto_close';confidence=+(0.55+0.4*(0.30-pEsc)/0.30).toFixed(2);}
    else{decision='human_review';confidence=0.50;reasons.push('mixed signals: human review');}
  }
  // Safety rule: never auto-close high/critical, never auto-close below threshold.
  if(decision==='auto_close'&&(sev>=3||confidence<0.70)){decision='human_review';reasons.push('safety: auto-close blocked, analyst must confirm');}
  const riskScore=Math.min(100,Math.round(esc*12+sev*8));
  return {decision,confidence:Math.min(0.97,confidence),riskScore,reasons,playbook:playbookFor(alert.type,alert.title)};
}
module.exports={decide,playbookFor,PLAYBOOKS};
