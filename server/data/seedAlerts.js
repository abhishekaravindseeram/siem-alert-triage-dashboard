module.exports=[
{title:'Phishing email with credential harvesting link',type:'phishing',severity:'high',source:'Microsoft Sentinel',description:'User reported phishing email, link clicked, credential page visited',asset:'WS-1042',user:'priya.k'},
{title:'Brute force failed login burst',type:'brute force',severity:'high',source:'Splunk',description:'120 failed login attempts in 5 minutes followed by success',asset:'VPN-GW-01',user:'admin'},
{title:'Malware suspicious process powershell encoded',type:'malware',severity:'critical',source:'Elastic',description:'Suspicious process spawned encoded powershell, malware hash matched',asset:'WS-2210',user:'rahul.s'},
{title:'Large data transfer exfiltration to unknown IP',type:'exfiltration',severity:'critical',source:'Wazuh',description:'Exfiltration suspected: 2GB data transfer to unknown external IP at 2AM',asset:'DB-SRV-03',user:'svc_backup'},
{title:'Webshell upload on web server',type:'webshell',severity:'critical',source:'Wazuh',description:'Webshell file uploaded, reverse shell connection attempted',asset:'WEB-01',user:'www-data'},
{title:'Routine backup completed',type:'benign',severity:'low',source:'Splunk',description:'Routine backup, expected behaviour, known good job',asset:'BKP-01',user:'system'},
{title:'Software update health check',type:'benign',severity:'low',source:'Elastic',description:'Software update health check, false positive from patch window',asset:'WS-1042',user:'system'},
{title:'Privilege escalation attempt',type:'privilege escalation',severity:'high',source:'Microsoft Sentinel',description:'Privilege escalation via token manipulation, credential dumping suspected',asset:'WS-3301',user:'guest'},
{title:'Unusual login location',type:'anomaly',severity:'medium',source:'Splunk',description:'Login from new city, no other signal yet',asset:'M365',user:'anita.r'},
{title:'Scheduled task created',type:'benign',severity:'medium',source:'Wazuh',description:'Scheduled task created by IT, expected behavior during maintenance',asset:'WS-2210',user:'it.admin'}
];
