# SIEM Decision Model — Findings 18 Dec 2026

## How it works
Splunk/Sentinel/Wazuh alert → webhook/API → adapter common format (user, host, IP, severity, MITRE, asset) → tokenizer → 185M decision model → escalate / auto_close / human_review + confidence + playbook. Human approves actions by default.

## Value
Speed + volume: thousands alerts/day, decision seconds, false positives auto-close suggestion, dangerous first, L2 gets real danger with playbook.

## Connection
Splunk webhook alert action + REST API pull + HEC push back. Sentinel Logic App webhook. Wazuh integrator. Admin enables once, not automatic.

## Product form
Web dashboard + API, Docker later for company server. No desktop app needed.

## Escalated response idea (not built)
Investigate, run playbook, block user/IP, revoke session, isolate host, close with report. Human approve first; auto only high-confidence reversible.

## No-human risk
False positive can block payment/hospital/executive. Safe auto: >95% confidence, protected assets, reversible 1h block, rollback, audit.

## Model-side false-positive detection
Uncertainty detection, past false-positive memory, ensemble disagreement, out-of-distribution → human review, correlation weak single vs strong many.

## Second verifier model (his idea)
Main escalates → verifier checks false positive/legal. False positive → human analyst. Confirmed escalated → continue response. No pure FP-only model found; verifier is unique addition.

## Logbook investigation
Read API queries Splunk/Sentinel logs same user/host/IP/time, collects login/process/network/file proofs, timeline + report.

## Tests
97/97: difficult, real-world, good/legal vs bad/unauthorized pairs. Legal never escalates, unauthorized never auto-closes, authorized scan finding webshell still escalates.
