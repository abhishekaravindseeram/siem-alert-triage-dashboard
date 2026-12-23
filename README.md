# SIEM Alert Triage Dashboard

## 1. Project name and description
**SIEM Alert Triage Dashboard** — a MERN decision-support app for SOC analysts.
Security teams receive 1,000–2,000 alerts a day; reading every alert manually is slow and attackers exploit that delay. This app decides in well under a second per alert: **escalate**, **auto_close** (suggestion only), or **human_review**, with confidence, reasons, and a response playbook. The analyst always approves or overrides — the system augments analysts, never replaces them.

**Honest model status:** the decision engine in this repo is a keyword + rules prototype behind a replaceable `decide(alert)` interface. My measured TF-IDF + Logistic Regression baseline on 1,573,195 labelled alerts (common_v2) is **76.85% accuracy / 75.80% macro F1** (after removing label leakage that had produced a fake 99.4%). My own ~185M-parameter SIEM decision model, trained from scratch (no general-model or SecureBERT weight inside), has now completed training: **22,278 steps, 2 epochs** on the 1,573,195-row common_v2 set. Final measured results are in the table below — honestly, it is **essentially at the TF-IDF baseline**, and with confidence-threshold calibration (τ=0.4, uncertain alerts routed to human review) it is **slightly above** it. It will replace the prototype engine behind the same interface now connected behind the API via `model-service/` (FastAPI `/predict`, temperature 0.85, tau=0.4; Node falls back to rules if the service is down). The checkpoint `siem_model_best.pt`, 736,554,000 bytes, SHA-256 `f4544d60567fe83549c6c2901190cf92fc7aeff74704251ba0934de6bfcb42d1`, has been downloaded and hash-verified; it is too large for normal git, so it is hosted on Kaggle — model: https://www.kaggle.com/models/abhishekaravind2005/siem-decision-model/pytorch/best-checkpoint (notebook: https://www.kaggle.com/code/abhishekaravind2005/siem-data-pipeline-kaggle) — the int8-quantized service is live on Railway (health link below) and the dashboard calls it, falling back to rules if it is down). Low confidence always routes to human review, and high/critical alerts can never auto-close — that is how the remaining error does not harm the organisation.

### Final training metrics (18 Dec 2026, measured)
| Model | Accuracy | Macro F1 |
|---|---|---|
| TF-IDF + Logistic Regression baseline (val) | 76.85% | 0.7580 |
| 185M model, epoch 2 (val) | 76.50% | 0.7563 |
| 185M model, raw argmax (test) | 76.55% | 0.7561 |
| 185M model v1, calibrated τ=0.4 (test) | 76.92% | 0.7584 |
| 185M model v2 (+1 epoch, LR 2e-5), raw (test) | 76.88% | 0.7582 |
| 185M model v2, calibrated τ=0.4 (test) | **76.96%** | **0.7588** |

- Rare-attack recall (test): privilege escalation **335/335**, persistence **2523/2523**; webshell 2/5 and reverse shell 0/1 — very small-n, so those two numbers are not reliable yet and rare-attack data remains the weak point.
- Per-source accuracy: AIT-ADS **98.21%**, OTRF **100%**, Microsoft GUIDE **69.7%** — GUIDE is the weak source and drags the overall score down.
- Honest reading: raw model ≈ baseline; calibration puts it slightly above. No claim of beating the baseline by a large margin. Tests in this repo: **102/102 pass**.
- **v2 update (23 Dec 2026):** one extra epoch fine-tuned from the v1 checkpoint at lower learning rate (2e-5, 11,139 steps, same common_v2 split). Calibrated test **76.96% / 0.7588** vs v1 76.92% / 0.7584; escalate recall 0.764 (calibrated). This is a **narrow** improvement, reported as measured — not a breakthrough. The live model service now serves v2 (`siem-185m-v2`, int8-quantized, temperature 0.85, τ=0.4).

## Live demo
- Dashboard: https://siem-alert-triage-dashboard.vercel.app (demo login `analyst@demo.local` / `demo1234`)
- Model service health: https://siem-alert-triage-dashboard-production.up.railway.app/health
- Model file (Kaggle): https://www.kaggle.com/models/abhishekaravind2005/siem-decision-model/pytorch/best-checkpoint

## 2. Features
- JWT login (demo analyst account)
- Dashboard charts: alerts by decision, severity, source
- Alert list with search + decision filter; alert detail with reasons and playbook
- Create alert manually; upload alerts as CSV or JSON — decision generated instantly
- Decision engine: escalate / auto_close / human_review + confidence + risk score
- Safety rules: confidence threshold → human review; high/critical never auto-close
- Analyst approve/override feedback stored (feedback loop for retraining)
- Playbooks per alert type (phishing, brute force, malware, exfiltration, webshell, benign)
- Seed demo alerts; MongoDB storage with in-memory demo fallback (labelled in `/api/health`)

## 3. Technologies
MongoDB + Mongoose, Express, React (Vite), Node.js, JWT, Node test runner.

## 4. Architecture
```mermaid
flowchart LR
  A[React Dashboard] -->|REST + JWT| B[Express API]
  B --> C[Decision Engine decide alert]
  C --> D{Confidence + safety rules}
  D -->|high risk| E[Escalate + playbook]
  D -->|confident benign| F[Auto-close suggestion]
  D -->|uncertain| G[Human review]
  B --> H[(MongoDB / demo store)]
  G --> I[Analyst approve or override] --> H
```
Cross-SIEM idea: adapters (Splunk / Sentinel / Elastic / Wazuh) normalise alerts into one common format before the decision engine, so one model serves every SIEM.

## 5. Setup / installation
```bash
git clone <repo-url>
cd siem-alert-triage-dashboard
npm install
cp .env.example .env   # optional: set MONGODB_URI for MongoDB Atlas/local
```

## 6. How to run
```bash
npm run dev     # API :5000 + React :5173 (proxy /api)
# or production:
npm run build && npm start   # http://localhost:5000
npm test
```
Demo login: `analyst@demo.local` / `demo1234`. Without `MONGODB_URI` the app runs on a seeded in-memory demo store; with it, alerts/feedback persist in MongoDB.

API: `GET /api/health`, `POST /api/auth/login`, `POST /api/decide`, `GET/POST /api/alerts`, `POST /api/alerts/upload`, `POST /api/alerts/:id/feedback`, `GET /api/stats`.

## 7. Screenshots / demo
Short demo: login → open critical webshell alert → read reasons + playbook → approve/override decision → create phishing alert → see instant decision.

**Login** (demo account pre-filled)

![Login](docs/login.png)

**Dashboard** — charts by decision/severity/source, alert list with decision badges, create + CSV upload

![Dashboard](docs/dashboard.png)

**Alert detail** — critical webshell: decision `escalate` (95%), reasons, playbook, approve/override

![Alert detail](docs/alert-detail.png)

## 8. How I used Code0 — honest status (18 Dec 2026)
- Frigga/CodeZero web account signed in, **CodeZero plan active**.
- Extension **CodeZero AI IDE v2.3.5** (Frigga Labs) installed in **VS Code for the Web inside a GitHub Codespace** (2-core, Southeast Asia); I approved **Trust Publisher & Install** myself.
- Extension sign-in blocked: CodeZero finishes sign-in via a loopback callback (`127.0.0.1:<port>/callback`) that requires **desktop VS Code on the same computer as the browser**. In Codespaces / cloud browser the callback cannot reach the extension ("Your browser is blocking the last step").
- Workaround tried with my approval: codespace forwarded port made **public briefly**, approval retried, then **reverted to private**. Sign-in still did not complete.
- Result: extension installed and explored signed-out; **no Code0 AI chat was possible**. I will not claim AI-assisted coding I did not do. The app code was written and verified with `npm test` (102/102 pass, incl. difficult edge-case, safety, auth, upload, injection, 20 real-world SOC scenario tests — phishing/BEC, brute-force success, impossible travel, C2 beaconing, ransomware, DNS/large-upload exfiltration, webshell, privilege escalation, insider bulk download, cloud IAM anomaly, supply-chain compromise, antivirus false positive — and 10 good-vs-bad legal/authorized vs illegal/unauthorized activity pairs: vulnerability scan, password reset, bulk download, admin privilege change, software install, remote access, data export, penetration test, account creation, file encryption/backup; legal activity with approval/change window/verified identity auto-closes and never escalates on its own, the same activity unauthorized escalates and never auto-closes, and authorized activity never whitewashes real malware) outside Code0 chat.

![Code0 sign-in waiting](docs/code0-signin-waiting.png)

## 9. Code0 activities documented (5, signed-out)
1. **Git Tree** — opened CodeZero Git Tree view in the codespace; inspected repository/branch structure panel.
2. **Add repository** — explored Add Repository flow for connecting a repo to CodeZero workspace.
3. **Indexing Status** — checked indexing status view; codebase indexing requires completed sign-in.
4. **OpenRouter Status** — checked OpenRouter connection status panel; no key connected, chat unavailable signed-out.
5. **Settings / Session Usage** — reviewed CodeZero settings and session-usage views; confirmed account/session state.
Planned once desktop sign-in works: explain decision engine, generate/refine a component, debug an API error, extend tests, refactor — each verified myself before applying.

## Limitations
Model service code is connected (`model-service/` + Node fallback); live prediction runs on Railway from the int8-quantized checkpoint; if that service is down the keyword/rules engine answers instead. Demo auth is a single seeded account. CSV parser is simple (no quoted commas). Calibration (τ=0.4) and rare-attack recall have been evaluated (see metrics above); next: cross-SIEM adapters, more rare-attack data (webshell/reverse shell), and improve GUIDE-source accuracy.
