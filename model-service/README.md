# SIEM Decision Model v2 — inference service

Own ~185M transformer (184,124,420 params), trained from scratch on
1,573,195 alerts. Calibrated test: **76.96% acc / 0.7588 macro F1** (v2 = v1 + one extra epoch at lower LR; v1 was 76.92% / 0.7584 — a narrow gain, honestly reported)
(temperature 0.85, tau=0.4 -> uncertain alerts go to human review).

## Model file (Kaggle)
Checkpoint `siem_model_best.pt` (736,554,000 bytes,
SHA-256 `f4544d60567fe83549c6c2901190cf92fc7aeff74704251ba0934de6bfcb42d1`)
is hosted on Kaggle: https://www.kaggle.com/models/abhishekaravind2005/siem-decision-model/pytorch/best-checkpoint
Notebook: https://www.kaggle.com/code/abhishekaravind2005/siem-data-pipeline-kaggle
Download the checkpoint next to `app.py`. Kaggle stores the file; this
service serves it (a notebook sleeps, it is not a live API).

## Run
```bash
pip install -r requirements.txt
uvicorn app:app --port 8000
curl -X POST localhost:8000/predict -H 'content-type: application/json' \
  -d '{"title":"Webshell reverse shell","severity":"critical"}'
```
Node app: set `MODEL_SERVICE_URL=http://localhost:8000`; unset/down = rule fallback.
