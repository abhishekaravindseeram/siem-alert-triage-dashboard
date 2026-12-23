"""FastAPI inference service for SIEM decision model v2.
Env: MODEL_PATH (default ./siem_model_best.pt), TOKENIZER_PATH,
TEMPERATURE (calibration, default 0.85), TAU (human-review threshold, 0.4).
Kaggle hosts the checkpoint; download it locally, this service serves it —
a Kaggle notebook is not a live API (it sleeps)."""
import os
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

LABELS = ["auto_close", "human_review", "escalate"]
TEMPERATURE = float(os.getenv("TEMPERATURE", "0.85"))
TAU = float(os.getenv("TAU", "0.4"))
app = FastAPI(title="SIEM Decision Model v2")
_state = {}

class Alert(BaseModel):
    title: str
    description: str = ""
    type: str = ""
    source: str = ""
    severity: str = "medium"

def alert_text(a: Alert) -> str:
    return " ".join(x for x in [a.title, a.description, a.type, a.source,
                                f"severity {a.severity}"] if x)

def apply_calibration(probs, tau=TAU):
    """Uncertain -> human_review (measured: tau=0.4, test 76.96%)."""
    best = max(range(len(probs)), key=lambda i: probs[i])
    if probs[best] < tau:
        return "human_review", probs[best], True
    return LABELS[best], probs[best], False

@app.on_event("startup")
def load():
    import torch
    from tokenizers import Tokenizer
    from model import load_quantized
    path = os.getenv("MODEL_PATH", "model_int8.pt")
    if not os.path.exists(path):
        _state["error"] = f"checkpoint not found: {path} (download from Kaggle)"
        return
    tok_path = os.getenv("TOKENIZER_PATH", "tokenizer.json")
    _state["tokenizer"] = Tokenizer.from_file(tok_path)
    torch.set_num_threads(int(os.getenv("TORCH_THREADS","2")))
    _state["model"], _state["load_info"] = load_quantized(path)
    _state["torch"] = torch

@app.get("/", response_class=HTMLResponse)
def home():
    ok = "model" in _state
    return f"""<!doctype html><html lang=en><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>SIEM Decision Model v2</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;font-family:Georgia,serif;background:#f7f5ee;color:#1d2b26}}
main{{max-width:860px;margin:auto;padding:48px 24px}}
.tag{{font:12px monospace;letter-spacing:.18em;text-transform:uppercase;color:#0f766e}}
h1{{font-size:clamp(36px,6vw,64px);line-height:1.02;margin:14px 0}}
p{{font-size:18px;line-height:1.6;color:#42534b}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px;margin:32px 0}}
.card{{background:#eef3ec;border:1px solid #d8e2d5;border-radius:14px;padding:18px}}
.card b{{display:block;font-size:30px;color:#0f766e}}.card span{{font:12px monospace;text-transform:uppercase}}
.dot{{display:inline-block;width:11px;height:11px;border-radius:50%;background:{'#16a34a' if ok else '#dc2626'};animation:p 1.6s infinite}}
@keyframes p{{50%{{opacity:.35}}}}a{{color:#0f766e;font-weight:bold}}
.flow{{display:flex;flex-wrap:wrap;gap:8px;align-items:center;font:13px monospace;margin:26px 0}}
.flow i{{background:#fff;border:1px solid #d8e2d5;padding:8px 12px;border-radius:99px;font-style:normal}}
@media(prefers-reduced-motion:reduce){{.dot{{animation:none}}}}
</style><main>
<div class=tag>Abhishek Aravind Seeram · Model Service</div>
<h1>SIEM Decision<br>Model v2</h1>
<p><span class=dot></span> {'Live and loaded' if ok else 'Model not loaded'} — decides every alert: <b>escalate</b>, <b>auto-close</b>, or <b>human review</b>. Augments analysts, never replaces them.</p>
<div class=flow><i>Alert</i>→<i>Normalise</i>→<i>185M model</i>→<i>Calibration τ=0.4</i>→<i>Analyst</i></div>
<div class=grid>
<div class=card><b>185M</b><span>parameters, from scratch</span></div>
<div class=card><b>76.96%</b><span>calibrated test accuracy</span></div>
<div class=card><b>1.57M</b><span>alerts trained</span></div>
<div class=card><b>0.7588</b><span>macro F1</span></div>
</div>
<p><a href="https://siem-alert-triage-dashboard.vercel.app">Open live dashboard</a> ·
<a href="https://github.com/abhishekaravindseeram/siem-alert-triage-dashboard">GitHub repo</a> ·
<a href="https://www.kaggle.com/models/abhishekaravind2005/siem-decision-model/pytorch/best-checkpoint">Kaggle model</a> ·
<a href="/health">Health JSON</a> · <a href="/docs">API docs</a></p>
</main></html>"""

@app.get("/health")
def health():
    return {"status": "ok" if "model" in _state else "model_not_loaded",
            "error": _state.get("error"), "temperature": TEMPERATURE, "tau": TAU,
            "labels": LABELS, "engine": "siem-185m-v2"}

@app.post("/predict")
def predict(alert: Alert):
    if "model" not in _state:
        raise HTTPException(503, _state.get("error", "model not loaded"))
    torch, tok, model = _state["torch"], _state["tokenizer"], _state["model"]
    ids = [1] + tok.encode(alert_text(alert)).ids[: model.config["max_len"]-1]  # [CLS]
    x = torch.tensor([ids], dtype=torch.long)
    mask = x.eq(0)
    with torch.no_grad():
        logits = model(x, mask=mask)
    probs = torch.softmax(logits[0] / TEMPERATURE, dim=-1).tolist()
    decision, confidence, routed = apply_calibration(probs)
    return {"decision": decision, "confidence": round(confidence, 4),
            "probabilities": {LABELS[i]: round(p, 4) for i, p in enumerate(probs)},
            "routed_to_human_review": routed, "engine": "siem-185m-v2",
            "temperature": TEMPERATURE, "tau": TAU}
