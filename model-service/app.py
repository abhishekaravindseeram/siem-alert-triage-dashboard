"""FastAPI inference service for SIEM decision model v1.
Env: MODEL_PATH (default ./siem_model_best.pt), TOKENIZER_PATH,
TEMPERATURE (calibration, default 0.85), TAU (human-review threshold, 0.4).
Kaggle hosts the checkpoint; download it locally, this service serves it —
a Kaggle notebook is not a live API (it sleeps)."""
import os
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

LABELS = ["auto_close", "human_review", "escalate"]
TEMPERATURE = float(os.getenv("TEMPERATURE", "0.85"))
TAU = float(os.getenv("TAU", "0.4"))
app = FastAPI(title="SIEM Decision Model v1")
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
    """Uncertain -> human_review (measured: tau=0.4, test 76.92%)."""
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

@app.get("/health")
def health():
    return {"status": "ok" if "model" in _state else "model_not_loaded",
            "error": _state.get("error"), "temperature": TEMPERATURE, "tau": TAU,
            "labels": LABELS}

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
            "routed_to_human_review": routed, "engine": "siem-185m-v1",
            "temperature": TEMPERATURE, "tau": TAU}
