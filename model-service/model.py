"""SIEM decision model v1 architecture (~185M params, from scratch).
Config measured in training: vocab 32000, hidden 1024, 12 layers, 16 heads,
intermediate 4096, max_len 192, 3 decisions. Labels: 0=auto_close,
1=human_review, 2=escalate. No pretrained/general-model weights."""
import torch
import torch.nn as nn

CONFIG = dict(vocab_size=32000, hidden=1024, layers=12, heads=16,
              intermediate=4096, max_len=192, dropout=0.0, num_decisions=3)
LABELS = ["auto_close", "human_review", "escalate"]

class Block(nn.Module):
    def __init__(self, c):
        super().__init__()
        self.attn = nn.MultiheadAttention(c["hidden"], c["heads"],
                                          dropout=c["dropout"], batch_first=True)
        self.ff = nn.Sequential(nn.Linear(c["hidden"], c["intermediate"]), nn.GELU(),
                                nn.Linear(c["intermediate"], c["hidden"]))
        self.n1, self.n2 = nn.LayerNorm(c["hidden"]), nn.LayerNorm(c["hidden"])
    def forward(self, x, mask=None):
        h = self.n1(x)
        a, _ = self.attn(h, h, h, key_padding_mask=mask, need_weights=False)
        x = x + a
        return x + self.ff(self.n2(x))

class SIEMDecisionModel(nn.Module):
    def __init__(self, c=None, num_playbooks=10, context_dim=8):
        super().__init__()
        c = {**CONFIG, **(c or {})}
        self.config = c
        self.tok = nn.Embedding(c["vocab_size"], c["hidden"], padding_idx=0)
        self.pos = nn.Embedding(c["max_len"], c["hidden"])
        self.blocks = nn.ModuleList([Block(c) for _ in range(c["layers"])])
        self.norm = nn.LayerNorm(c["hidden"])
        self.context = nn.Sequential(nn.Linear(context_dim, 128), nn.GELU(),
                                     nn.Linear(128, c["hidden"]))
        self.decision_head = nn.Linear(c["hidden"], c["num_decisions"])
        self.playbook_head = nn.Linear(c["hidden"], num_playbooks)
    def forward(self, ids, context=None, mask=None):
        pos = torch.arange(ids.size(1), device=ids.device).unsqueeze(0)
        x = self.tok(ids) + self.pos(pos)
        for b in self.blocks:
            x = b(x, mask)
        pooled = self.norm(x[:, 0])
        if context is not None:
            pooled = pooled + self.context(context)
        return self.decision_head(pooled)

def load_checkpoint(path, device="cpu"):
    """Load checkpoint defensively: accepts raw state_dict or {'model': ...}
    wrappers, DataParallel 'module.' prefixes, and infers max_len from the
    positional embedding. weights_only=True: never unpickle arbitrary code."""
    ckpt = torch.load(path, map_location=device, weights_only=True)
    sd = ckpt
    if isinstance(ckpt, dict):
        for k in ("model", "state_dict", "model_state_dict"):
            if k in ckpt and isinstance(ckpt[k], dict):
                sd = ckpt[k]; break
    sd = {k.removeprefix("module."): v for k, v in sd.items()
          if isinstance(v, torch.Tensor)}
    cfg = dict(CONFIG)
    if "pos.weight" in sd:
        cfg["max_len"] = int(sd["pos.weight"].shape[0])
    if "tok.weight" in sd:
        cfg["vocab_size"], cfg["hidden"] = map(int, sd["tok.weight"].shape)
    model = SIEMDecisionModel(cfg)
    missing, unexpected = model.load_state_dict(sd, strict=False)
    core_missing = [m for m in missing if not m.startswith(("context.", "playbook_head."))]
    if core_missing:
        raise RuntimeError(f"checkpoint missing core weights: {core_missing[:5]}")
    model.eval().to(device)
    return model, {"missing": missing, "unexpected": unexpected}
