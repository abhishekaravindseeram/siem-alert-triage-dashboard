"""SIEM decision model v1 (~184M, from scratch) — architecture matched to
checkpoint keys: emb/pos, 12 pre-norm blocks (ln1/ln2, attn, ff 0/3),
final ln, head(3). Labels 0=auto_close 1=human_review 2=escalate."""
import torch
import torch.nn as nn

CONFIG = dict(vocab_size=32000, hidden=1024, layers=12, heads=16,
              intermediate=4096, max_len=192, num_decisions=3)
LABELS = ["auto_close", "human_review", "escalate"]

class Attn(nn.Module):
    """Multihead self-attention with Linear QKV/out so int8 dynamic
    quantization covers it (nn.MultiheadAttention in_proj is a raw
    parameter and stays fp32: +151MB). Checkpoint keys remapped in
    load_checkpoint: attn.in_proj_* -> attn.qkv.*, out_proj -> out."""
    def __init__(self, c):
        super().__init__()
        self.heads, self.dim = c["heads"], c["hidden"] // c["heads"]
        self.qkv = nn.Linear(c["hidden"], 3 * c["hidden"])
        self.out = nn.Linear(c["hidden"], c["hidden"])
    def forward(self, x, mask=None):
        B, T, C = x.shape
        q, k, v = self.qkv(x).chunk(3, dim=-1)
        q = q.view(B, T, self.heads, self.dim).transpose(1, 2)
        k = k.view(B, T, self.heads, self.dim).transpose(1, 2)
        v = v.view(B, T, self.heads, self.dim).transpose(1, 2)
        attn_mask = None
        if mask is not None:
            attn_mask = torch.zeros(B, 1, 1, T, dtype=x.dtype)
            attn_mask = attn_mask.masked_fill(mask[:, None, None, :], float("-inf"))
        y = nn.functional.scaled_dot_product_attention(q, k, v, attn_mask=attn_mask)
        return self.out(y.transpose(1, 2).reshape(B, T, C))

class Block(nn.Module):
    def __init__(self, c):
        super().__init__()
        self.attn = Attn(c)
        self.ff = nn.Sequential(nn.Linear(c["hidden"], c["intermediate"]),
                                nn.GELU(), nn.Dropout(0.0),
                                nn.Linear(c["intermediate"], c["hidden"]))
        self.ln1, self.ln2 = nn.LayerNorm(c["hidden"]), nn.LayerNorm(c["hidden"])
    def forward(self, x, mask=None):
        x = x + self.attn(self.ln1(x), mask)
        return x + self.ff(self.ln2(x))

class SIEMDecisionModel(nn.Module):
    def __init__(self, c=None):
        super().__init__()
        c = {**CONFIG, **(c or {})}
        self.config = c
        self.emb = nn.Embedding(c["vocab_size"], c["hidden"], padding_idx=0)
        self.pos = nn.Embedding(c["max_len"], c["hidden"])
        self.blocks = nn.ModuleList([Block(c) for _ in range(c["layers"])])
        self.ln = nn.LayerNorm(c["hidden"])
        self.head = nn.Linear(c["hidden"], c["num_decisions"])
    def forward(self, ids, mask=None):
        pos = torch.arange(ids.size(1), device=ids.device).unsqueeze(0)
        x = self.emb(ids) + self.pos(pos)
        for b in self.blocks:
            x = b(x, mask)
        return self.head(self.ln(x[:, 0]))  # [CLS] pooling

def _quantize(model):
    return torch.quantization.quantize_dynamic(
        model, {nn.Linear}, dtype=torch.qint8)

def load_quantized(path, device="cpu"):
    """Runtime low-memory load (~560MB peak measured): build model on
    meta device (no allocation), swap Linears for quantized-dynamic
    Linears, load int8 sd weights_only+mmap with assign=True.
    Building fp32 first peaks ~1.75GB and OOMs 1GB Railway."""
    QL = torch.ao.nn.quantized.dynamic.Linear
    def repl(m):
        for n, ch in list(m.named_children()):
            if isinstance(ch, nn.Linear):
                setattr(m, n, QL(ch.in_features, ch.out_features,
                                 bias_=ch.bias is not None))
            else:
                repl(ch)
    with torch.device("meta"):
        model = SIEMDecisionModel()
    repl(model)
    sd = torch.load(path, map_location=device, weights_only=True, mmap=True)
    missing, unexpected = model.load_state_dict(sd, strict=False, assign=True)
    core = [m for m in missing if not m.endswith(".weight")]
    if core:
        raise RuntimeError(f"quantized checkpoint missing: {core[:5]}")
    model.eval()
    return model, {"missing": missing, "unexpected": unexpected,
                   "quantized": "int8-dynamic"}

def load_checkpoint(path, device="cpu"):
    """fp32 load (build-time conversion only). weights_only+mmap."""
    ckpt = torch.load(path, map_location=device, weights_only=True, mmap=True)
    sd = ckpt.get("state_dict", ckpt) if isinstance(ckpt, dict) else ckpt
    sd = {k.removeprefix("module."): v for k, v in sd.items()
          if isinstance(v, torch.Tensor) and k != "temp"}
    sd = {k.replace(".attn.in_proj_weight", ".attn.qkv.weight")
            .replace(".attn.in_proj_bias", ".attn.qkv.bias")
            .replace(".attn.out_proj.", ".attn.out."): v
          for k, v in sd.items()}
    model = SIEMDecisionModel()
    missing, unexpected = model.load_state_dict(sd, strict=True)
    model.eval()
    return model, {"missing": missing, "unexpected": unexpected}
