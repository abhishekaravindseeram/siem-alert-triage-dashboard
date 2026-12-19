"""Build-time: fp32 checkpoint -> int8 dynamic-quantized state_dict.
Run in Docker build (more RAM) so runtime never holds fp32 weights.
Linear layers -> int8 (~151MB), embeddings stay fp32 (~131MB).
Usage: python convert_int8.py siem_model_best.pt model_int8.pt"""
import gc, os, sys
import torch
from model import load_checkpoint

src, dst = sys.argv[1], sys.argv[2]
model, info = load_checkpoint(src)
print("loaded", info, flush=True)
q = torch.quantization.quantize_dynamic(model, {torch.nn.Linear}, dtype=torch.qint8)
del model; gc.collect()
torch.save(q.state_dict(), dst)
print(dst, os.path.getsize(dst))
