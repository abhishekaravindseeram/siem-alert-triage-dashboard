FROM python:3.12-slim
WORKDIR /app
# CPU-only slim torch; pin tokenizers (1.0 broke encode API)
RUN pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu \
 && pip install --no-cache-dir fastapi uvicorn pydantic "tokenizers==0.22.1" kagglehub
COPY . .
# Build-time (RAM ok here): download fp32 checkpoint, convert to int8
# dynamic-quantized (~300MB), delete fp32 + caches so runtime fits 1GB.
RUN python -c "import kagglehub,shutil,glob; p=kagglehub.model_download('abhishekaravind2005/siem-decision-model/pytorch/best-checkpoint'); shutil.copy(glob.glob(p+'/**/siem_model_best.pt',recursive=True)[0],'siem_model_best.pt')" \
 && python convert_int8.py siem_model_best.pt model_int8.pt \
 && rm -rf siem_model_best.pt ~/.cache/kagglehub __pycache__ \
 && ls -lh model_int8.pt
ENV PORT=8000 MODEL_PATH=model_int8.pt MALLOC_ARENA_MAX=2 \
    OMP_NUM_THREADS=2 MKL_NUM_THREADS=2 TORCH_THREADS=2 \
    TOKENIZERS_PARALLELISM=false
CMD ["sh","-c","uvicorn app:app --host 0.0.0.0 --port ${PORT} --workers 1"]
