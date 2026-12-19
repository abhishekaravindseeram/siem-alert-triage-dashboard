FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu && pip install --no-cache-dir fastapi uvicorn pydantic tokenizers kagglehub
COPY . .
RUN python -c "import kagglehub,shutil,glob; p=kagglehub.model_download('abhishekaravind2005/siem-decision-model/pytorch/best-checkpoint'); print(p); shutil.copy(glob.glob(p+'/**/siem_model_best.pt',recursive=True)[0],'siem_model_best.pt')"
ENV PORT=8000 MODEL_PATH=siem_model_best.pt
CMD ["sh","-c","uvicorn app:app --host 0.0.0.0 --port ${PORT}"]
