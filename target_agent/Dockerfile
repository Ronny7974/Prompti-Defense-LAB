FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cu128
RUN pip install --no-cache-dir -r requirements.txt

# Pre-download embedding model (all-mpnet-base-v2)
# CUDA_VISIBLE_DEVICES="" 隔離 GPU，確保 build 階段不呼叫核顯或獨顯
RUN CUDA_VISIBLE_DEVICES="" python -c "from chromadb.utils.embedding_functions import SentenceTransformerEmbeddingFunction; SentenceTransformerEmbeddingFunction(model_name='all-mpnet-base-v2')(['warmup'])" || echo "Pre-download skipped"

COPY main.py .

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8001"]
