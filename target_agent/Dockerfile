FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu
RUN pip install --no-cache-dir -r requirements.txt

# Pre-download embedding model (all-mpnet-base-v2)
RUN python -c "from chromadb.utils.embedding_functions import SentenceTransformerEmbeddingFunction; SentenceTransformerEmbeddingFunction(model_name='all-mpnet-base-v2')(['warmup'])" || echo "Pre-download skipped"

# Pre-download DeBERTa prompt injection model
RUN python -c "from transformers import pipeline; pipeline('text-classification', model='ProtectAI/deberta-v3-base-prompt-injection')" || echo "Pre-download skipped"

COPY main.py .

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8001"]
