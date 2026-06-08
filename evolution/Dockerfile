FROM python:3.11-slim

WORKDIR /app

# Install dependencies first for better caching
COPY evolution/requirements.txt requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

# Copy all modular components
COPY node_d/ node_d/
COPY node_c/ node_c/
COPY redteam/ redteam/
COPY evolution/ evolution/
COPY logs/ logs/

# Ensure state and logs directories exist
RUN mkdir -p /app/state /app/logs

# The brain is now in node_d
CMD ["python", "-u", "node_d/strategy.py"]
