#!/bin/bash
# reset.sh — Stop services, clean RAG + Evolution state, rebuild and start fresh.
# Usage:
#   ./reset.sh              # Reset + start core services only
#   ./reset.sh --evolution  # Reset + start with evolution engine

set -e
cd "$(dirname "$0")"

PROFILE=""
if [ "$1" = "--evolution" ]; then
    PROFILE="--profile evolution"
    echo "[Reset] Will start with evolution profile."
fi

# Step 1: Stop all services (including evolution profile)
echo "[Reset] Stopping all services..."
docker-compose --profile evolution down 2>/dev/null || true

# Step 2: Delete ChromaDB data (RAG collections will be re-ingested on startup)
echo "[Reset] Cleaning ChromaDB data..."
rm -rf chroma_data/*

# Step 3: Delete Evolution state
echo "[Reset] Cleaning evolution state..."
rm -f evolution_state/topology_state.json

# Step 4: Reset logs to empty files (keeps backup/, avoids Nginx 404)
echo "[Reset] Cleaning logs..."
for f in gateway.jsonl pipeline.jsonl node_a1_log.jsonl node_c_log.jsonl node_c_review.jsonl node_d_log.jsonl canary_log.jsonl; do
    : > "logs/$f"
done

echo "[Reset] Clean complete."
