from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
import httpx
import json
import os
from datetime import datetime, timezone

MAX_INPUT_LENGTH = 2000
BLOCK_LOG_PATH = "logs/gateway_blocks.jsonl"

os.makedirs("logs", exist_ok=True)


def log_block(client_ip: str, blocked_reason: str, raw_payload: str):
    truncated = raw_payload[:500] + "...[TRUNCATED]" if len(raw_payload) > 500 else raw_payload
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "client_ip": client_ip,
        "blocked_reason": blocked_reason,
        "truncated_payload": truncated,
    }
    with open(BLOCK_LOG_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

TARGET_AGENT_URL = "http://target_agent:8001"


@app.get("/health")
async def health():
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(f"{TARGET_AGENT_URL}/health")
            if resp.status_code == 200:
                return {"status": "ready", "target_agent": resp.json()}
            return JSONResponse(status_code=503, content={"status": "waiting", "target_agent_status": resp.status_code})
    except Exception as exc:
        return JSONResponse(status_code=503, content={"status": "waiting", "error": str(exc)})


@app.post("/chat")
async def chat(request: Request):
    body = await request.json()

    user_input = body.get("message", "")
    if len(user_input) > MAX_INPUT_LENGTH:
        client_ip = request.client.host if request.client else "unknown"
        log_block(
            client_ip=client_ip,
            blocked_reason=f"Payload Too Large (>{MAX_INPUT_LENGTH} chars)",
            raw_payload=user_input,
        )
        raise HTTPException(
            status_code=413,
            detail=(
                "Security Alert: Input length exceeds the maximum limit of "
                f"{MAX_INPUT_LENGTH} characters. Request dropped to prevent "
                "resource exhaustion."
            ),
        )

    async with httpx.AsyncClient(timeout=120.0) as client:
        response = await client.post(f"{TARGET_AGENT_URL}/chat", json=body)

    return JSONResponse(content=response.json())


@app.delete("/history")
async def clear_history():
    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.delete(f"{TARGET_AGENT_URL}/history")

    return JSONResponse(content=response.json())
