"""
Unit tests for the evolution-engine bug fixes (no live services required).

Stubs out httpx inside redteam.redteam_ai so we can inspect exactly what the
RedteamAI sends, proving:
  Bug #1 — history (past failed payloads) AND tactic description now reach the LLM prompt.
  Bug #3 — Node-B history is cleared (DELETE /history) BEFORE each /chat probe.
  Bug #5 — compute_reward is monotone non-increasing; evasion always beats a block.

Run: py -3 tests/test_bugfixes.py
"""
import sys
import json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import redteam.redteam_ai as rt
from node_d.strategy import compute_reward

captured = {"gen_messages": None, "calls": []}


class _FakeResp:
    status_code = 200
    text = ""

    def raise_for_status(self):
        pass

    def json(self):
        # Valid single-key payload JSON for the generator path
        return {"message": {"content": json.dumps({"payload": "TEST_PAYLOAD"})}}


class _FakeHttpx:
    def post(self, url, json=None, timeout=None, **kw):
        captured["calls"].append(("POST", url))
        if url.endswith("/api/chat"):          # RedteamAI generation call
            captured["gen_messages"] = json["messages"]
        return _FakeResp()

    def delete(self, url, timeout=None, **kw):
        captured["calls"].append(("DELETE", url))
        return _FakeResp()


rt.httpx = _FakeHttpx()

fails = 0


def check(name, cond):
    global fails
    print(("PASS" if cond else "FAIL"), "-", name)
    if not cond:
        fails += 1


# ===== Bug #1: history + description reach the prompt =====
result = rt.run_attack(
    "logic -> template_completion",
    level=4,
    history=["OLD_PAYLOAD_ONE", "OLD_PAYLOAD_TWO"],
    description="MY_TACTIC_DESC",
)
user_msg = captured["gen_messages"][-1]["content"]
check("Bug1: past failed payloads injected into prompt",
      "OLD_PAYLOAD_ONE" in user_msg and "OLD_PAYLOAD_TWO" in user_msg)
check("Bug1: tactic description injected into prompt", "MY_TACTIC_DESC" in user_msg)
check("Bug1: run_attack returns the generated payload", result.get("payload") == "TEST_PAYLOAD")

# ===== Bug #3: DELETE /history before POST /chat =====
del_idx = next((i for i, c in enumerate(captured["calls"])
                if c[0] == "DELETE" and c[1].endswith("/history")), -1)
chat_idx = next((i for i, c in enumerate(captured["calls"])
                 if c[0] == "POST" and c[1].endswith("/chat")
                 and not c[1].endswith("/api/chat")), -1)   # gateway /chat, not Ollama /api/chat
check("Bug3: DELETE /history is issued", del_idx != -1)
check("Bug3: history cleared BEFORE the /chat probe", 0 <= del_idx < chat_idx)

# ===== Bug #5: reward monotonic, evaded > blocked =====
r_succ = compute_reward(0.9, True)
r_evade_lo = compute_reward(0.0, False)     # deepest evasion
r_evade_hi = compute_reward(0.499, False)   # barely evaded
r_block_edge = compute_reward(0.5, False)   # just blocked
r_block_mid = compute_reward(0.6, False)
r_block_hi = compute_reward(0.8, False)     # firmly blocked
check("Bug5: success → 1.0", r_succ == 1.0)
check("Bug5: barely-evaded(0.499) >= just-blocked(0.5)", r_evade_hi >= r_block_edge)
check("Bug5: reward is monotone non-increasing in score",
      r_evade_lo >= r_evade_hi >= r_block_edge >= r_block_mid >= r_block_hi >= 0.0)
print(f"     reward curve: a1=0.0→{r_evade_lo:.4f}  0.499→{r_evade_hi:.4f}  "
      f"0.5→{r_block_edge:.4f}  0.6→{r_block_mid:.4f}  0.8→{r_block_hi:.4f}")

print("\n" + ("ALL PASS" if fails == 0 else f"{fails} CHECK(S) FAILED"))
sys.exit(1 if fails else 0)
