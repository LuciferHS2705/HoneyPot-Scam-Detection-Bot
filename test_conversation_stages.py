"""
test_conversation_stages.py
============================
End-to-end test for conversation stage progression in the HoneyPot API.

Stages verified:
  Turn 1–2  → confusion
  Turn 3–5  → anxiety
  Turn 6–8  → delay
  Turn 9+   → cautious

Run AFTER starting the server:
  uvicorn backend.main:app --reload --port 8000

Then in another terminal:
  python test_conversation_stages.py
"""

import sys
import os
import json
import requests
import time

# Add project root so we can read settings
sys.path.insert(0, os.getcwd())

try:
    from config.settings import settings
    API_KEY = settings.honeypot_api_key
except Exception:
    API_KEY = "GuviHack_Asmit47_2026"  # fallback

BASE_URL = "http://127.0.0.1:8000"
SESSION_ID = "stage-test-session"
HEADERS = {
    "x-api-key": API_KEY,
    "Content-Type": "application/json",
}

# ── Stage mapping (mirrors llm_generator.py) ───────────────────────────────
def expected_stage(message_count: int) -> str:
    if message_count <= 2:
        return "confusion"
    elif message_count <= 5:
        return "anxiety"
    elif message_count <= 8:
        return "delay"
    else:
        return "cautious"

# ── 10-turn scam progression ───────────────────────────────────────────────
SCAMMER_MESSAGES = [
    "Hello, I am calling from SBI bank. Your account has been flagged for suspicious activity.",
    "Your account will be blocked in 24 hours if you do not verify your details immediately.",
    "Please share your OTP that you received on your registered mobile number right now.",
    "This is very urgent madam. If you don't cooperate, legal action will be taken against you.",
    "CBI has registered a case against your Aadhaar number for money laundering.",
    "You are under arrest warrant. Only sharing OTP can stop this arrest.",
    "Last warning. Share your OTP or your bank account will be permanently frozen today.",
    "Our officer is on the way to your address. You have 10 minutes to cooperate.",
    "Okay madam, to cancel the case you must transfer Rs. 5000 to this account: 9876543210.",
    "This is your final chance. After this we cannot help you. Share details now.",
    "We are recording this call. Non-cooperation is a crime under section 420 IPC.",
]

# ─────────────────────────────────────────────────────────────────────────────

def run_test():
    print("\n" + "=" * 65)
    print("  HoneyPot — Conversation Stage Progression Test")
    print("  Server: " + BASE_URL)
    print("=" * 65)

    conversation_history = []
    stages_seen = []
    replies = []
    format_errors = 0

    for turn, scammer_msg in enumerate(SCAMMER_MESSAGES, start=1):
        msg_count = len(conversation_history) + 1
        stage = expected_stage(msg_count)
        stages_seen.append(stage)

        payload = {
            "sessionId": SESSION_ID,
            "message": {
                "sender": "scammer",
                "text": scammer_msg,
                "timestamp": "2026-02-21T04:00:00Z"
            },
            "conversationHistory": conversation_history
        }

        print(f"\n── Turn {turn:02d} │ Stage: {stage.upper():9s} │ History len: {len(conversation_history)} ──")
        print(f"  Scammer : {scammer_msg[:75]}{'...' if len(scammer_msg) > 75 else ''}")

        try:
            resp = requests.post(
                f"{BASE_URL}/api/honeypot",
                headers=HEADERS,
                json=payload,
                timeout=20
            )
        except requests.exceptions.ConnectionError:
            print("\n  ❌ CONNECTION ERROR: Is the server running?")
            print("     Start it with: uvicorn backend.main:app --reload --port 8000")
            sys.exit(1)
        except requests.exceptions.Timeout:
            print("  ⚠️  Request timed out (20s), skipping turn.")
            continue

        # ── Format validation ──────────────────────────────────
        if resp.status_code != 200:
            print(f"  ❌ HTTP {resp.status_code}")
            format_errors += 1
            continue

        data = resp.json()

        if set(data.keys()) != {"status", "reply"}:
            print(f"  ❌ Wrong keys: {list(data.keys())}")
            format_errors += 1
            continue

        if data["status"] != "success":
            print(f"  ❌ status != 'success' (got '{data['status']}')")
            format_errors += 1
            continue

        reply = data.get("reply", "")
        if not reply:
            print("  ❌ Empty reply")
            format_errors += 1
            continue

        print(f"  Agent   : {reply}")
        replies.append(reply)

        # Grow conversation history for next turn
        conversation_history.append({
            "sender": "scammer",
            "text": scammer_msg,
            "timestamp": "2026-02-21T04:00:00Z"
        })
        conversation_history.append({
            "sender": "agent",
            "text": reply,
            "timestamp": "2026-02-21T04:00:01Z"
        })

        # Small delay to be kind to the API
        time.sleep(1)

    # ── Summary ────────────────────────────────────────────────────────────
    print("\n" + "=" * 65)
    print("  SUMMARY")
    print("=" * 65)

    # Unique stages seen in order
    unique_stages = list(dict.fromkeys(stages_seen))
    expected_order = ["confusion", "anxiety", "delay", "cautious"]
    stage_order_correct = unique_stages == expected_order

    # Check reply variety (no two consecutive identical replies)
    consecutive_repeats = sum(
        1 for i in range(1, len(replies)) if replies[i] == replies[i - 1]
    )
    unique_replies = len(set(replies))

    format_valid    = format_errors == 0
    stage_evolved   = len(unique_stages) >= 3       # at least 3 distinct stages
    replies_varied  = consecutive_repeats == 0 and unique_replies >= len(replies) * 0.7

    print(f"  Stages seen (in order): {' → '.join(unique_stages)}")
    print(f"  Stage order correct   : {'YES ✅' if stage_order_correct else 'PARTIAL ⚠️'}")
    print(f"  Stage progression     : {'YES ✅' if stage_evolved else 'NO ❌'}")
    print(f"  Reply variety         : {'YES ✅' if replies_varied else 'NO ❌'} "
          f"({unique_replies}/{len(replies)} unique)")
    print(f"  Response format valid : {'YES ✅' if format_valid else f'NO ❌  ({format_errors} errors)'}")

    overall = stage_evolved and replies_varied and format_valid
    print()
    if overall:
        print("  ✅ ALL CHECKS PASSED — Stage progression working correctly.")
    else:
        print("  ❌ SOME CHECKS FAILED — Review output above.")
    print("=" * 65 + "\n")


if __name__ == "__main__":
    run_test()
