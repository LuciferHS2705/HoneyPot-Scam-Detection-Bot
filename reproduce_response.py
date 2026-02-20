"""
LLM-First Compliance Test for HoneyPot API

Tests the real Gemini LLM path end-to-end.
ScamDetector is lightly mocked (it's not what we're testing).
LLM and agent controller are NOT mocked — we want to see real Gemini responses.

Run from project root:
    python reproduce_response.py
"""

import sys
import os
import json
from unittest.mock import MagicMock
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, os.getcwd())

# ── MOCK ONLY: ScamDetector (not the focus of this test) ──────────────────────
mock_detection_module = MagicMock()
mock_detector_instance = MagicMock()

# Will be updated per test case below
mock_result = MagicMock()
mock_result.scam_detected = True
mock_result.matched_keywords = ["verify", "account"]
mock_detector_instance.detect.return_value = mock_result
mock_detection_module.ScamDetector.return_value = mock_detector_instance
sys.modules['detection.scam_detector'] = mock_detection_module

# ── DO NOT MOCK: LLM, agent controller, or llm_generator ─────────────────────
# Real Gemini API key is read from .env via config.settings
# Real ConversationController and generate_llm_reply will run

# ─────────────────────────────────────────────────────────────────────────────

from fastapi.testclient import TestClient

try:
    from backend.main import app
    from config.settings import settings
except ImportError as e:
    print(f"Import failed: {e}")
    print("Ensure you are running this from the project root")
    sys.exit(1)

client = TestClient(app)


def test_llm_first_responses():
    print("\n" + "=" * 60)
    print("  HoneyPot LLM-First Compliance Test")
    print("  Testing REAL Gemini responses (no mocked LLM)")
    print("=" * 60)

    llm_key_preview = settings.llm_api_key[:10] + "..." if settings.llm_api_key else "NOT SET"
    print(f"\n  LLM Provider : {settings.llm_provider}")
    print(f"  LLM Model    : {settings.llm_model}")
    print(f"  API Key      : {llm_key_preview}")
    print()

    test_cases = [
        {
            "name": "Bank Block Threat",
            "message": "Your SBI account will be blocked today! Share your OTP to verify.",
            "keywords": ["block", "otp", "verify"],
        },
        {
            "name": "Police Impersonation",
            "message": "This is CBI officer speaking. You are under arrest for money laundering. Cooperate now.",
            "keywords": ["police", "arrest", "cbi"],
        },
        {
            "name": "Lottery Prize",
            "message": "Congratulations! You have won Rs 15 Lakh in our lucky draw. Claim your prize now.",
            "keywords": ["won", "lottery", "prize"],
        },
        {
            "name": "KYC Urgency",
            "message": "Your KYC is not updated. Account will be deactivated in 24 hours. Click the link to update.",
            "keywords": ["kyc", "link", "deactivate"],
        },
    ]

    headers = {"x-api-key": settings.honeypot_api_key}
    passed = 0
    failed = 0

    for i, case in enumerate(test_cases, 1):
        print(f"[{i}/{len(test_cases)}] {case['name']}")
        print(f"  Message : {case['message'][:70]}...")

        # Update mock detection result for this case
        mock_result.scam_detected = True
        mock_result.matched_keywords = case["keywords"]
        mock_detector_instance.detect.return_value = mock_result

        payload = {
            "sessionId": f"llm-test-{i}-{case['name'].replace(' ', '-').lower()}",
            "message": {
                "sender": "scammer",
                "text": case["message"],
                "timestamp": "2026-02-20T16:00:00Z"
            },
            "conversationHistory": []
        }

        try:
            response = client.post("/api/honeypot", json=payload, headers=headers)
        except Exception as e:
            print(f"  FAIL  : Request raised exception: {e}\n")
            failed += 1
            continue

        if response.status_code != 200:
            print(f"  FAIL  : HTTP {response.status_code}\n")
            failed += 1
            continue

        data = response.json()

        # Strict API contract check
        if set(data.keys()) != {"status", "reply"}:
            print(f"  FAIL  : Wrong response keys: {list(data.keys())}\n")
            failed += 1
            continue

        if data["status"] != "success":
            print(f"  FAIL  : status != 'success' (got '{data['status']}')\n")
            failed += 1
            continue

        reply = data.get("reply", "")
        if not reply or len(reply) < 5:
            print(f"  FAIL  : Empty or very short reply\n")
            failed += 1
            continue

        print(f"  Reply : {reply}")
        print(f"  PASS  : Valid response received ✓\n")
        passed += 1

    print("=" * 60)
    print(f"  Results: {passed} passed, {failed} failed out of {len(test_cases)} tests")
    if failed == 0:
        print("  ✅ All tests passed! LLM is responding correctly.")
    elif passed > 0:
        print("  ⚠️  Some tests passed. Check [FALLBACK] lines in output above for failures.")
    else:
        print("  ❌ All tests failed. Check your LLM_API_KEY and LLM_MODEL in .env")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    test_llm_first_responses()
