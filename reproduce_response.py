import sys
import os
import json
from unittest.mock import MagicMock
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, os.getcwd())

# --- MOCKING START ---
# Mock heavy ML components to ensure fast verification of API contract
try:
    # 1. Mock ScamDetector
    mock_detection_module = MagicMock()
    mock_detector_instance = MagicMock()
    # Setup detection result
    mock_result = MagicMock()
    mock_result.scam_detected = True
    mock_result.matched_keywords = ["urgent", "verify"]
    mock_detector_instance.detect.return_value = mock_result
    mock_detection_module.ScamDetector.return_value = mock_detector_instance
    sys.modules['detection.scam_detector'] = mock_detection_module
    
    # 2. Mock IntelligenceExtractor
    # We need to simulate the module structure 'backend.services.extraction'
    mock_extraction_module = MagicMock()
    mock_extractor_instance = MagicMock()
    
    # Create dummy Indicators
    mock_indicator = MagicMock()
    mock_indicator.indicator_type = "upi"
    mock_indicator.value = "scammer@upi"
    mock_extractor_instance.extract_all.return_value = [mock_indicator]
    
    mock_extraction_module.IntelligenceExtractor.return_value = mock_extractor_instance
    sys.modules['backend.services.extraction'] = mock_extraction_module

    # 3. Mock Agent Controller (optional, but good for speed)
    mock_agent_module = MagicMock()
    mock_controller_instance = MagicMock()
    mock_controller_instance.process_incoming_message.return_value = ("prompt", {"analysis": "test"})
    mock_controller_instance.memory = MagicMock()
    mock_agent_module.ConversationController.return_value = mock_controller_instance
    # Allow Strategy and MessageRole enums if needed, or just mock everything
    mock_agent_module.MessageRole.SCAMMER = "scammer"
    mock_agent_module.MessageRole.AGENT = "agent"
    sys.modules['agent.controller'] = mock_agent_module
    sys.modules['agent.memory'] = mock_agent_module # reusing for simplicity

except Exception as e:
    print(f"Mocking setup failed: {e}")
    sys.exit(1)
# --- MOCKING END ---

from fastapi.testclient import TestClient
# Import backend.main AFTER mocking
try:
    from backend.main import app
    from config.settings import settings
except ImportError as e:
    print(f"Import failed: {e}")
    print("Ensure you are running this from the project root")
    sys.exit(1)

client = TestClient(app)

def test_guvi_compliance():
    print("Locked and loaded. Testing GUVI compliance and Logic Refinement...")
    
    test_cases = [
        {
            "name": "Verification Scam",
            "message": "Hello, verify your account immediately",
            "expected_keywords": ["verify", "account"],
            "expected_snippet": "verification"
        },
        {
            "name": "Police Threat",
            "message": "This is Police. You are under arrest for illegal activity.",
            "expected_keywords": ["police", "arrest"],
            "expected_snippet": "police"
        },
        {
            "name": "Lottery Win",
            "message": "Congratulations! You won a lottery prize of 1 Crore.",
            "expected_keywords": ["won", "lottery"],
            "expected_snippet": "won"
        },
        {
            "name": "Bank Block",
            "message": "Your bank account will be blocked today.",
            "expected_keywords": ["bank", "block"],
            "expected_snippet": "Blocked"
        }
    ]
    
    headers = {"x-api-key": settings.honeypot_api_key}
    
    for case in test_cases:
        print(f"\n--- Testing Case: {case['name']} ---")
        
        # dynamic mock update
        mock_result = MagicMock()
        mock_result.scam_detected = True
        mock_result.matched_keywords = case["expected_keywords"]
        mock_detector_instance.detect.return_value = mock_result
        
        payload = {
            "sessionId": f"test-session-{case['name'].replace(' ', '-')}",
            "message": {
                "sender": "scammer",
                "text": case["message"],
                "timestamp": "2023-10-27T10:00:00Z"
            },
            "conversationHistory": []
        }
        
        try:
            response = client.post("/api/honeypot", json=payload, headers=headers)
        except Exception as e:
            print(f"Request failed: {e}")
            continue
        
        if response.status_code != 200:
            print(f"FAIL: Status code {response.status_code}")
            continue
            
        data = response.json()
        
        # STRICT COMPLIANCE CHECK
        if set(data.keys()) != {"status", "reply"}:
            print(f"FAIL: Invalid keys {data.keys()}")
            continue
            
        print(f"Reply: {data['reply']}")
        
        if case["expected_snippet"].lower() in data['reply'].lower():
            print("PASS: Reply matches expected context.")
        else:
            print(f"FAIL: Expected '{case['expected_snippet']}' in reply.")

if __name__ == "__main__":
    test_guvi_compliance()
