"""
GUVI Callback Module (STEP 6)

Sends final results to GUVI after sufficient engagement.
Implements retry logic and session deduplication.
"""

import os
import httpx
import time
from typing import Dict, Optional
from dataclasses import dataclass
from datetime import datetime


@dataclass
class GuviCallbackData:
    """Data structure for GUVI final callback."""
    sessionId: str
    scamDetected: bool
    totalMessagesExchanged: int
    extractedIntelligence: Dict
    agentNotes: str


# Track sent callbacks to prevent duplicates
_sent_callbacks = set()


def send_final_callback(
    callback_data: Dict,
    max_retries: int = 3,
    retry_delay: float = 2.0
) -> bool:
    """
    Send final result callback to GUVI.
    
    Args:
        callback_data: Dictionary with callback data
        max_retries: Maximum retry attempts (default: 3)
        retry_delay: Delay between retries in seconds (default: 2.0)
        
    Returns:
        True if callback sent successfully, False otherwise
    """
    # Get GUVI callback URL from environment
    callback_url = os.getenv(
        "GUVI_CALLBACK_URL",
        "https://hackathon.guvi.in/api/updateHoneyPotFinalResult"
    )
    
    session_id = callback_data.get("sessionId")
    
    # Deduplication check
    if session_id in _sent_callbacks:
        print(f"⚠️  Callback already sent for session {session_id}, skipping")
        return True
    
    # Validate required fields
    required_fields = ["sessionId", "scamDetected", "totalMessagesExchanged", "extractedIntelligence"]
    for field in required_fields:
        if field not in callback_data:
            print(f"❌ Missing required field: {field}")
            return False
    
    # Prepare payload
    payload = {
        "sessionId": callback_data["sessionId"],
        "scamDetected": callback_data["scamDetected"],
        "totalMessagesExchanged": callback_data["totalMessagesExchanged"],
        "extractedIntelligence": callback_data["extractedIntelligence"],
        "agentNotes": callback_data.get("agentNotes", "Scam engagement completed"),
        "timestamp": datetime.now().isoformat()
    }
    
    # Retry logic
    last_error = None
    for attempt in range(1, max_retries + 1):
        try:
            print(f"📡 Sending GUVI callback (attempt {attempt}/{max_retries})...")
            print(f"   URL: {callback_url}")
            print(f"   Session: {session_id}")
            print(f"   Messages: {callback_data['totalMessagesExchanged']}")
            
            # Send POST request with timeout
            with httpx.Client(timeout=10.0) as client:
                response = client.post(
                    callback_url,
                    json=payload,
                    headers={
                        "Content-Type": "application/json",
                        "User-Agent": "Honeypot-API/1.0"
                    }
                )
                
                # Check response
                if response.status_code in [200, 201, 202]:
                    print(f"✅ Callback sent successfully!")
                    print(f"   Response: {response.status_code} - {response.text[:100]}")
                    
                    # Mark as sent
                    _sent_callbacks.add(session_id)
                    return True
                else:
                    last_error = f"HTTP {response.status_code}: {response.text[:200]}"
                    print(f"⚠️  Callback failed: {last_error}")
                    
        except httpx.TimeoutException as e:
            last_error = f"Timeout: {str(e)}"
            print(f"⚠️  Callback timeout: {last_error}")
            
        except httpx.RequestError as e:
            last_error = f"Request error: {str(e)}"
            print(f"⚠️  Callback request error: {last_error}")
            
        except Exception as e:
            last_error = f"Unexpected error: {str(e)}"
            print(f"⚠️  Callback unexpected error: {last_error}")
        
        # Wait before retry (except on last attempt)
        if attempt < max_retries:
            print(f"   Retrying in {retry_delay}s...")
            time.sleep(retry_delay)
            retry_delay *= 1.5  # Exponential backoff
    
    # All retries failed
    print(f"❌ Callback failed after {max_retries} attempts: {last_error}")
    return False


def reset_callback_tracking():
    """
    Reset callback tracking (for testing purposes).
    
    WARNING: Only use this in development/testing!
    """
    global _sent_callbacks
    _sent_callbacks.clear()
    print("🔄 Callback tracking reset")


def get_callback_stats() -> Dict:
    """
    Get statistics about sent callbacks.
    
    Returns:
        Dictionary with callback statistics
    """
    return {
        "total_callbacks_sent": len(_sent_callbacks),
        "session_ids": list(_sent_callbacks)
    }


# Testing function
if __name__ == "__main__":
    # Test callback with mock data
    print("🧪 Testing GUVI callback...")
    
    test_data = {
        "sessionId": "test-session-123",
        "scamDetected": True,
        "totalMessagesExchanged": 12,
        "extractedIntelligence": {
            "upiIds": ["scammer@paytm"],
            "phoneNumbers": ["9876543210"],
            "phishingLinks": ["http://fake-bank.com/verify"],
            "suspiciousKeywords": ["urgent", "verify now", "account blocked"]
        },
        "agentNotes": "Financial scam detected with urgency tactics"
    }
    
    # Send callback
    success = send_final_callback(test_data)
    
    if success:
        print("✅ Test passed!")
    else:
        print("❌ Test failed!")
    
    # Show stats
    print("\n📊 Callback Stats:")
    print(get_callback_stats())
