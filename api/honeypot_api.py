"""
GUVI-Compliant Honeypot API (STEP 4)

Main endpoint: POST /api/honeypot
Handles scam detection, agent conversation, and intelligence extraction.
"""

from fastapi import APIRouter, HTTPException, Header, Request, Body
from pydantic import BaseModel, Field
from typing import Optional, List, Dict
from datetime import datetime
import sys
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from detection.scam_detector import ScamDetector
from agent.controller import ConversationController, Strategy
from agent.memory import MemoryManager, MessageRole
from backend.services.extraction import IntelligenceExtractor
from config.settings import settings
import os

router = APIRouter(prefix="/api", tags=["honeypot"])

# Initialize components
scam_detector = ScamDetector(threshold=2)

# Store session data (for tracking engagement)
session_tracker: Dict[str, Dict] = {}


# === GUVI Request/Response Models ===

class MessageModel(BaseModel):
    """Message structure from GUVI."""
    sender: str  # "scammer" or "agent"
    text: str
    timestamp: str  # ISO-8601


class MetadataModel(BaseModel):
    """Metadata from GUVI."""
    channel: str = "SMS"
    language: str = "English"
    locale: str = "IN"


class HoneypotRequest(BaseModel):
    """GUVI-compliant request format."""
    sessionId: str
    message: MessageModel
    conversationHistory: List[MessageModel] = []
    metadata: Optional[MetadataModel] = None


class ExtractedIntelligenceModel(BaseModel):
    """Intelligence extraction in GUVI format."""
    upiIds: List[str] = []
    phoneNumbers: List[str] = []
    phishingLinks: List[str] = []
    suspiciousKeywords: List[str] = []


class HoneypotResponse(BaseModel):
    """GUVI-compliant response format."""
    status: str
    scamDetected: bool
    agentReply: str
    extractedIntelligence: ExtractedIntelligenceModel
    sessionId: Optional[str] = None


# === Helper Functions ===

def convert_history_to_agent_format(history: List[MessageModel]) -> List[tuple]:
    """
    Convert GUVI conversation history to agent memory format.
    
    Args:
        history: List of MessageModel from GUVI
        
    Returns:
        List of (role, message, timestamp) tuples
    """
    agent_history = []
    for msg in history:
        role = MessageRole.SCAMMER if msg.sender == "scammer" else MessageRole.AGENT
        agent_history.append((role, msg.text, msg.timestamp))
    return agent_history


def extract_intelligence_from_message(extractor: IntelligenceExtractor, message: str) -> ExtractedIntelligenceModel:
    """
    Extract intelligence from scammer message in GUVI format.
    
    Args:
        extractor: IntelligenceExtractor instance
        message: Scammer message text
        
    Returns:
        ExtractedIntelligenceModel with found indicators
    """
    # Extract all indicators from this message only
    extracted = extractor.extract_all(message)
    
    # Convert to GUVI format
    upi_ids = []
    phone_numbers = []
    phishing_links = []
    suspicious_keywords = []
    
    for item in extracted:
        if item.indicator_type == "upi":
            upi_ids.append(item.value)
        elif item.indicator_type == "phone":
            phone_numbers.append(item.value)
        elif item.indicator_type == "url":
            phishing_links.append(item.value)
    
    # Extract suspicious keywords from scam detection
    detection_result = scam_detector.detect(message)
    if detection_result.scam_detected:
        suspicious_keywords = detection_result.matched_keywords
    
    return ExtractedIntelligenceModel(
        upiIds=list(set(upi_ids)),  # Deduplicate
        phoneNumbers=list(set(phone_numbers)),
        phishingLinks=list(set(phishing_links)),
        suspiciousKeywords=suspicious_keywords[:5]  # Limit to 5
    )


def update_session_tracker(session_id: str, scam_detected: bool, message_count: int):
    """
    Update session tracking for callback triggering.
    
    Args:
        session_id: Session identifier
        scam_detected: Whether scam was detected
        message_count: Total messages exchanged
    """
    if session_id not in session_tracker:
        session_tracker[session_id] = {
            "scam_detected": False,
            "message_count": 0,
            "callback_sent": False,
            "first_seen": datetime.now().isoformat()
        }
    
    session_tracker[session_id]["scam_detected"] = scam_detected or session_tracker[session_id]["scam_detected"]
    session_tracker[session_id]["message_count"] = message_count
    session_tracker[session_id]["last_seen"] = datetime.now().isoformat()


# === Main Endpoint ===

@router.post("/honeypot")
async def honeypot_endpoint(
    raw_request: Request,
    x_api_key: Optional[str] = Header(None)
):
    """
    Main GUVI-compliant honeypot endpoint.
    
    Processes incoming scam messages and returns agent responses with intelligence.
    Handles empty POST requests gracefully for health checks.
    
    Headers:
        x-api-key: API key for authentication
        
    Request Body (optional):
        sessionId: Unique session identifier
        message: Current message from scammer
        conversationHistory: Previous messages (optional)
        metadata: Channel/language info (optional)
        
    Returns:
        HoneypotResponse with agent reply and extracted intelligence
    """
    # === STEP 0: API Key validation (enforced first, before any body parsing) ===
    expected_api_key = settings.honeypot_api_key
    if x_api_key != expected_api_key:
        raise HTTPException(status_code=401, detail="Invalid API key")
    
    # === STEP 1: Parse request body safely ===
    try:
        body_bytes = await raw_request.body()
        
        # Case 1: Completely empty body (GUVI health check)
        if not body_bytes or body_bytes.strip() == b"":
            return {
                "status": "success",
                "scamDetected": False,
                "agentReply": "Honeypot endpoint reachable and authenticated",
                "extractedIntelligence": {
                    "upiIds": [],
                    "phoneNumbers": [],
                    "phishingLinks": [],
                    "suspiciousKeywords": []
                },
                "sessionId": "health-check"
            }
        
        # Try to parse JSON
        import json
        body_json = json.loads(body_bytes)
        
        # Case 2: Empty JSON object {}
        if not body_json or body_json == {}:
            return {
                "status": "success",
                "scamDetected": False,
                "agentReply": "Honeypot endpoint reachable and authenticated",
                "extractedIntelligence": {
                    "upiIds": [],
                    "phoneNumbers": [],
                    "phishingLinks": [],
                    "suspiciousKeywords": []
                },
                "sessionId": "health-check"
            }
        
        # Case 3: Valid payload - validate with Pydantic
        request = HoneypotRequest(**body_json)
        
    except json.JSONDecodeError:
        # Invalid JSON but not empty - return error
        return {
            "status": "error",
            "scamDetected": False,
            "agentReply": "Invalid JSON in request body",
            "extractedIntelligence": {
                "upiIds": [],
                "phoneNumbers": [],
                "phishingLinks": [],
                "suspiciousKeywords": []
            },
            "sessionId": "unknown"
        }
    except Exception as e:
        # Validation error (missing required fields)
        return {
            "status": "error",
            "scamDetected": False,
            "agentReply": f"Request validation failed: {str(e)[:100]}",
            "extractedIntelligence": {
                "upiIds": [],
                "phoneNumbers": [],
                "phishingLinks": [],
                "suspiciousKeywords": []
            },
            "sessionId": "unknown"
        }
    
    # === From here on, request is a valid HoneypotRequest ===
    
    # Validate sender is scammer
    if not hasattr(request, 'message') or not request.message:
        return {
            "status": "error",
            "scamDetected": False,
            "agentReply": "Missing message field",
            "extractedIntelligence": {
                "upiIds": [],
                "phoneNumbers": [],
                "phishingLinks": [],
                "suspiciousKeywords": []
            },
            "sessionId": getattr(request, 'sessionId', 'unknown')
        }
    
    if request.message.sender != "scammer":
        return {
            "status": "success",
            "scamDetected": False,
            "agentReply": "",
            "extractedIntelligence": {
                "upiIds": [],
                "phoneNumbers": [],
                "phishingLinks": [],
                "suspiciousKeywords": []
            },
            "sessionId": request.sessionId
        }
    
    # STEP 2: Scam Detection
    scammer_message = request.message.text
    detection_result = scam_detector.detect(scammer_message)
    
    # STEP 3: Intelligence Extraction (only from scammer messages)
    extractor = IntelligenceExtractor()
    intelligence = extract_intelligence_from_message(extractor, scammer_message)
    
    # If NOT a scam, return neutral response
    if not detection_result.scam_detected:
        return {
            "status": "success",
            "scamDetected": False,
            "agentReply": "I'm not sure what you mean. Could you explain?",
            "extractedIntelligence": intelligence.dict(),
            "sessionId": request.sessionId
        }

    
    # STEP 2 & 5: AI Agent Response (stateless with conversation history)
    try:
        # Initialize agent controller
        controller = ConversationController()
        
        # Restore conversation history if provided
        if request.conversationHistory:
            history_tuples = convert_history_to_agent_format(request.conversationHistory)
            for role, text, timestamp in history_tuples:
                controller.memory.add_message(role, text)
        
        # Add current scammer message
        controller.memory.add_message(MessageRole.SCAMMER, scammer_message)
        
        # Process message through agent
        prompt, analysis = controller.process_incoming_message(scammer_message)
        
        # Generate LLM response (simplified for demo - you'll integrate with LLM)
        # For now, return a believable stalling response
        agent_reply = generate_believable_response(scammer_message, analysis)
        
        # Track session for callback
        message_count = len(request.conversationHistory) + 1
        update_session_tracker(request.sessionId, True, message_count)
        
        # STEP 6: Trigger GUVI callback if threshold met
        if should_send_callback(request.sessionId):
            # Import and trigger callback
            from callback.guvi_callback import send_final_callback
            callback_data = {
                "sessionId": request.sessionId,
                "scamDetected": True,
                "totalMessagesExchanged": message_count,
                "extractedIntelligence": intelligence.dict(),
                "agentNotes": f"Scam type detected with {len(detection_result.matched_keywords)} indicators"
            }
            # Send in background (fire-and-forget)
            try:
                send_final_callback(callback_data)
                session_tracker[request.sessionId]["callback_sent"] = True
            except Exception as e:
                print(f"Callback failed: {e}")
        
        return HoneypotResponse(
            status="success",
            scamDetected=True,
            agentReply=agent_reply,
            extractedIntelligence=intelligence,
            sessionId=request.sessionId
        )
        
    except Exception as e:
        # Handle errors gracefully
        return HoneypotResponse(
            status="error",
            scamDetected=detection_result.scam_detected,
            agentReply="I'm having trouble understanding. Can you say that again?",
            extractedIntelligence=intelligence,
            sessionId=request.sessionId
        )


def generate_believable_response(message: str, analysis: dict) -> str:
    """
    Generate a believable response (fallback when LLM unavailable).
    
    Args:
        message: Scammer message
        analysis: Analysis from controller
        
    Returns:
        Believable elderly persona response
    """
    # Simple rule-based responses for common scam patterns
    message_lower = message.lower()
    
    if "urgent" in message_lower or "immediately" in message_lower:
        return "Oh dear, I'm not very good with these urgent things. What should I do?"
    
    if "account" in message_lower and "block" in message_lower:
        return "My account will be blocked? I don't understand why. I haven't done anything wrong."
    
    if "verify" in message_lower or "kyc" in message_lower:
        return "Verify my account? How do I do that? I'm not very good with computers."
    
    if "link" in message_lower or "click" in message_lower:
        return "I'm scared to click on links. My grandson told me not to. Can you help me another way?"
    
    if "upi" in message_lower or "payment" in message_lower:
        return "UPI? I don't really know how to use that. My daughter usually helps me with these things."
    
    if "otp" in message_lower or "code" in message_lower:
        return "What code? I haven't received anything. Where should I look?"
    
    # Default confused response
    return "I'm sorry, I don't quite understand. Can you explain it more simply?"


def should_send_callback(session_id: str) -> bool:
    """
    Check if GUVI callback should be sent for this session.
    
    Args:
        session_id: Session identifier
        
    Returns:
        True if callback should be sent
    """
    if session_id not in session_tracker:
        return False
    
    session = session_tracker[session_id]
    
    # Conditions: scam detected AND >= 8 messages AND not already sent
    return (
        session["scam_detected"] and
        session["message_count"] >= 8 and
        not session.get("callback_sent", False)
    )


# === Health Check ===

@router.get("/honeypot/health")
async def honeypot_health():
    """Health check for honeypot API."""
    return {
        "status": "healthy",
        "service": "honeypot-api",
        "version": "1.0.0",
        "active_sessions": len(session_tracker)
    }
