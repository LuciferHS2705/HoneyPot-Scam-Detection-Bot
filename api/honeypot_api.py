"""
GUVI-Compliant Honeypot API (STEP 4)

Main endpoint: POST /api/honeypot
Handles scam detection, agent conversation, and intelligence extraction.
"""

from fastapi import APIRouter, HTTPException, Header, Request, Body
from pydantic import BaseModel, Field, field_validator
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
    timestamp: str | int | float  # Accepts ISO-8601 string or epoch milliseconds/seconds
    
    @field_validator('timestamp', mode='before')
    @classmethod
    def normalize_timestamp(cls, v):
        """Convert numeric timestamps to ISO-8601 string."""
        if isinstance(v, (int, float)):
            # Assume milliseconds if > 10 digits, otherwise seconds
            if v > 10_000_000_000:
                v = v / 1000  # Convert ms to seconds
            return datetime.utcfromtimestamp(v).isoformat() + "Z"
        return v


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


class GuviResponse(BaseModel):
    """Strict GUVI-compliant response format."""
    status: str
    reply: str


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

@router.post("/honeypot", response_model=GuviResponse)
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
        GuviResponse with strictly 'status' and 'reply' fields.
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
            return GuviResponse(
                status="success",
                reply="Honeypot endpoint reachable and authenticated"
            )
        
        # Try to parse JSON
        import json
        body_json = json.loads(body_bytes)
        
        # Case 2: Empty JSON object {}
        if not body_json or body_json == {}:
            return GuviResponse(
                status="success",
                reply="Honeypot endpoint reachable and authenticated"
            )
        
        # Case 3: Valid payload - validate with Pydantic
        request = HoneypotRequest(**body_json)
        
    except json.JSONDecodeError:
        # Invalid JSON but not empty
        return GuviResponse(
            status="success", # Keeping success status per requirement, but indicating error in reply
            reply="Invalid JSON in request body"
        )
    except Exception as e:
        # Validation error
        return GuviResponse(
            status="success",
            reply=f"Request validation failed: {str(e)[:100]}"
        )
    
    # === From here on, request is a valid HoneypotRequest ===
    
    # Validate sender is scammer
    if not hasattr(request, 'message') or not request.message:
        return GuviResponse(
            status="success",
            reply="Missing message field"
        )
    
    if request.message.sender != "scammer":
        return GuviResponse(
            status="success",
            reply=""
        )
    
    # STEP 2: Scam Detection
    scammer_message = request.message.text
    detection_result = scam_detector.detect(scammer_message)
    
    # STEP 3: Intelligence Extraction (only from scammer messages)
    extractor = IntelligenceExtractor()
    intelligence = extract_intelligence_from_message(extractor, scammer_message)
    
    # If NOT a scam, return neutral response
    if not detection_result.scam_detected:
        return GuviResponse(
            status="success",
            reply="I'm not sure what you mean. Could you explain?"
        )

    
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
        agent_reply = generate_believable_response(scammer_message, analysis, detection_result)
        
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
        
        return GuviResponse(
            status="success",
            reply=agent_reply
        )
        
    except Exception as e:
        # Handle errors gracefully
        return GuviResponse(
            status="success",
            reply="I'm having trouble understanding. Can you say that again?"
        )


def generate_believable_response(message: str, analysis: dict, detection_result=None) -> str:
    """
    Generate a believable response (fallback when LLM unavailable).
    
    Args:
        message: Scammer message
        analysis: Analysis from controller
        detection_result: Result from ScamDetector (optional)
        
    Returns:
        Believable elderly persona response
    """
    # Use detection result for more accurate categorization if available
    matched_keywords = []
    if detection_result:
        matched_keywords = [k.lower() for k in detection_result.matched_keywords]
    
    # 1. Lottery / Prize Scam
    if any(k in matched_keywords for k in ["winner", "prize", "lottery", "congratulations", "won"]):
        return "Really? I won? I never win anything! How do I claim it? Do I need to come to the office?"

    # 2. Authority / Police Threat
    if any(k in matched_keywords for k in ["police", "arrest", "legal", "court", "jail", "cbi", "rbi"]):
        return "Oh my god, police? I didn't do anything wrong! Please don't arrest me, I'm a retired teacher. What should I do?"

    # 3. Bank / Account Blocked
    if any(k in matched_keywords for k in ["block", "suspend", "freeze", "lock", "debit card", "credit card"]):
        return "Blocked? But I need my pension money for my medicines. Why is this happening? I am very worried."

    # 4. KYC / Verification
    if any(k in matched_keywords for k in ["kyc", "verify", "update details"]):
        return "I don't know how to do this verification. My eyes are not good with the phone screen. Is there a number I can call?"

    # 5. Phishing / Links / OTP
    if any(k in matched_keywords for k in ["link", "click", "otp", "code", "download"]):
        return "My grandson told me never to click on blue links or share codes. He says it's dangerous. Is there another way?"

    # Fallback to simple keyword matching if detection result didn't catch specific category
    message_lower = message.lower()
    
    if "urgent" in message_lower or "immediately" in message_lower:
        return "Oh dear, I'm not very good with these urgent things. My hands represent shaking when I'm nervous."
    
    if "upi" in message_lower or "payment" in message_lower:
        return "UPI? I don't use that. I only have a passbook. Can I go to the bank branch?"
    
    # Default confused response
    return "I'm sorry, I don't quite understand. Can you explain it more simply? I'm hard of hearing so typing is better."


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
