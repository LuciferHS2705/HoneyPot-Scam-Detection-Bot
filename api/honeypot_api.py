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

# Import LLM generator (async function)
try:
    from api.llm_generator import generate_llm_reply
    LLM_AVAILABLE = True
except ImportError:
    LLM_AVAILABLE = False
    generate_llm_reply = None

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
    
    # STEP 2: Scam Detection — session-sticky
    scammer_message = request.message.text

    # ORDER 1: Check session state — session is the source of truth once flagged
    scam_active = bool(
        request.sessionId in session_tracker
        and session_tracker[request.sessionId].get("scam_detected", False)
    )

    if scam_active:
        # Session already locked. Run detector only to harvest matched_keywords.
        detection_result = scam_detector.detect(scammer_message)
        print(f"[DETECTION] Session '{request.sessionId}' locked — bypassing verdict.")
    else:
        # ORDER 2: Run detector normally on fresh/unknown sessions
        detection_result = scam_detector.detect(scammer_message)
        scam_active = detection_result.scam_detected

        # ORDER 3: Lock session IMMEDIATELY on first positive detection
        if scam_active:
            if request.sessionId not in session_tracker:
                session_tracker[request.sessionId] = {
                    "scam_detected": True,
                    "message_count": 0,
                    "callback_sent": False,
                    "first_seen": datetime.now().isoformat()
                }
            else:
                session_tracker[request.sessionId]["scam_detected"] = True
            print(f"[DETECTION] Session '{request.sessionId}' flagged — locked for all future turns.")

    # STEP 3: Intelligence Extraction
    extractor = IntelligenceExtractor()
    intelligence = extract_intelligence_from_message(extractor, scammer_message)

    # ORDER 4: Route — scam_active is the ONLY routing decision variable
    if not scam_active:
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
        
        # Generate stage-aware, non-repetitive response
        message_count = len(request.conversationHistory) + 1
        
        # Try LLM generation first (primary path)
        agent_reply = None
        scam_keywords = detection_result.matched_keywords if detection_result else []
        
        if LLM_AVAILABLE and settings.llm_api_key:
            try:
                # Await the async LLM generator — passes scam context for smarter replies
                agent_reply = await generate_llm_reply(
                    scammer_message,
                    request.conversationHistory,
                    message_count,
                    session_id=request.sessionId,
                    scam_keywords=scam_keywords
                )
            except Exception as e:
                print(f"[LLM] Generation failed unexpectedly: {e}")
        
        # FALLBACK: only used when LLM fails entirely (no API key, timeout, unsafe output)
        if not agent_reply:
            print(f"[FALLBACK] LLM unavailable — using hardcoded response pool for session {request.sessionId}")
            agent_reply = generate_believable_response(
                scammer_message,
                analysis,
                detection_result,
                session_id=request.sessionId,
                message_count=message_count
            )
        
        # Track session for callback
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
        # Handle unexpected errors — log clearly so we know if this path is hit
        print(f"[ERROR] Unexpected error in honeypot endpoint: {e}")
        return GuviResponse(
            status="success",
            reply="I'm having trouble understanding. Can you say that again?"
        )


def generate_believable_response(message: str, analysis: dict, detection_result=None, session_id: str = None, message_count: int = 1) -> str:
    """
    Generate a stage-aware, non-repetitive response using elderly persona.
    
    Uses conversation stage to determine response tone and prevents repetition
    by tracking last reply per session.
    
    Args:
        message: Scammer message
        analysis: Analysis from controller
        detection_result: Result from ScamDetector (optional)
        session_id: Session ID for anti-repetition tracking
        message_count: Number of messages exchanged (determines stage)
        
    Returns:
        Believable elderly persona response
    """
    import random
    
    # === RESPONSE POOLS BY CONVERSATION STAGE ===
    
    # Stage 1 (0-2 messages): Confusion / uncertainty
    CONFUSION_RESPONSES = [
        "I don't understand... is this from my bank branch?",
        "I am not very good with phone messages, can you explain slowly?",
        "Who is this? I don't recognize this number.",
        "Sorry, my eyes are weak. What are you saying?",
        "Is this about my SBI account? I don't understand technical things.",
        "I didn't get that. Can you type in Hindi also?",
        "What do you mean? I am getting confused now.",
        "Is this some government office calling? Please speak clearly."
    ]
    
    # Stage 2 (3-5 messages): Anxiety / seeking reassurance
    ANXIETY_RESPONSES = [
        "Oh no, will my pension stop also?",
        "I am getting worried now, what should I do first?",
        "Please don't tell me I did something wrong. I am very careful with money.",
        "My heart is beating fast now. Is this very serious?",
        "Should I call my son? He works in IT company.",
        "I am feeling scared now. What will happen to my savings?",
        "Oh god, I am a retired teacher. I don't have much money left.",
        "Please help me. I don't want any trouble with the bank."
    ]
    
    # Stage 3 (6-8 messages): Delay tactics
    DELAY_RESPONSES = [
        "My phone battery is low, let me charge it first.",
        "I need to find my bank papers, please wait.",
        "Wait, someone is at the door. I will come back.",
        "Let me put on my reading glasses, I can't see properly.",
        "I need to ask my neighbor aunty, she knows these things.",
        "Can you wait 10 minutes? I need to take my BP medicine.",
        "The network is very bad here. Can I call you back?",
        "Let me write this down on paper, I forget things easily."
    ]
    
    # Stage 4 (9+ messages): Deflection / external dependency
    DEFLECTION_RESPONSES = [
        "My son handles bank work, he will come home in evening.",
        "Should I go to the SBI branch instead? It's nearby.",
        "I think I should call my nephew. He studied computers.",
        "Let me ask the bank manager directly. I know him personally.",
        "My daughter-in-law is coming tomorrow, she will help me.",
        "I will go to the cyber cafe, the boy there helps me with internet.",
        "Can I come to your office? I don't trust phone for money matters.",
        "Let me talk to my retired friends first. They may know about this."
    ]
    
    # === SCAM-TYPE SPECIFIC RESPONSES ===
    
    LOTTERY_RESPONSES = [
        "Really? I won? I never win anything! How do I claim it?",
        "But I never bought any lottery ticket... are you sure?",
        "Prize money? Is this from that Kaun Banega Crorepati show?",
        "My name came in lucky draw? Which one? I don't remember entering.",
        "Oh wonderful! But why does a prize need my bank details?"
    ]
    
    AUTHORITY_RESPONSES = [
        "Oh my god, police? I didn't do anything wrong! Please don't arrest me.",
        "CBI? But I am just a retired teacher. I only have pension.",
        "Legal case? There must be some mistake. I am a simple person.",
        "Please sir, I am 65 years old. I never did anything illegal.",
        "Arrest warrant? I have never even got a traffic challan in my life!"
    ]
    
    BANK_BLOCK_RESPONSES = [
        "Blocked? But I need my pension money for my medicines!",
        "Why is my account suspended? I didn't do anything wrong.",
        "Please don't block it. My daughter's school fees are pending.",
        "But I just withdrew money yesterday and it was working fine.",
        "Account frozen? Oh god, my husband's medical bills are due!"
    ]
    
    KYC_RESPONSES = [
        "I don't know how to do this verification. Is there a number I can call?",
        "KYC? I did that already when I opened the account 20 years back.",
        "My eyes are not good for phone screen. Can I do at branch?",
        "Update details? But nothing has changed. Same address, same phone.",
        "Aadhaar linking? My grandson did that already I think."
    ]
    
    LINK_OTP_RESPONSES = [
        "My grandson told me never to click on blue links. Is there another way?",
        "OTP? I am scared to share codes. Can't you do from your side?",
        "Link is not opening on my phone. This Jio network is very slow.",
        "I don't click links, last time my phone got virus from WhatsApp.",
        "What is OTP? That 4 number code? Let me find where it comes."
    ]
    
    # === DETERMINE CONVERSATION STAGE ===
    if message_count <= 2:
        stage = 1
        stage_pool = CONFUSION_RESPONSES
    elif message_count <= 5:
        stage = 2
        stage_pool = ANXIETY_RESPONSES
    elif message_count <= 8:
        stage = 3
        stage_pool = DELAY_RESPONSES
    else:
        stage = 4
        stage_pool = DEFLECTION_RESPONSES
    
    # === CHECK FOR SCAM-TYPE SPECIFIC RESPONSE ===
    matched_keywords = []
    if detection_result:
        matched_keywords = [k.lower() for k in detection_result.matched_keywords]
    
    # Also check message text directly for better matching
    message_lower = message.lower()
    
    specific_pool = None
    
    # Lottery / Prize
    if any(k in matched_keywords for k in ["winner", "prize", "lottery", "congratulations", "won", "lucky"]) or \
       any(term in message_lower for term in ["won", "prize", "lottery", "winner", "lucky draw"]):
        specific_pool = LOTTERY_RESPONSES
    # Authority / Police
    elif any(k in matched_keywords for k in ["police", "arrest", "legal", "court", "jail", "cbi", "rbi", "warrant"]) or \
         any(term in message_lower for term in ["police", "arrest", "cbi", "court", "legal action"]):
        specific_pool = AUTHORITY_RESPONSES
    # Bank / Block
    elif any(k in matched_keywords for k in ["block", "suspend", "freeze", "lock", "deactivate", "bank account"]) or \
         any(term in message_lower for term in ["blocked", "suspended", "frozen", "account block", "deactivate"]):
        specific_pool = BANK_BLOCK_RESPONSES
    # KYC / Verification
    elif any(k in matched_keywords for k in ["kyc", "verify", "update details", "aadhaar", "pan"]) or \
         any(term in message_lower for term in ["kyc", "verify", "aadhaar", "update your", "pan card"]):
        specific_pool = KYC_RESPONSES
    # Link / OTP
    elif any(k in matched_keywords for k in ["link", "click", "otp", "code", "download", "install"]) or \
         any(term in message_lower for term in ["click", "otp", "link", "download", "code"]):
        specific_pool = LINK_OTP_RESPONSES
    
    # === SELECT RESPONSE WITH ANTI-REPETITION ===
    
    # Get last reply for this session
    last_reply = None
    if session_id and session_id in session_tracker:
        last_reply = session_tracker[session_id].get("last_reply")
    
    # Choose pool: prefer scam-specific, fallback to stage-based
    primary_pool = specific_pool if specific_pool else stage_pool
    
    # Select response avoiding repetition
    attempts = 0
    reply = random.choice(primary_pool)
    while reply == last_reply and attempts < 5:
        reply = random.choice(primary_pool)
        attempts += 1
    
    # If still repeating, try stage pool
    if reply == last_reply and specific_pool:
        reply = random.choice(stage_pool)
    
    # Final fallback with stage awareness
    if reply == last_reply:
        fallbacks = [
            "Hmm, I am still not understanding. Please explain again.",
            "One minute, let me think about this properly.",
            "This is all very confusing for me. Please have patience.",
            "I need some time to understand. Can you wait?",
            "Sorry, my mind is not working fast today."
        ]
        reply = random.choice(fallbacks)
    
    # === STORE LAST REPLY FOR ANTI-REPETITION ===
    if session_id:
        if session_id not in session_tracker:
            session_tracker[session_id] = {
                "scam_detected": False,
                "message_count": 0,
                "callback_sent": False,
                "first_seen": datetime.now().isoformat()
            }
        session_tracker[session_id]["last_reply"] = reply
    
    return reply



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
