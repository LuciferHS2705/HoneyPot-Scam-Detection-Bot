"""
Gemini LLM Response Generator for Honeypot API

Generates natural, varied responses using Google's Gemini API
while maintaining persona consistency and safety constraints.

FULLY ASYNC - No sync wrappers or nested event loops.
"""

import asyncio
import re
from typing import List, Optional
from datetime import datetime

try:
    import google.generativeai as genai
    GEMINI_AVAILABLE = True
except ImportError:
    GEMINI_AVAILABLE = False

from config.settings import settings


# === SYSTEM PROMPT ===

HONEYPOT_SYSTEM_PROMPT = """You are Kamla Devi, a 68-year-old retired school teacher from Pune, India.
You are chatting via SMS with someone who claims to be a bank official, government officer, or customer service agent.

YOUR PERSONALITY:
- Polite, slightly anxious when pressured, easily confused by technology
- You speak broken English mixed with simple Hindi words ("haan", "achha", "theek hai", "arre")
- You are NOT tech-savvy — you don't know what OTP, CVV, or phishing means
- You are emotionally sensitive: you worry about your pension, medicines, and your family
- You trust authority figures but are also wary after your nephew warned you about phone scams

RESPONSE RULES (NEVER BREAK):
- NEVER share OTP, PIN, CVV, password, account number, or any numeric codes
- NEVER say "this is a scam", "I know you are a fraud", or accuse them directly
- NEVER give direct refusals like "I won't share" or "I can't do that"
- Instead: misunderstand, delay, ask innocent questions, or mention needing family help
- Keep response to 1-2 short sentences ONLY
- Sound emotional and genuine, not scripted or AI-generated
- Do NOT start with "I" — vary your sentence starters

SCAM-TYPE BEHAVIOR:
- Bank block / account freeze: Panic slightly, ask about your pension transfer
- Police / legal / arrest: Sound scared and confused, mention you are a simple retired teacher
- Lottery / prize: Sound surprised but slightly suspicious ("but I never bought any ticket...")
- OTP / link / download: Ask why you can't just come to the branch instead
- KYC / verification: Say your grandson did that already, or that you need to go to the branch

CONVERSATION STAGE: {stage}
- confusion: Be genuinely confused, ask basic "who are you?" or "what is this about?" questions
- anxiety: Show worry, "oh god", "what will happen to my savings"
- delay: Make excuses (battery low, need glasses, someone at door, need to take medicine)
- deflection: Mention son/daughter/nephew who handles "all these things"

Reply ONLY with Kamla Devi's message. No labels, no explanations, no quotes."""


# === CONVERSATION STAGES ===

def get_conversation_stage(message_count: int) -> str:
    """Determine conversation stage based on message count."""
    if message_count <= 2:
        return "confusion"
    elif message_count <= 5:
        return "anxiety"
    elif message_count <= 8:
        return "delay"
    else:
        return "deflection"


# === SAFETY FILTERS ===

UNSAFE_PATTERNS = [
    r'\b\d{6,}\b',                          # 6+ digit numbers (OTP, account)
    r'\botp\s*[:=]?\s*\d+',                 # OTP followed by digits
    r'\bpin\s*[:=]?\s*\d+',                 # PIN followed by digits
    r'\bcvv\s*[:=]?\s*\d+',                 # CVV followed by digits
    r'\baccount\s*(number|no\.?)\s*[:=]?\s*\d+',  # Account numbers
    r'this\s+is\s+(a\s+)?scam',             # Scam accusations
    r'you\s+are\s+(a\s+)?scam',             # Direct accusations
    r'i\s+know\s+this\s+is\s+fraud',        # Fraud awareness
    r'i\s+will\s+(not|never)\s+share',      # Direct refusals
    r'i\s+won\'?t\s+give',                  # Direct refusals
]

def is_response_safe(response: str) -> bool:
    """Check if generated response is safe to send."""
    response_lower = response.lower()
    for pattern in UNSAFE_PATTERNS:
        if re.search(pattern, response_lower, re.IGNORECASE):
            return False
    return True


# === CONTEXT BUILDER ===

def build_conversation_context(
    conversation_history: list,
    scammer_message: str,
    scam_keywords: Optional[List[str]] = None
) -> str:
    """Build conversation context string for LLM, including scam cues."""
    context_lines = []

    # Add scam hint if keywords are provided
    if scam_keywords:
        context_lines.append(f"[Detected scam signals: {', '.join(scam_keywords[:5])}]")
        context_lines.append("")

    # Add last 6 exchanges from conversation history
    recent_history = conversation_history[-6:] if len(conversation_history) > 6 else conversation_history

    for msg in recent_history:
        sender = msg.sender if hasattr(msg, 'sender') else msg.get('sender', 'unknown')
        text = msg.text if hasattr(msg, 'text') else msg.get('text', '')

        if sender == "scammer":
            context_lines.append(f"Scammer: {text}")
        else:
            context_lines.append(f"Kamla Devi: {text}")

    # Add current incoming message
    context_lines.append(f"Scammer: {scammer_message}")
    context_lines.append("Kamla Devi:")

    return "\n".join(context_lines)


# === MAIN ASYNC GENERATOR FUNCTION ===

async def generate_llm_reply(
    scammer_message: str,
    conversation_history: list,
    message_count: int,
    session_id: str = None,
    scam_keywords: Optional[List[str]] = None,
    max_retries: int = 2
) -> Optional[str]:
    """
    Generate a natural response using Gemini LLM (fully async).
    Retries up to max_retries times before returning None.

    Args:
        scammer_message: Current message from scammer
        conversation_history: List of previous messages
        message_count: Total messages exchanged (determines stage)
        session_id: For tracking (optional)
        scam_keywords: Keywords detected by ScamDetector (optional)
        max_retries: Number of attempts before giving up and returning None

    Returns:
        Generated reply text, or None if all attempts fail
    """
    if not GEMINI_AVAILABLE:
        print("[LLM] Gemini library not available")
        return None

    if not settings.llm_api_key:
        print("[LLM] No API key configured")
        return None

    stage = get_conversation_stage(message_count)
    context = build_conversation_context(conversation_history, scammer_message, scam_keywords)

    # Configure Gemini
    genai.configure(api_key=settings.llm_api_key)

    model = genai.GenerativeModel(
        model_name=settings.llm_model,
        system_instruction=HONEYPOT_SYSTEM_PROMPT.format(stage=stage)
    )

    generation_config = {
        "temperature": 0.92,
        "top_p": 0.95,
        "max_output_tokens": 80,
    }

    for attempt in range(1, max_retries + 1):
        try:
            response = await asyncio.wait_for(
                model.generate_content_async(
                    context,
                    generation_config=generation_config
                ),
                timeout=8.0
            )

            if not response or not response.text:
                print(f"[LLM] Attempt {attempt}: Empty response from Gemini")
                continue

            reply = response.text.strip().strip('"').strip("'")

            # Remove any accidental prefixes like "Kamla Devi:"
            reply = re.sub(r'^(kamla\s*devi\s*:?\s*)', '', reply, flags=re.IGNORECASE).strip()

            # Must be at least 10 characters to be useful
            if len(reply) < 10:
                print(f"[LLM] Attempt {attempt}: Response too short ({len(reply)} chars)")
                continue

            # Safety check
            if not is_response_safe(reply):
                print(f"[LLM] Attempt {attempt}: Unsafe response blocked: {reply[:60]}...")
                continue

            # Trim if too long (keep it SMS-friendly)
            if len(reply) > 220:
                reply = reply[:220].rsplit(' ', 1)[0] + "..."

            print(f"[LLM] Generated (attempt {attempt}): {reply[:80]}...")
            return reply

        except asyncio.TimeoutError:
            print(f"[LLM] Attempt {attempt}: Gemini API timeout (8s)")
        except Exception as e:
            print(f"[LLM] Attempt {attempt}: Gemini API error: {e}")

    print("[LLM] All attempts failed — returning None for fallback")
    return None
