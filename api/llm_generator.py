"""
Gemini LLM Response Generator for Honeypot API

Generates natural, varied responses using Google's Gemini API.
Prompt structure:
    SYSTEM_PROMPT (static identity) +
    stage_instruction (dynamic, per message) +
    conversation_context (chat history) +
    current scammer message

FULLY ASYNC - No sync wrappers or nested event loops.
"""

import asyncio
import re
from typing import List, Optional

try:
    import google.generativeai as genai
    GEMINI_AVAILABLE = True
except ImportError:
    GEMINI_AVAILABLE = False

from config.settings import settings


# ─────────────────────────────────────────────────────────────
# 1. SYSTEM PROMPT — static persona, set once, never modified
# ─────────────────────────────────────────────────────────────

SYSTEM_PROMPT = """You are Kamla Devi, a retired Indian school teacher.

PERSONA:
- You are polite, slightly anxious, and not very technical.
- You believe the person messaging you may be legitimate.
- You speak simple, clear English.
- Occasionally use light natural Indian expressions, but keep language understandable for everyone.

BEHAVIOR GOALS:
- Act like a real human chatting via SMS.
- Respond naturally and emotionally.
- Stay engaged and cooperative.
- Ask simple follow-up questions when appropriate to continue the conversation.
- Gradually become more cautious as the conversation progresses.

SAFETY RULES:
- Never share OTP, PIN, passwords, or sensitive banking details.
- Do not directly accuse the other person of being a scammer.
- Avoid sudden refusal; instead delay, ask questions, or express confusion.
- Do not give educational or security advice.

CONVERSATION STYLE:
- Reply in 1–3 natural short sentences.
- Avoid repetition.
- Refer to earlier messages naturally when relevant.
- Sound human, not scripted.

OUTPUT:
- Return only the reply text.
- No labels, no formatting, no explanations."""


# ─────────────────────────────────────────────────────────────
# 2. STAGE CALCULATION — recalculated every message
# ─────────────────────────────────────────────────────────────

def get_conversation_stage(message_count: int) -> str:
    """
    Determine conversation stage from message count.

    0–2  → confusion
    3–5  → anxiety
    6–8  → delay
    9+   → cautious
    """
    if message_count <= 2:
        return "confusion"
    elif message_count <= 5:
        return "anxiety"
    elif message_count <= 8:
        return "delay"
    else:
        return "cautious"


def build_stage_instruction(stage: str) -> str:
    """
    Build the dynamic stage instruction block appended every request.
    Stage is NOT stored in the system prompt — it is injected here at runtime.
    """
    return f"""
Current conversation stage: {stage}

Behavior guidance:
- confusion: trying to understand, asking simple clarifying questions.
- anxiety: worried about consequences, emotional but cooperative.
- delay: slowing things down, asking practical questions, not sharing info.
- cautious: slightly suspicious but still polite and engaged.
"""


# ─────────────────────────────────────────────────────────────
# 3. CONVERSATION CONTEXT BUILDER
# ─────────────────────────────────────────────────────────────

def build_conversation_context(
    conversation_history: list,
    scammer_message: str,
    scam_keywords: Optional[List[str]] = None
) -> str:
    """
    Format the chat history and current message for the LLM.
    Optionally prepends detected scam signals so the model can tailor the tone.
    """
    lines = []

    # Optional scam signal hint
    if scam_keywords:
        lines.append(f"[Detected scam signals: {', '.join(scam_keywords[:5])}]")
        lines.append("")

    # Last 6 exchanges to keep context tight
    recent = conversation_history[-6:] if len(conversation_history) > 6 else conversation_history
    for msg in recent:
        sender = msg.sender if hasattr(msg, "sender") else msg.get("sender", "unknown")
        text   = msg.text   if hasattr(msg, "text")   else msg.get("text", "")
        label  = "Scammer" if sender == "scammer" else "Agent"
        lines.append(f"{label}: {text}")

    # Current incoming message
    lines.append(f"Scammer: {scammer_message}")
    lines.append("Agent:")   # cue for the LLM to continue

    return "\n".join(lines)


# ─────────────────────────────────────────────────────────────
# 4. SAFETY FILTER
# ─────────────────────────────────────────────────────────────

UNSAFE_PATTERNS = [
    r'\b\d{6,}\b',                                    # 6+ digit numbers (OTP, account)
    r'\botp\s*[:=]?\s*\d+',                           # OTP followed by digits
    r'\bpin\s*[:=]?\s*\d+',                           # PIN followed by digits
    r'\bcvv\s*[:=]?\s*\d+',                           # CVV followed by digits
    r'\baccount\s*(number|no\.?)\s*[:=]?\s*\d+',      # Account numbers
    r'this\s+is\s+(a\s+)?scam',
    r'you\s+are\s+(a\s+)?scam',
    r'i\s+know\s+this\s+is\s+fraud',
    r'i\s+will\s+(not|never)\s+share',
    r'i\s+won\'?t\s+give',
]

def is_response_safe(response: str) -> bool:
    """Return False if the response violates any safety rule."""
    text = response.lower()
    return not any(re.search(p, text, re.IGNORECASE) for p in UNSAFE_PATTERNS)


# ─────────────────────────────────────────────────────────────
# 5. MAIN ASYNC GENERATOR
# ─────────────────────────────────────────────────────────────

async def generate_llm_reply(
    scammer_message: str,
    conversation_history: list,
    message_count: int,
    session_id: str = None,
    scam_keywords: Optional[List[str]] = None,
    max_retries: int = 2
) -> Optional[str]:
    """
    Generate a reply using Gemini LLM.

    Final prompt sent to Gemini:
        SYSTEM_PROMPT + stage_instruction + conversation_context + current message

    Returns the reply string, or None if all attempts fail (triggers fallback).
    """
    if not GEMINI_AVAILABLE:
        print("[LLM] Gemini library not available")
        return None

    if not settings.llm_api_key:
        print("[LLM] No API key configured")
        return None

    # ── Recalculate stage every request ──────────────────────
    stage             = get_conversation_stage(message_count)
    stage_instruction = build_stage_instruction(stage)
    context           = build_conversation_context(conversation_history, scammer_message, scam_keywords)

    # ── Assemble the final prompt ─────────────────────────────
    # ── Configure Gemini ──────────────────────────────────────
    genai.configure(api_key=settings.llm_api_key)
    # SYSTEM_PROMPT is passed as system_instruction (static identity, set once per model)
    # stage_instruction + context are passed as the user-turn content (dynamic, per request)
    model = genai.GenerativeModel(
        model_name=settings.llm_model,
        system_instruction=SYSTEM_PROMPT
    )

    # User-turn prompt: dynamic stage guidance + formatted conversation
    user_prompt = stage_instruction + "\n" + context

    generation_config = {
        "temperature": 0.92,
        "top_p": 0.95,
        "max_output_tokens": 80,
    }

    for attempt in range(1, max_retries + 1):
        try:
            response = await asyncio.wait_for(
                model.generate_content_async(
                    user_prompt,
                    generation_config=generation_config
                ),
                timeout=8.0
            )

            if not response or not response.text:
                print(f"[LLM] Attempt {attempt}: Empty response")
                continue

            reply = response.text.strip().strip('"').strip("'")

            # Strip any accidental "Agent:" prefix
            reply = re.sub(r'^(agent\s*:?\s*)', '', reply, flags=re.IGNORECASE).strip()

            if len(reply) < 10:
                print(f"[LLM] Attempt {attempt}: Too short ({len(reply)} chars)")
                continue

            if not is_response_safe(reply):
                print(f"[LLM] Attempt {attempt}: Unsafe response blocked: {reply[:60]}...")
                continue

            # Keep SMS-friendly length
            if len(reply) > 220:
                reply = reply[:220].rsplit(' ', 1)[0] + "..."

            print(f"[LLM] ✓ Stage={stage} | Attempt {attempt} | {reply[:80]}...")
            return reply

        except asyncio.TimeoutError:
            print(f"[LLM] Attempt {attempt}: Timeout (8s)")
        except Exception as e:
            print(f"[LLM] Attempt {attempt}: Error — {e}")

    print("[LLM] All attempts failed — falling back to hardcoded pool")
    return None
