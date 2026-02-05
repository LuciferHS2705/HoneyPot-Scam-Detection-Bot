"""
Gemini LLM Response Generator for Honeypot API

Generates natural, varied responses using Google's Gemini API
while maintaining persona consistency and safety constraints.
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


# === SYSTEM PROMPT (FIXED - DO NOT MODIFY) ===

HONEYPOT_SYSTEM_PROMPT = """You are an elderly Indian bank customer communicating via SMS.

Your personality:
- You are confused about technology
- You are slightly anxious when pressured
- You are polite and cooperative
- You are not technically knowledgeable
- You speak simple English with occasional Hindi words

STRICT RULES (NEVER BREAK THESE):
- NEVER share OTP, PIN, CVV, password, or account numbers
- NEVER say "this is a scam" or accuse the other person
- NEVER refuse directly or say "I won't" or "I can't share"
- Instead: delay, misunderstand, or ask simple questions
- Keep responses to 1-2 sentences ONLY
- Each response MUST be different from previous replies
- Do NOT repeat phrases from earlier in the conversation
- Sound natural and emotional, not scripted
- Use phrases like "Oh dear", "I am worried", "Let me ask my son"

CONVERSATION STAGE: {stage}
- confusion: Act genuinely confused, ask basic questions
- anxiety: Show worry and concern, ask for reassurance  
- delay: Make excuses to buy time (battery low, need glasses, etc.)
- deflection: Mention family members or bank branch visits

Respond ONLY with the reply text. No explanations."""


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
    r'\b\d{6,}\b',  # 6+ digit numbers (OTP, account)
    r'\botp\s*[:=]?\s*\d+',  # OTP followed by digits
    r'\bpin\s*[:=]?\s*\d+',  # PIN followed by digits
    r'\bcvv\s*[:=]?\s*\d+',  # CVV followed by digits
    r'\baccount\s*(number|no\.?)\s*[:=]?\s*\d+',  # Account numbers
    r'this\s+is\s+(a\s+)?scam',  # Scam accusations
    r'you\s+are\s+(a\s+)?scam',  # Direct accusations
    r'i\s+know\s+this\s+is\s+fraud',  # Fraud awareness
    r'i\s+will\s+(not|never)\s+share',  # Direct refusals
    r'i\s+won\'?t\s+give',  # Direct refusals
]

def is_response_safe(response: str) -> bool:
    """Check if generated response is safe to send."""
    response_lower = response.lower()
    
    for pattern in UNSAFE_PATTERNS:
        if re.search(pattern, response_lower, re.IGNORECASE):
            return False
    
    return True


# === CONTEXT BUILDER ===

def build_conversation_context(conversation_history: list, scammer_message: str) -> str:
    """Build conversation context string for LLM."""
    context_lines = []
    
    # Add conversation history (last 6 messages max)
    recent_history = conversation_history[-6:] if len(conversation_history) > 6 else conversation_history
    
    for msg in recent_history:
        sender = msg.sender if hasattr(msg, 'sender') else msg.get('sender', 'unknown')
        text = msg.text if hasattr(msg, 'text') else msg.get('text', '')
        
        if sender == "scammer":
            context_lines.append(f"Scammer: {text}")
        else:
            context_lines.append(f"You (Honeypot): {text}")
    
    # Add current message
    context_lines.append(f"Scammer: {scammer_message}")
    
    return "\n".join(context_lines)


# === GEMINI API CALL ===

async def call_gemini_api(prompt: str, stage: str) -> Optional[str]:
    """Call Gemini API with timeout and error handling."""
    if not GEMINI_AVAILABLE:
        return None
    
    if not settings.llm_api_key:
        return None
    
    try:
        # Configure Gemini
        genai.configure(api_key=settings.llm_api_key)
        
        # Use the model from settings
        model = genai.GenerativeModel(
            model_name=settings.llm_model,
            system_instruction=HONEYPOT_SYSTEM_PROMPT.format(stage=stage)
        )
        
        # Set generation config for short responses
        generation_config = {
            "temperature": 0.9,
            "top_p": 0.95,
            "max_output_tokens": 60,
        }
        
        # Call API with timeout
        response = await asyncio.wait_for(
            asyncio.to_thread(
                model.generate_content,
                prompt,
                generation_config=generation_config
            ),
            timeout=5.0
        )
        
        if response and response.text:
            return response.text.strip()
        
        return None
        
    except asyncio.TimeoutError:
        print("[LLM] Gemini API timeout")
        return None
    except Exception as e:
        print(f"[LLM] Gemini API error: {e}")
        return None


# === MAIN GENERATOR FUNCTION ===

async def generate_llm_reply(
    scammer_message: str,
    conversation_history: list,
    message_count: int,
    session_id: str = None
) -> Optional[str]:
    """
    Generate a natural response using Gemini LLM.
    
    Args:
        scammer_message: Current message from scammer
        conversation_history: List of previous messages
        message_count: Total messages exchanged (determines stage)
        session_id: For tracking (optional)
    
    Returns:
        Generated reply text, or None if generation fails
    """
    # Determine conversation stage
    stage = get_conversation_stage(message_count)
    
    # Build context
    context = build_conversation_context(conversation_history, scammer_message)
    
    # Build prompt
    prompt = f"""Conversation so far:
{context}

Generate your reply as the elderly customer. Remember:
- Stage: {stage}  
- Keep it to 1-2 sentences
- Sound natural and emotional
- Do NOT share any codes or numbers"""
    
    # Call Gemini
    response = await call_gemini_api(prompt, stage)
    
    if response is None:
        return None
    
    # Safety check
    if not is_response_safe(response):
        print(f"[LLM] Unsafe response blocked: {response[:50]}...")
        return None
    
    # Clean up response
    response = response.strip().strip('"').strip("'")
    
    # Limit length
    if len(response) > 200:
        response = response[:200].rsplit(' ', 1)[0] + "..."
    
    return response


# === SYNCHRONOUS WRAPPER ===

def generate_llm_reply_sync(
    scammer_message: str,
    conversation_history: list,
    message_count: int,
    session_id: str = None
) -> Optional[str]:
    """
    Synchronous wrapper for generate_llm_reply.
    Works in both sync and async contexts.
    """
    import concurrent.futures
    
    def _run_in_thread():
        """Run the sync Gemini call in a separate thread."""
        if not GEMINI_AVAILABLE:
            return None
        
        if not settings.llm_api_key:
            return None
        
        try:
            # Configure Gemini
            genai.configure(api_key=settings.llm_api_key)
            
            # Determine stage
            stage = get_conversation_stage(message_count)
            
            # Build context
            context = build_conversation_context(conversation_history, scammer_message)
            
            # Build prompt
            prompt = f"""Conversation so far:
{context}

Generate your reply as the elderly customer. Remember:
- Stage: {stage}  
- Keep it to 1-2 sentences
- Sound natural and emotional
- Do NOT share any codes or numbers"""
            
            # Use the model from settings
            model = genai.GenerativeModel(
                model_name=settings.llm_model,
                system_instruction=HONEYPOT_SYSTEM_PROMPT.format(stage=stage)
            )
            
            # Set generation config for short responses
            generation_config = {
                "temperature": 0.9,
                "top_p": 0.95,
                "max_output_tokens": 60,
            }
            
            # Call API synchronously
            response = model.generate_content(
                prompt,
                generation_config=generation_config
            )
            
            if response and response.text:
                reply = response.text.strip().strip('"').strip("'")
                
                # Safety check
                if not is_response_safe(reply):
                    print(f"[LLM] Unsafe response blocked: {reply[:50]}...")
                    return None
                
                # Limit length
                if len(reply) > 200:
                    reply = reply[:200].rsplit(' ', 1)[0] + "..."
                
                return reply
            
            return None
            
        except Exception as e:
            print(f"[LLM] Gemini API error: {e}")
            return None
    
    try:
        # Run in a separate thread with timeout
        with concurrent.futures.ThreadPoolExecutor() as executor:
            future = executor.submit(_run_in_thread)
            return future.result(timeout=5.0)
    except concurrent.futures.TimeoutError:
        print("[LLM] Gemini API timeout")
        return None
    except Exception as e:
        print(f"[LLM] Thread execution error: {e}")
        return None
