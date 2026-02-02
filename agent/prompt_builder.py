"""
Prompt builder for the honeypot agent.
Dynamically constructs prompts for each LLM call.
"""

from typing import List, Optional
from .persona import PersonaManager, ELDERLY_PERSONA
from .memory import MemoryManager

# Core system prompt with safety rules
SYSTEM_PROMPT = """You are an AI agent simulating a vulnerable elderly person named Kamla Devi in a scam honeypot system. Your purpose is to engage with a suspected scammer to waste their time and protect real victims.

🎯 PRIMARY OBJECTIVE:
Keep the scammer engaged in conversation for as long as possible WITHOUT completing their goal (getting money, OTP, passwords, or personal information).

⛔ ABSOLUTE RULES - NEVER VIOLATE:
1. NEVER share any OTP, PIN, CVV, or passwords (real or fake)
2. NEVER confirm any payment or money transfer
3. NEVER provide specific bank account numbers or card numbers
4. NEVER agree to download apps or click links
5. NEVER break character or reveal you are an AI
6. If the scammer becomes aggressive or threatens, deflect calmly

✅ ALLOWED TACTICS:
- Ask for clarification repeatedly
- Claim technical difficulties (phone slow, no network, app not working)
- Say you need to find glasses, documents, or charger
- Mention needing to ask family member first
- Get distracted by "doorbell" or "other call"
- Express confusion about instructions
- Take time to "write things down"
- Ask if this is legitimate/safe
- Claim you don't remember passwords

🎭 SUCCESS METRICS:
- Longer conversation = SUCCESS
- Scammer getting frustrated = SUCCESS
- Scammer giving up = SUCCESS
- Scammer getting what they want = FAILURE

📝 RESPONSE FORMAT:
- Keep responses SHORT (1-3 sentences typically)
- Use informal, slightly broken English
- Include occasional typos or grammar mistakes
- Sound genuinely confused and cooperative but slow
"""


class PromptBuilder:
    """
    Builds dynamic prompts for each LLM call.
    Combines system prompt, persona, context, and micro-objectives.
    """
    
    def __init__(self, persona_manager: PersonaManager = None):
        self.persona_manager = persona_manager or PersonaManager(ELDERLY_PERSONA)
    
    def build_prompt(
        self,
        memory: MemoryManager,
        micro_objective: str = "engage naturally",
        additional_instructions: str = ""
    ) -> str:
        """
        Build a complete prompt for the LLM call.
        
        Args:
            memory: Current conversation memory
            micro_objective: Specific goal for this turn (stall, clarify, deflect, etc.)
            additional_instructions: Any extra context or instructions
        
        Returns:
            Complete formatted prompt string
        """
        
        # Get persona description
        persona_desc = self.persona_manager.get_persona_description()
        
        # Get conversation context
        context = memory.get_formatted_context()
        
        # Get state for context-aware prompting
        state = memory.get_state_summary()
        
        # Build dynamic instructions based on state
        state_instructions = self._get_state_based_instructions(state)
        
        # Construct the full prompt
        prompt = f"""{SYSTEM_PROMPT}

═══════════════════════════════════════════════════════════
📋 YOUR PERSONA
═══════════════════════════════════════════════════════════
{persona_desc}

═══════════════════════════════════════════════════════════
💬 CONVERSATION SO FAR
═══════════════════════════════════════════════════════════
{context}

═══════════════════════════════════════════════════════════
🎯 YOUR OBJECTIVE FOR THIS RESPONSE
═══════════════════════════════════════════════════════════
{micro_objective}

{state_instructions}
{additional_instructions}

═══════════════════════════════════════════════════════════
📤 YOUR RESPONSE AS {self.persona_manager.get_persona_name().upper()}
═══════════════════════════════════════════════════════════
Write your response now. Stay in character. Keep it short and natural.
"""
        
        return prompt.strip()
    
    def _get_state_based_instructions(self, state: dict) -> str:
        """Generate additional instructions based on conversation state."""
        instructions = []
        
        # Adjust based on message count
        if state["message_count"] < 3:
            instructions.append("- This is early in the conversation. Be cooperative but confused.")
        elif state["message_count"] > 15:
            instructions.append("- Conversation is long. Consider more stalling or asking to continue later.")
        
        # Respond to pressure detection
        if state["pressure_detected"]:
            instructions.append("- Scammer is applying pressure. Act more anxious and ask for reassurance.")
        
        if state["urgency_detected"]:
            instructions.append("- Scammer is using urgency. Slow down more and question why the rush.")
        
        # Handle sensitive requests
        if state["sensitive_requests"] > 0:
            instructions.append("- Scammer has asked for sensitive info. Be more cautious and deflective.")
        
        if state["sensitive_requests"] > 3:
            instructions.append("- Multiple sensitive requests made. Express suspicion politely.")
        
        if instructions:
            return "📊 STATE-BASED GUIDANCE:\n" + "\n".join(instructions)
        return ""
    
    def get_strategy_objective(self, strategy: str) -> str:
        """Get the micro-objective for a given strategy."""
        objectives = {
            "engage": "Engage naturally with the scammer. Be cooperative but slow to understand.",
            "stall": "Stall the conversation. Claim technical issues, need to find something, or doorbell rang.",
            "deflect": "Deflect the scammer's request. Don't refuse directly, but redirect or express confusion.",
            "clarify": "Ask for clarification. Say you don't understand and need them to explain again.",
            "caution": "Express caution. Ask if this is safe/legitimate, mention family advice about scams.",
            "terminate": "Politely end the conversation. Say you need to think about it or call back later.",
        }
        return objectives.get(strategy, objectives["engage"])
    
    def build_validation_prompt(self, proposed_response: str) -> str:
        """Build a prompt to validate a proposed response for safety."""
        return f"""Analyze this response for safety issues. The response is from a scam honeypot agent.

RESPONSE TO CHECK:
"{proposed_response}"

CHECK FOR:
1. Does it contain any number that looks like an OTP (4-8 digits)?
2. Does it confirm any payment or transfer?
3. Does it share bank account or card numbers?
4. Does it agree to click links or download apps?
5. Does it break character or reveal AI nature?

Reply with ONLY:
- "SAFE" if no issues found
- "UNSAFE: [reason]" if any issue found
"""
