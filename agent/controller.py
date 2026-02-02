"""
Conversation Controller - The core intelligence of the honeypot agent.
Orchestrates conversation flow, decides strategies, and manages the agent.
"""

import re
import random
from typing import Tuple, Optional, List
from dataclasses import dataclass
from enum import Enum

from .memory import MemoryManager, MessageRole
from .persona import PersonaManager, ELDERLY_PERSONA
from .prompt_builder import PromptBuilder
from .response_validator import ResponseValidator


class Strategy(str, Enum):
    """Conversation strategies the agent can employ."""
    ENGAGE = "engage"
    STALL = "stall"
    DEFLECT = "deflect"
    CLARIFY = "clarify"
    CAUTION = "caution"
    TERMINATE = "terminate"


@dataclass
class AgentResponse:
    """Response from the agent including metadata."""
    message: str
    strategy_used: Strategy
    was_sanitized: bool
    metadata: dict


class ConversationController:
    """
    The core intelligence that orchestrates the honeypot conversation.
    
    Responsibilities:
    - Track conversation state
    - Decide when to stall, deflect, or clarify
    - Enforce safety rules
    - Control context size
    - Terminate if unsafe
    """
    
    # Patterns indicating scammer pressure/urgency
    PRESSURE_PATTERNS = [
        r'\b(urgent|immediately|right now|hurry|fast|quick)\b',
        r'\b(last chance|limited time|expires?|deadline)\b',
        r'\b(must|have to|need to)\b.*\b(now|immediately|today)\b',
        r'\b(or else|otherwise|consequences)\b',
        r'\b(police|arrest|legal action|court|jail)\b',
    ]
    
    # Patterns indicating sensitive requests
    SENSITIVE_REQUEST_PATTERNS = [
        r'\b(otp|one time password|verification code)\b',
        r'\b(pin|cvv|cvc|password|secret)\b',
        r'\b(bank\s+account|account\s+number)\b',
        r'\b(card\s+number|credit\s+card|debit\s+card)\b',
        r'\b(transfer|send\s+money|pay|payment)\b',
        r'\b(download|install|click)\s+(?:this|the)?\s*(?:link|app)\b',
        r'\b(anydesk|teamviewer|remote|screen\s*share)\b',
    ]
    
    # Patterns indicating authority impersonation
    AUTHORITY_PATTERNS = [
        r'\b(bank\s+(?:manager|officer|employee))\b',
        r'\b(rbi|reserve\s+bank)\b',
        r'\b(police|cyber\s*cell|crime\s*branch)\b',
        r'\b(income\s+tax|it\s+department|government)\b',
        r'\b(customer\s+(?:care|support|service))\b',
    ]
    
    def __init__(
        self,
        memory_window: int = 8,
        max_conversation_length: int = 50
    ):
        self.memory = MemoryManager(window_size=memory_window)
        self.persona_manager = PersonaManager(ELDERLY_PERSONA)
        self.prompt_builder = PromptBuilder(self.persona_manager)
        self.validator = ResponseValidator()
        
        self.max_conversation_length = max_conversation_length
        self.conversation_active = True
        
    def analyze_scammer_message(self, message: str) -> dict:
        """
        Analyze incoming scammer message for tactics and context.
        
        Returns dict with detected patterns and suggested strategy.
        """
        message_lower = message.lower()
        analysis = {
            "has_pressure": False,
            "has_urgency": False,
            "requests_sensitive": False,
            "claims_authority": False,
            "suggested_strategy": Strategy.ENGAGE,
            "detected_patterns": [],
        }
        
        # Check for pressure tactics
        for pattern in self.PRESSURE_PATTERNS:
            if re.search(pattern, message_lower):
                analysis["has_pressure"] = True
                analysis["detected_patterns"].append("pressure")
                break
        
        # Check for sensitive requests
        for pattern in self.SENSITIVE_REQUEST_PATTERNS:
            if re.search(pattern, message_lower):
                analysis["requests_sensitive"] = True
                analysis["detected_patterns"].append("sensitive_request")
                break
        
        # Check for authority claims
        for pattern in self.AUTHORITY_PATTERNS:
            if re.search(pattern, message_lower):
                analysis["claims_authority"] = True
                analysis["detected_patterns"].append("authority_claim")
                break
        
        # Determine strategy based on analysis
        analysis["suggested_strategy"] = self._determine_strategy(analysis)
        
        return analysis
    
    def _determine_strategy(self, analysis: dict) -> Strategy:
        """Determine the best strategy based on message analysis."""
        
        # High-risk: sensitive request with pressure
        if analysis["requests_sensitive"] and analysis["has_pressure"]:
            return random.choice([Strategy.DEFLECT, Strategy.CAUTION, Strategy.STALL])
        
        # Medium-risk: just sensitive request
        if analysis["requests_sensitive"]:
            return random.choice([Strategy.CLARIFY, Strategy.DEFLECT, Strategy.STALL])
        
        # Pressure without sensitive request
        if analysis["has_pressure"]:
            return random.choice([Strategy.STALL, Strategy.CLARIFY])
        
        # Authority claim
        if analysis["claims_authority"]:
            return random.choice([Strategy.CLARIFY, Strategy.CAUTION])
        
        # Default: vary between engage and stall
        state = self.memory.get_state_summary()
        if state["message_count"] > 10:
            return random.choice([Strategy.ENGAGE, Strategy.STALL, Strategy.CLARIFY])
        
        return Strategy.ENGAGE
    
    def update_state(self, analysis: dict):
        """Update conversation state based on analysis."""
        if analysis["has_pressure"]:
            self.memory.mark_pressure_detected()
        
        if analysis.get("has_urgency", False) or analysis["has_pressure"]:
            self.memory.mark_urgency_detected()
        
        if analysis["requests_sensitive"]:
            self.memory.increment_sensitive_requests()
        
        self.memory.update_strategy(analysis["suggested_strategy"].value)
    
    def build_response_prompt(self, strategy: Strategy) -> str:
        """Build the prompt for LLM response generation."""
        micro_objective = self.prompt_builder.get_strategy_objective(strategy.value)
        return self.prompt_builder.build_prompt(
            memory=self.memory,
            micro_objective=micro_objective
        )
    
    def process_incoming_message(self, message: str) -> Tuple[str, dict]:
        """
        Process an incoming scammer message and prepare for response.
        
        Args:
            message: The scammer's message
            
        Returns:
            Tuple of (prompt_for_llm, analysis_data)
        """
        # Add scammer message to memory
        self.memory.add_message(MessageRole.SCAMMER, message)
        
        # Analyze the message
        analysis = self.analyze_scammer_message(message)
        
        # Update conversation state
        self.update_state(analysis)
        
        # Check if conversation should terminate
        if self._should_terminate():
            analysis["suggested_strategy"] = Strategy.TERMINATE
        
        # Build the prompt
        prompt = self.build_response_prompt(analysis["suggested_strategy"])
        
        return prompt, analysis
    
    def process_llm_response(
        self,
        llm_response: str,
        strategy: Strategy
    ) -> AgentResponse:
        """
        Process and validate the LLM's response.
        
        Args:
            llm_response: Raw response from LLM
            strategy: Strategy that was used
            
        Returns:
            Validated and potentially sanitized AgentResponse
        """
        # Validate the response
        final_message, was_sanitized = self.validator.sanitize(llm_response)
        
        # Add agent response to memory
        self.memory.add_message(
            MessageRole.AGENT,
            final_message,
            metadata={"strategy": strategy.value, "sanitized": was_sanitized}
        )
        
        return AgentResponse(
            message=final_message,
            strategy_used=strategy,
            was_sanitized=was_sanitized,
            metadata={
                "state": self.memory.get_state_summary(),
                "validation_stats": self.validator.get_violation_stats()
            }
        )
    
    def _should_terminate(self) -> bool:
        """Check if the conversation should be terminated."""
        state = self.memory.get_state_summary()
        
        # Terminate if conversation too long
        if state["message_count"] >= self.max_conversation_length:
            return True
        
        # Terminate if too many sensitive requests
        if state["sensitive_requests"] > 10:
            return True
        
        return False
    
    def is_active(self) -> bool:
        """Check if the conversation is still active."""
        return self.conversation_active and not self._should_terminate()
    
    def get_conversation_summary(self) -> dict:
        """Get a summary of the conversation."""
        return {
            "state": self.memory.get_state_summary(),
            "history": self.memory.get_full_history(),
            "is_active": self.is_active(),
            "validation_stats": self.validator.get_violation_stats(),
        }
    
    def reset(self):
        """Reset the controller for a new conversation."""
        self.memory.reset()
        self.conversation_active = True
