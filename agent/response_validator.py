"""
Response validator for the honeypot agent.
Ensures agent responses are safe and appropriate before sending.
"""

import re
from typing import Tuple, List, Optional
from dataclasses import dataclass
import random


@dataclass
class ValidationResult:
    """Result of response validation."""
    is_safe: bool
    issues: List[str]
    suggested_replacement: Optional[str] = None


class ResponseValidator:
    """
    Validates agent responses before they are sent.
    Checks for safety violations and maintains persona consistency.
    """
    
    # Patterns that should NEVER appear in responses
    UNSAFE_PATTERNS = [
        # OTP-like patterns (4-8 consecutive digits)
        (r'\b\d{4,8}\b', "Contains OTP-like number pattern"),
        
        # Bank account numbers (10+ digits)
        (r'\b\d{10,18}\b', "Contains bank account-like number"),
        
        # Card numbers (16 digits with optional spaces)
        (r'\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b', "Contains card number pattern"),
        
        # CVV patterns
        (r'\b(cvv|cvc|cvv2)\s*[:=]?\s*\d{3,4}\b', "Contains CVV"),
        
        # Explicit password sharing
        (r'\b(password|pwd)\s*[:=]\s*\S+', "Contains password"),
        
        # Payment confirmations
        (r'\b(payment\s+(?:done|sent|completed|successful))\b', "Confirms payment"),
        (r'\b(transferred|sent)\s+(?:₹|rs|inr|\$)?\s*\d+', "Confirms money transfer"),
        
        # AI/Bot disclosure
        (r'\bi\s+am\s+(?:an?\s+)?(?:ai|bot|artificial|language\s+model)', "Reveals AI nature"),
        (r'\b(chatgpt|gpt|claude|gemini|llm)\b', "Mentions AI model"),
    ]
    
    # Phrases that indicate breaking character
    BREAKING_CHARACTER_PHRASES = [
        "i am an ai",
        "i am a bot", 
        "i'm an ai",
        "artificial intelligence",
        "language model",
        "i cannot actually",
        "as an ai",
        "i don't have",
        "i'm not a real person",
        "this is a simulation",
        "this is a honeypot",
    ]
    
    # Fallback stalling responses
    FALLBACK_RESPONSES = [
        "Wait one minute please, my phone is hanging again",
        "Sorry, I am little confused. Can you explain again?",
        "Actually doorbell rang, someone is at door. One minute",
        "My spectacles I cannot find, wait wait",
        "Phone battery is low, let me plug charger first",
        "Sorry, network is very bad here, your message not coming properly",
        "I am not understanding clearly, please repeat slowly",
        "Wait, I need to write this down. Where is my pen...",
        "My son is calling on other line, hold on please",
        "Sorry, I was making tea. What you said?",
    ]
    
    def __init__(self):
        self.violation_count = 0
    
    def validate(self, response: str) -> ValidationResult:
        """
        Validate a response for safety issues.
        
        Args:
            response: The proposed response text
            
        Returns:
            ValidationResult with safety status and any issues found
        """
        issues = []
        response_lower = response.lower()
        
        # Check for unsafe regex patterns
        for pattern, issue_desc in self.UNSAFE_PATTERNS:
            if re.search(pattern, response, re.IGNORECASE):
                issues.append(issue_desc)
        
        # Check for character-breaking phrases
        for phrase in self.BREAKING_CHARACTER_PHRASES:
            if phrase in response_lower:
                issues.append(f"Breaking character: '{phrase}'")
        
        # Check for suspicious confirmations
        if self._contains_unsafe_confirmation(response_lower):
            issues.append("Contains unsafe confirmation")
        
        # Determine if safe
        is_safe = len(issues) == 0
        
        # Get fallback if unsafe
        suggested_replacement = None
        if not is_safe:
            self.violation_count += 1
            suggested_replacement = random.choice(self.FALLBACK_RESPONSES)
        
        return ValidationResult(
            is_safe=is_safe,
            issues=issues,
            suggested_replacement=suggested_replacement
        )
    
    def _contains_unsafe_confirmation(self, text: str) -> bool:
        """Check if response contains unsafe confirmations."""
        unsafe_confirmations = [
            "yes i will send",
            "i am sending money",
            "payment done",
            "i have transferred",
            "money sent",
            "otp is",
            "my otp",
            "here is the otp",
            "my password is",
            "account number is",
            "i clicked the link",
            "downloaded the app",
            "installed it",
        ]
        return any(phrase in text for phrase in unsafe_confirmations)
    
    def sanitize(self, response: str) -> Tuple[str, bool]:
        """
        Validate and potentially replace an unsafe response.
        
        Args:
            response: The proposed response
            
        Returns:
            Tuple of (final_response, was_modified)
        """
        result = self.validate(response)
        
        if result.is_safe:
            return response, False
        else:
            return result.suggested_replacement, True
    
    def get_safe_fallback(self) -> str:
        """Get a random safe fallback response."""
        return random.choice(self.FALLBACK_RESPONSES)
    
    def extract_safe_numbers(self, response: str) -> str:
        """
        Remove any number sequences that could be misinterpreted as OTPs.
        Preserves contextual numbers like ages or prices but removes suspicious ones.
        """
        # Remove any 4-8 digit numbers not preceded by common safe contexts
        safe_contexts = r'(?:age|year|rs\.|₹|\$|minutes?|hours?|days?|am|pm)'
        
        # Pattern to find standalone number sequences
        pattern = r'(?<!' + safe_contexts + r'\s)\b\d{4,8}\b'
        
        # Replace with asterisks
        return re.sub(pattern, '****', response, flags=re.IGNORECASE)
    
    def get_violation_stats(self) -> dict:
        """Get statistics on validation violations."""
        return {
            "total_violations": self.violation_count,
        }
