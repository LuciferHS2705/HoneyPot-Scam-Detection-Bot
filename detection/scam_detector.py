"""
Scam Detection Module (STEP 1)

Detects scam intent using urgency-based keyword logic without LLM.
Rule: If ≥2 urgency indicators appear → scamDetected = true
"""

from typing import List, Dict
from dataclasses import dataclass


@dataclass
class ScamDetectionResult:
    """Result of scam detection."""
    scam_detected: bool
    matched_keywords: List[str]
    confidence: float
    reasoning: str


class ScamDetector:
    """
    Keyword-based scam detection without LLM dependency.
    
    Uses urgency and threat indicators to detect potential scams.
    """
    
    # Urgency and threat keywords that indicate scam attempts
    URGENCY_KEYWORDS = [
        # Account threat keywords
        "urgent",
        "immediately",
        "immediate action",
        "account blocked",
        "account suspend",
        "will be blocked",
        "will be suspended",
        "account freeze",
        "account locked",
        
        # Verification/KYC keywords
        "verify now",
        "verify immediately",
        "update kyc",
        "kyc pending",
        "kyc verification",
        "verify your account",
        "confirm your identity",
        
        # Banking/payment keywords
        "upi",
        "bank will block",
        "bank account",
        "debit card",
        "credit card",
        "atm card",
        "net banking",
        
        # Action pressure keywords
        "act now",
        "within 24 hours",
        "limited time",
        "expire",
        "expiring soon",
        "last chance",
        "final notice",
        "action required",
        
        # Authority impersonation
        "rbi",
        "reserve bank",
        "income tax",
        "customs",
        "government",
        "police",
        "legal action",
        
        # Phishing indicators
        "click here",
        "link",
        "update details",
        "confirm details",
        "provide information",
        "send otp",
        "share otp",
        "otp",
        
        # Legal / authority threat keywords
        "arrest",
        "arrested",
        "arrest warrant",
        "warrant",
        "cbi",
        "fir",
        "case registered",
        "case against",
        "money laundering",
        "legal notice",
        "cyber crime",
        "aadhaar",
        "flagged",
        
        # Money transfer keywords
        "transfer",
        "transfer amount",
        "send money",
        "deposit",
        "pay now",
        "payment required",
        
        # Cooperation pressure
        "cooperate",
        "cooperation",
        "non-cooperation",
        "section 420",
        "ipc",
        "recording this call",
    ]
    
    # Additional suspicious patterns
    SUSPICIOUS_PATTERNS = [
        "congratulations",
        "winner",
        "won",
        "prize",
        "lottery",
        "refund",
        "reward",
        "cashback",
        "free",
    ]
    
    def __init__(self, threshold: int = 2):
        """
        Initialize scam detector.
        
        Args:
            threshold: Minimum number of keyword matches to flag as scam (default: 2)
        """
        self.threshold = threshold
    
    def detect(self, text: str) -> ScamDetectionResult:
        """
        Detect if a message is a scam attempt.
        
        Args:
            text: The message text to analyze
            
        Returns:
            ScamDetectionResult with detection outcome and matched keywords
        """
        if not text or not text.strip():
            return ScamDetectionResult(
                scam_detected=False,
                matched_keywords=[],
                confidence=0.0,
                reasoning="Empty message"
            )
        
        # Convert to lowercase for case-insensitive matching
        text_lower = text.lower()
        
        # Find all matched keywords
        matched = []
        for keyword in self.URGENCY_KEYWORDS:
            if keyword in text_lower:
                matched.append(keyword)
        
        # Check suspicious patterns (lower weight)
        suspicious_matched = []
        for pattern in self.SUSPICIOUS_PATTERNS:
            if pattern in text_lower:
                suspicious_matched.append(pattern)
        
        # Calculate total matches
        total_matches = len(matched) + (len(suspicious_matched) * 0.5)
        
        # Determine if scam based on threshold
        is_scam = total_matches >= self.threshold
        
        # Calculate confidence (0.0 to 1.0)
        if is_scam:
            # Higher confidence with more matches
            confidence = min(0.5 + (total_matches * 0.1), 0.95)
        else:
            confidence = total_matches * 0.2
        
        # Generate reasoning
        all_matched = matched + suspicious_matched
        if is_scam:
            reasoning = f"Detected {len(matched)} urgency indicators and {len(suspicious_matched)} suspicious patterns"
        else:
            reasoning = f"Only {len(matched)} urgency indicators found (threshold: {self.threshold})"
        
        return ScamDetectionResult(
            scam_detected=is_scam,
            matched_keywords=all_matched[:10],  # Limit to first 10 matches
            confidence=round(confidence, 2),
            reasoning=reasoning
        )
    
    def get_detection_summary(self, result: ScamDetectionResult) -> Dict:
        """
        Get a formatted summary of detection results.
        
        Args:
            result: ScamDetectionResult to summarize
            
        Returns:
            Dictionary with formatted detection data
        """
        return {
            "scamDetected": result.scam_detected,
            "matchedKeywords": result.matched_keywords,
            "confidence": result.confidence,
            "reasoning": result.reasoning
        }


# Convenience function for quick detection
def detect_scam(text: str, threshold: int = 2) -> Dict:
    """
    Quick scam detection function.
    
    Args:
        text: Message text to check
        threshold: Minimum keyword matches (default: 2)
        
    Returns:
        Detection result dictionary
    """
    detector = ScamDetector(threshold=threshold)
    result = detector.detect(text)
    return detector.get_detection_summary(result)


# Example usage
if __name__ == "__main__":
    # Test cases
    test_messages = [
        "Hello, how are you?",
        "Your account will be blocked. Verify now using this link.",
        "URGENT: Your UPI account suspended. Update KYC immediately or bank will block.",
        "Congratulations! You won a prize. Click here.",
    ]
    
    detector = ScamDetector()
    
    for msg in test_messages:
        result = detector.detect(msg)
        print(f"\nMessage: {msg}")
        print(f"Scam: {result.scam_detected}")
        print(f"Keywords: {result.matched_keywords}")
        print(f"Confidence: {result.confidence}")
        print(f"Reasoning: {result.reasoning}")
