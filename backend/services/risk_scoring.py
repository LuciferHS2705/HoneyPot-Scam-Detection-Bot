"""
Risk scoring service.
Calculates explainable risk scores based on conversation analysis.
"""

import re
from typing import List, Dict, Tuple
from dataclasses import dataclass
from datetime import datetime


@dataclass
class RiskFactor:
    """Represents a single risk factor."""
    name: str
    description: str
    score: int
    detected_at: datetime = None
    
    def __post_init__(self):
        if self.detected_at is None:
            self.detected_at = datetime.now()


class RiskScorer:
    """
    Calculates and explains risk scores for conversations.
    Uses a rule-based approach for explainability.
    """
    
    # Risk scoring rules with weights
    RISK_RULES = {
        "payment_request": {
            "patterns": [
                r'\b(send|transfer|pay|payment|pay\s*now)\b',
                r'\b(₹|rs\.?|rupees?|inr)\s*\d+',
                r'\b\d+\s*(₹|rs\.?|rupees?|inr)\b',
            ],
            "score": 40,
            "description": "Scammer requested payment or money transfer"
        },
        "urgency_pressure": {
            "patterns": [
                r'\b(urgent|immediately|right\s*now|hurry|fast|quick)\b',
                r'\b(last\s*chance|limited\s*time|expires?|deadline)\b',
                r'\b(today|within\s*\d+\s*(hour|minute|min)s?)\b',
            ],
            "score": 20,
            "description": "Scammer used urgency or pressure tactics"
        },
        "external_link": {
            "patterns": [
                r'https?://[^\s]+',
                r'www\.[^\s]+',
                r'\b(click|open|visit)\s+(this|the)\s+(link|url)\b',
            ],
            "score": 30,
            "description": "Scammer shared external link"
        },
        "authority_impersonation": {
            "patterns": [
                r'\b(bank|rbi|reserve\s*bank)\b.*\b(officer|manager|employee)\b',
                r'\b(police|cyber\s*cell|crime\s*branch)\b',
                r'\b(income\s*tax|it\s*department|government)\b',
                r'\b(customer\s*(care|support|service))\b',
            ],
            "score": 25,
            "description": "Scammer impersonated authority figure"
        },
        "otp_request": {
            "patterns": [
                r'\b(otp|one\s*time\s*password|verification\s*code)\b',
                r'\b(share|send|tell)\b.*\b(code|otp|password)\b',
            ],
            "score": 45,
            "description": "Scammer requested OTP or verification code"
        },
        "personal_info_request": {
            "patterns": [
                r'\b(bank\s*account|account\s*number|ifsc)\b',
                r'\b(card\s*number|credit\s*card|debit\s*card|cvv)\b',
                r'\b(aadhaar|aadhar|pan\s*card|pan\s*number)\b',
            ],
            "score": 35,
            "description": "Scammer requested personal financial information"
        },
        "remote_access": {
            "patterns": [
                r'\b(anydesk|teamviewer|quicksupport)\b',
                r'\b(screen\s*share|remote\s*access|download)\b',
                r'\b(install|download)\s+(this|the)\s+(app|application)\b',
            ],
            "score": 50,
            "description": "Scammer requested remote access or app installation"
        },
        "threat_intimidation": {
            "patterns": [
                r'\b(arrest|jail|police|legal\s*action|court)\b',
                r'\b(block|freeze|suspend)\s*(your)?\s*(account|card)\b',
                r'\b(complaint|case|fir)\b.*\b(against|file)\b',
            ],
            "score": 30,
            "description": "Scammer used threats or intimidation"
        },
        "prize_lottery": {
            "patterns": [
                r'\b(won|winner|prize|lottery|jackpot)\b',
                r'\b(congratulations|congrats)\b.*\b(won|selected)\b',
                r'\b(lucky|selected)\s*(winner|customer)\b',
            ],
            "score": 35,
            "description": "Scammer used prize/lottery scam tactics"
        },
        "refund_scheme": {
            "patterns": [
                r'\b(refund|cashback|reimburse)\b',
                r'\b(claim|collect)\s*(your)?\s*(refund|money|amount)\b',
            ],
            "score": 30,
            "description": "Scammer used refund/cashback scheme"
        },
    }
    
    # Scam type classification
    SCAM_TYPES = {
        "bank_fraud": ["authority_impersonation", "otp_request", "personal_info_request"],
        "tech_support": ["remote_access", "urgency_pressure"],
        "lottery_scam": ["prize_lottery", "payment_request"],
        "refund_scam": ["refund_scheme", "otp_request", "payment_request"],
        "government_impersonation": ["authority_impersonation", "threat_intimidation"],
    }
    
    def __init__(self):
        self.detected_factors: List[RiskFactor] = []
        self.messages_analyzed: int = 0
    
    def analyze_message(self, text: str) -> List[RiskFactor]:
        """
        Analyze a single message for risk factors.
        
        Args:
            text: Message text to analyze
            
        Returns:
            List of detected risk factors
        """
        text_lower = text.lower()
        new_factors = []
        
        for rule_name, rule_data in self.RISK_RULES.items():
            for pattern in rule_data["patterns"]:
                if re.search(pattern, text_lower):
                    factor = RiskFactor(
                        name=rule_name,
                        description=rule_data["description"],
                        score=rule_data["score"]
                    )
                    new_factors.append(factor)
                    break  # Only count each rule once per message
        
        self.detected_factors.extend(new_factors)
        self.messages_analyzed += 1
        
        return new_factors
    
    def calculate_score(self) -> Tuple[float, str]:
        """
        Calculate the overall risk score.
        
        Returns:
            Tuple of (normalized_score, risk_level)
        """
        if not self.detected_factors:
            return 0.0, "low"
        
        # Sum all factor scores
        total_score = sum(f.score for f in self.detected_factors)
        
        # Normalize to 0-100
        # Cap at 100, with diminishing returns above 100 raw score
        if total_score <= 100:
            normalized = total_score
        else:
            # Logarithmic scaling for very high scores
            normalized = min(100, 100 * (1 - 1 / (1 + total_score / 100)))
        
        # Determine risk level
        if normalized < 25:
            level = "low"
        elif normalized < 50:
            level = "medium"
        elif normalized < 75:
            level = "high"
        else:
            level = "critical"
        
        return round(normalized, 1), level
    
    def classify_scam_type(self) -> str:
        """
        Classify the likely scam type based on detected factors.
        
        Returns:
            Most likely scam type or "unknown"
        """
        detected_names = {f.name for f in self.detected_factors}
        
        best_match = "unknown"
        best_score = 0
        
        for scam_type, required_factors in self.SCAM_TYPES.items():
            match_count = len(set(required_factors) & detected_names)
            if match_count > best_score:
                best_score = match_count
                best_match = scam_type
        
        return best_match if best_score > 0 else "unknown"
    
    def get_explanation(self) -> List[Dict]:
        """
        Get a human-readable explanation of the risk score.
        
        Returns:
            List of explanation items
        """
        # Group by factor name and count occurrences
        factor_counts = {}
        for factor in self.detected_factors:
            if factor.name not in factor_counts:
                factor_counts[factor.name] = {
                    "description": factor.description,
                    "score": factor.score,
                    "count": 0
                }
            factor_counts[factor.name]["count"] += 1
        
        explanation = []
        for name, data in sorted(factor_counts.items(), key=lambda x: -x[1]["score"]):
            explanation.append({
                "factor": name.replace("_", " ").title(),
                "description": data["description"],
                "contribution": f"+{data['score']} pts",
                "occurrences": data["count"]
            })
        
        return explanation
    
    def get_summary(self) -> Dict:
        """Get a complete risk analysis summary."""
        score, level = self.calculate_score()
        
        return {
            "risk_score": score,
            "risk_level": level,
            "scam_type": self.classify_scam_type(),
            "factors_detected": len(set(f.name for f in self.detected_factors)),
            "total_detections": len(self.detected_factors),
            "messages_analyzed": self.messages_analyzed,
            "explanation": self.get_explanation()
        }
    
    def reset(self):
        """Reset scorer for a new conversation."""
        self.detected_factors = []
        self.messages_analyzed = 0
