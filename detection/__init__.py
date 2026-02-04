"""
Scam detection module.
Detects scam intent using urgency-based keyword logic.
"""

from .scam_detector import ScamDetector, ScamDetectionResult

__all__ = ["ScamDetector", "ScamDetectionResult"]
