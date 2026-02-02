"""
Intelligence extraction service.
Extracts phone numbers, UPI IDs, URLs, and other indicators from scammer messages.
"""

import re
from typing import List, Dict, Optional
from dataclasses import dataclass
from datetime import datetime
import uuid


@dataclass
class ExtractedItem:
    """Represents an extracted indicator."""
    indicator_type: str
    value: str
    confidence: float
    context: Optional[str] = None


class IntelligenceExtractor:
    """
    Extracts scam indicators from conversation messages.
    Uses regex patterns for reliable extraction without LLM dependency.
    """
    
    # Phone number patterns (Indian format)
    PHONE_PATTERNS = [
        # With country code
        r'(?:\+91[\s-]?)?[6-9]\d{9}',
        # With leading 0
        r'0[6-9]\d{9}',
        # Formatted
        r'(?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}',
    ]
    
    # UPI ID patterns
    UPI_PATTERNS = [
        r'[a-zA-Z0-9._-]+@[a-zA-Z]{2,}',  # Standard UPI format
        r'[a-zA-Z0-9._-]+@ybl',  # PhonePe
        r'[a-zA-Z0-9._-]+@paytm',  # Paytm
        r'[a-zA-Z0-9._-]+@okaxis',  # Google Pay
        r'[a-zA-Z0-9._-]+@oksbi',  # Google Pay SBI
        r'[a-zA-Z0-9._-]+@okhdfcbank',  # Google Pay HDFC
        r'[a-zA-Z0-9._-]+@apl',  # Amazon Pay
        r'[a-zA-Z0-9._-]+@ibl',  # PhonePe
    ]
    
    # URL patterns
    URL_PATTERNS = [
        r'https?://[^\s<>"\']+',
        r'www\.[^\s<>"\']+',
        # Shortened URLs
        r'bit\.ly/[^\s<>"\']+',
        r'tinyurl\.com/[^\s<>"\']+',
        r'goo\.gl/[^\s<>"\']+',
    ]
    
    # Email patterns
    EMAIL_PATTERN = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
    
    # Bank account patterns (10-18 digits)
    ACCOUNT_PATTERN = r'\b\d{10,18}\b'
    
    # WhatsApp number mentions
    WHATSAPP_PATTERN = r'(?:whatsapp|wa\.me|whats\s*app)[\s:]+[+]?[\d\s-]{10,15}'
    
    def __init__(self):
        self.extracted_items: List[ExtractedItem] = []
    
    def extract_all(self, text: str) -> List[ExtractedItem]:
        """
        Extract all indicators from a text message.
        
        Args:
            text: The message text to analyze
            
        Returns:
            List of extracted indicators
        """
        items = []
        
        # Extract phone numbers
        items.extend(self._extract_phones(text))
        
        # Extract UPI IDs
        items.extend(self._extract_upi(text))
        
        # Extract URLs
        items.extend(self._extract_urls(text))
        
        # Extract emails
        items.extend(self._extract_emails(text))
        
        # Remove duplicates
        seen = set()
        unique_items = []
        for item in items:
            key = (item.indicator_type, item.value)
            if key not in seen:
                seen.add(key)
                unique_items.append(item)
        
        self.extracted_items.extend(unique_items)
        return unique_items
    
    def _extract_phones(self, text: str) -> List[ExtractedItem]:
        """Extract phone numbers from text."""
        items = []
        for pattern in self.PHONE_PATTERNS:
            matches = re.finditer(pattern, text)
            for match in matches:
                # Clean the number
                number = re.sub(r'[\s-]', '', match.group())
                # Validate it looks like a real phone number
                if self._is_valid_phone(number):
                    items.append(ExtractedItem(
                        indicator_type="phone",
                        value=number,
                        confidence=0.9,
                        context=self._get_context(text, match.start(), match.end())
                    ))
        return items
    
    def _is_valid_phone(self, number: str) -> bool:
        """Validate if a number looks like a valid Indian phone number."""
        # Remove country code if present
        clean = re.sub(r'^(\+91|91|0)', '', number)
        # Should be 10 digits and start with 6-9
        return len(clean) == 10 and clean[0] in '6789'
    
    def _extract_upi(self, text: str) -> List[ExtractedItem]:
        """Extract UPI IDs from text."""
        items = []
        text_lower = text.lower()
        
        for pattern in self.UPI_PATTERNS:
            matches = re.finditer(pattern, text_lower)
            for match in matches:
                upi_id = match.group()
                # Filter out common email domains
                if not self._is_common_email(upi_id):
                    items.append(ExtractedItem(
                        indicator_type="upi",
                        value=upi_id,
                        confidence=0.85,
                        context=self._get_context(text, match.start(), match.end())
                    ))
        return items
    
    def _is_common_email(self, text: str) -> bool:
        """Check if the text is a common email domain rather than UPI."""
        common_domains = ['gmail', 'yahoo', 'hotmail', 'outlook', 'rediff', 'mail']
        return any(domain in text.lower() for domain in common_domains)
    
    def _extract_urls(self, text: str) -> List[ExtractedItem]:
        """Extract URLs from text."""
        items = []
        for pattern in self.URL_PATTERNS:
            matches = re.finditer(pattern, text, re.IGNORECASE)
            for match in matches:
                url = match.group()
                # Higher confidence for suspicious URLs
                confidence = 0.95 if self._is_suspicious_url(url) else 0.8
                items.append(ExtractedItem(
                    indicator_type="url",
                    value=url,
                    confidence=confidence,
                    context=self._get_context(text, match.start(), match.end())
                ))
        return items
    
    def _is_suspicious_url(self, url: str) -> bool:
        """Check if URL has suspicious characteristics."""
        suspicious_indicators = [
            'bit.ly', 'tinyurl', 'goo.gl',  # URL shorteners
            'free', 'prize', 'winner', 'lucky',  # Scammy words
            'verify', 'update', 'suspend',  # Phishing words
            '.tk', '.ml', '.ga', '.cf',  # Free domain TLDs often used in scams
        ]
        url_lower = url.lower()
        return any(ind in url_lower for ind in suspicious_indicators)
    
    def _extract_emails(self, text: str) -> List[ExtractedItem]:
        """Extract email addresses from text."""
        items = []
        matches = re.finditer(self.EMAIL_PATTERN, text)
        for match in matches:
            email = match.group()
            items.append(ExtractedItem(
                indicator_type="email",
                value=email,
                confidence=0.9,
                context=self._get_context(text, match.start(), match.end())
            ))
        return items
    
    def _get_context(self, text: str, start: int, end: int, window: int = 30) -> str:
        """Get surrounding context for an extracted item."""
        context_start = max(0, start - window)
        context_end = min(len(text), end + window)
        context = text[context_start:context_end]
        if context_start > 0:
            context = "..." + context
        if context_end < len(text):
            context = context + "..."
        return context
    
    def get_summary(self) -> Dict:
        """Get a summary of all extracted items."""
        summary = {
            "total": len(self.extracted_items),
            "by_type": {},
            "items": []
        }
        
        for item in self.extracted_items:
            if item.indicator_type not in summary["by_type"]:
                summary["by_type"][item.indicator_type] = 0
            summary["by_type"][item.indicator_type] += 1
            summary["items"].append({
                "type": item.indicator_type,
                "value": item.value,
                "confidence": item.confidence,
            })
        
        return summary
    
    def reset(self):
        """Reset extracted items for a new conversation."""
        self.extracted_items = []
