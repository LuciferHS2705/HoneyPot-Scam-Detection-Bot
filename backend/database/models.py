"""
SQLAlchemy models for the honeypot database.
"""

from datetime import datetime
from sqlalchemy import Column, Integer, String, DateTime, Float, ForeignKey, Text, Enum
from sqlalchemy.orm import relationship
import enum

from .database import Base


class TriggerType(str, enum.Enum):
    """How the conversation was triggered."""
    MANUAL = "manual"
    DETECTED = "detected"


class SenderType(str, enum.Enum):
    """Who sent the message."""
    SCAMMER = "scammer"
    AGENT = "agent"


class IndicatorType(str, enum.Enum):
    """Type of extracted indicator."""
    PHONE = "phone"
    UPI = "upi"
    URL = "url"
    EMAIL = "email"
    ACCOUNT = "account"


class Conversation(Base):
    """Represents a complete conversation with a scammer."""
    __tablename__ = "conversations"
    
    id = Column(String(36), primary_key=True)
    start_time = Column(DateTime, default=datetime.utcnow)
    end_time = Column(DateTime, nullable=True)
    trigger_type = Column(String(20), default=TriggerType.MANUAL.value)
    risk_score = Column(Float, default=0.0)
    scam_type = Column(String(100), nullable=True)
    status = Column(String(20), default="active")  # active, ended, terminated
    
    # Relationship to messages
    messages = relationship("Message", back_populates="conversation", cascade="all, delete-orphan")
    
    # Relationship to indicators
    indicators = relationship("ExtractedIndicator", back_populates="conversation", cascade="all, delete-orphan")


class Message(Base):
    """Represents a single message in a conversation."""
    __tablename__ = "messages"
    
    id = Column(String(36), primary_key=True)
    conversation_id = Column(String(36), ForeignKey("conversations.id"), nullable=False)
    sender = Column(String(20), nullable=False)  # scammer or agent
    text = Column(Text, nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow)
    strategy_used = Column(String(50), nullable=True)  # For agent messages
    was_sanitized = Column(Integer, default=0)  # Boolean as int for SQLite
    
    # Relationship
    conversation = relationship("Conversation", back_populates="messages")


class ExtractedIndicator(Base):
    """Represents an extracted scam indicator."""
    __tablename__ = "extracted_indicators"
    
    id = Column(String(36), primary_key=True)
    conversation_id = Column(String(36), ForeignKey("conversations.id"), nullable=False)
    indicator_type = Column(String(20), nullable=False)  # phone, upi, url, etc.
    value = Column(String(500), nullable=False)
    confidence = Column(Float, default=1.0)
    extracted_at = Column(DateTime, default=datetime.utcnow)
    source_message_id = Column(String(36), nullable=True)
    
    # Relationship
    conversation = relationship("Conversation", back_populates="indicators")


class RiskFactor(Base):
    """Represents a detected risk factor in a conversation."""
    __tablename__ = "risk_factors"
    
    id = Column(String(36), primary_key=True)
    conversation_id = Column(String(36), ForeignKey("conversations.id"), nullable=False)
    factor_type = Column(String(100), nullable=False)
    description = Column(String(500), nullable=True)
    score_contribution = Column(Float, default=0.0)
    detected_at = Column(DateTime, default=datetime.utcnow)
