"""
Memory manager for the honeypot agent.
Implements sliding window memory for conversation context.
"""

from dataclasses import dataclass, field
from typing import List, Optional
from datetime import datetime
from enum import Enum


class MessageRole(str, Enum):
    """Role of the message sender."""
    SCAMMER = "scammer"
    AGENT = "agent"
    SYSTEM = "system"


@dataclass
class Message:
    """Represents a single message in the conversation."""
    role: MessageRole
    content: str
    timestamp: datetime = field(default_factory=datetime.now)
    metadata: dict = field(default_factory=dict)
    
    def to_dict(self) -> dict:
        return {
            "role": self.role.value,
            "content": self.content,
            "timestamp": self.timestamp.isoformat(),
            "metadata": self.metadata,
        }


@dataclass 
class ConversationState:
    """Tracks the current state of the conversation."""
    message_count: int = 0
    scammer_message_count: int = 0
    agent_message_count: int = 0
    detected_pressure: bool = False
    detected_urgency: bool = False
    sensitive_request_count: int = 0
    current_strategy: str = "engage"  # engage, stall, deflect, clarify
    topics_discussed: List[str] = field(default_factory=list)
    last_activity: datetime = field(default_factory=datetime.now)


class MemoryManager:
    """
    Manages conversation memory with a sliding window approach.
    Keeps only the most recent N messages to control context size.
    """
    
    def __init__(self, window_size: int = 8):
        self.window_size = window_size
        self.messages: List[Message] = []
        self.state = ConversationState()
        self.full_history: List[Message] = []  # Complete history for logging
    
    def add_message(self, role: MessageRole, content: str, metadata: dict = None) -> Message:
        """Add a new message to memory."""
        message = Message(
            role=role,
            content=content,
            metadata=metadata or {}
        )
        
        self.messages.append(message)
        self.full_history.append(message)
        
        # Update state
        self.state.message_count += 1
        self.state.last_activity = datetime.now()
        
        if role == MessageRole.SCAMMER:
            self.state.scammer_message_count += 1
        elif role == MessageRole.AGENT:
            self.state.agent_message_count += 1
        
        # Trim to window size
        if len(self.messages) > self.window_size:
            self.messages = self.messages[-self.window_size:]
        
        return message
    
    def get_context_messages(self) -> List[Message]:
        """Get messages within the sliding window for context."""
        return self.messages.copy()
    
    def get_formatted_context(self) -> str:
        """Get formatted conversation context for prompt injection."""
        if not self.messages:
            return "No previous messages."
        
        formatted = []
        for msg in self.messages:
            role_label = "Scammer" if msg.role == MessageRole.SCAMMER else "You (Kamla)"
            formatted.append(f"{role_label}: {msg.content}")
        
        return "\n".join(formatted)
    
    def get_last_scammer_message(self) -> Optional[str]:
        """Get the most recent scammer message."""
        for msg in reversed(self.messages):
            if msg.role == MessageRole.SCAMMER:
                return msg.content
        return None
    
    def update_strategy(self, strategy: str):
        """Update the current conversation strategy."""
        valid_strategies = ["engage", "stall", "deflect", "clarify", "terminate"]
        if strategy in valid_strategies:
            self.state.current_strategy = strategy
    
    def mark_pressure_detected(self):
        """Mark that pressure tactics have been detected."""
        self.state.detected_pressure = True
    
    def mark_urgency_detected(self):
        """Mark that urgency language has been detected."""
        self.state.detected_urgency = True
    
    def increment_sensitive_requests(self):
        """Increment count of sensitive information requests."""
        self.state.sensitive_request_count += 1
    
    def get_state_summary(self) -> dict:
        """Get a summary of the current conversation state."""
        return {
            "message_count": self.state.message_count,
            "scammer_messages": self.state.scammer_message_count,
            "agent_messages": self.state.agent_message_count,
            "current_strategy": self.state.current_strategy,
            "pressure_detected": self.state.detected_pressure,
            "urgency_detected": self.state.detected_urgency,
            "sensitive_requests": self.state.sensitive_request_count,
            "duration_seconds": (datetime.now() - self.full_history[0].timestamp).seconds if self.full_history else 0,
        }
    
    def reset(self):
        """Reset memory for a new conversation."""
        self.messages = []
        self.full_history = []
        self.state = ConversationState()
    
    def get_full_history(self) -> List[dict]:
        """Get complete conversation history for logging/storage."""
        return [msg.to_dict() for msg in self.full_history]
