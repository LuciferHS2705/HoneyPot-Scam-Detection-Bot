"""
Chat service - orchestrates the conversation flow.
Integrates agent logic, LLM calls, and database operations.
"""

import uuid
from datetime import datetime
from typing import Optional, Dict, List, Tuple
from sqlalchemy.orm import Session
import asyncio
import random
import sys
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent.parent.parent
sys.path.insert(0, str(project_root))

from agent.controller import ConversationController, Strategy
from agent.memory import MessageRole
from backend.database.models import Conversation, Message, ExtractedIndicator
from backend.services.extraction import IntelligenceExtractor
from backend.services.risk_scoring import RiskScorer
from config.settings import settings


class LLMClient:
    """
    Wrapper for LLM API calls.
    Supports multiple providers (OpenAI, Anthropic, Google).
    """
    
    def __init__(self, provider: str = None, api_key: str = None, model: str = None):
        self.provider = provider or settings.llm_provider
        self.api_key = api_key or settings.llm_api_key
        self.model = model or settings.llm_model
        
        self._client = None
        self._initialize_client()
    
    def _initialize_client(self):
        """Initialize the appropriate LLM client."""
        if not self.api_key:
            print("Warning: No API key configured. Using mock responses.")
            return
        
        try:
            if self.provider == "openai":
                from openai import OpenAI
                self._client = OpenAI(api_key=self.api_key)
            elif self.provider == "anthropic":
                from anthropic import Anthropic
                self._client = Anthropic(api_key=self.api_key)
            elif self.provider == "google":
                import google.generativeai as genai
                genai.configure(api_key=self.api_key)
                self._client = genai.GenerativeModel(self.model)
        except Exception as e:
            print(f"Warning: Failed to initialize {self.provider} client: {e}")
    
    async def generate(self, prompt: str) -> str:
        """
        Generate a response from the LLM.
        
        Args:
            prompt: The complete prompt to send
            
        Returns:
            Generated text response
        """
        if not self._client:
            return self._mock_response()
        
        try:
            if self.provider == "openai":
                response = self._client.chat.completions.create(
                    model=self.model,
                    messages=[{"role": "user", "content": prompt}],
                    max_tokens=150,
                    temperature=0.8,
                )
                return response.choices[0].message.content.strip()
            
            elif self.provider == "anthropic":
                response = self._client.messages.create(
                    model=self.model,
                    max_tokens=150,
                    messages=[{"role": "user", "content": prompt}],
                )
                return response.content[0].text.strip()
            
            elif self.provider == "google":
                response = self._client.generate_content(prompt)
                return response.text.strip()
        
        except Exception as e:
            print(f"LLM Error: {e}")
            return self._mock_response()
    
    def _mock_response(self) -> str:
        """Generate a mock response when LLM is not available."""
        responses = [
            "Wait wait, I am not understanding. Can you explain again?",
            "Sorry, my phone is very slow today. One minute please.",
            "Actually my son said I should not share these things. Is this safe?",
            "I am little confused. What you want me to do exactly?",
            "Hold on, someone is at door. I'll come back quickly.",
            "My spectacles are somewhere, I cannot see properly what you sent.",
            "Sorry sorry, I was making chai. What you said?",
            "Is this from real bank? My daughter told me to be careful.",
        ]
        return random.choice(responses)


class ChatService:
    """
    Main service for handling chat conversations.
    Orchestrates agent, LLM, extraction, and scoring.
    """
    
    def __init__(self, db: Session = None):
        self.db = db
        self.controller = ConversationController()
        self.extractor = IntelligenceExtractor()
        self.scorer = RiskScorer()
        self.llm = LLMClient()
        
        self.current_conversation_id: Optional[str] = None
    
    def start_conversation(self, trigger_type: str = "manual") -> Dict:
        """
        Start a new conversation.
        
        Args:
            trigger_type: How the conversation was triggered
            
        Returns:
            Conversation details
        """
        # Reset components
        self.controller.reset()
        self.extractor.reset()
        self.scorer.reset()
        
        # Generate conversation ID
        self.current_conversation_id = str(uuid.uuid4())
        
        # Create database record if db available
        if self.db:
            conversation = Conversation(
                id=self.current_conversation_id,
                trigger_type=trigger_type,
                status="active"
            )
            self.db.add(conversation)
            self.db.commit()
        
        return {
            "conversation_id": self.current_conversation_id,
            "status": "active",
            "started_at": datetime.now().isoformat()
        }
    
    async def process_scammer_message(self, message: str) -> Dict:
        """
        Process an incoming scammer message and generate response.
        
        Args:
            message: The scammer's message
            
        Returns:
            Agent response and metadata
        """
        if not self.current_conversation_id:
            self.start_conversation()
        
        # Store scammer message in DB
        if self.db:
            msg = Message(
                id=str(uuid.uuid4()),
                conversation_id=self.current_conversation_id,
                sender="scammer",
                text=message,
            )
            self.db.add(msg)
            self.db.commit()
        
        # Extract intelligence from message
        extracted = self.extractor.extract_all(message)
        
        # Store extracted indicators
        if self.db and extracted:
            for item in extracted:
                indicator = ExtractedIndicator(
                    id=str(uuid.uuid4()),
                    conversation_id=self.current_conversation_id,
                    indicator_type=item.indicator_type,
                    value=item.value,
                    confidence=item.confidence,
                )
                self.db.add(indicator)
            self.db.commit()
        
        # Analyze for risk scoring
        self.scorer.analyze_message(message)
        
        # Process through agent controller
        prompt, analysis = self.controller.process_incoming_message(message)
        
        # Add realistic delay
        delay = random.uniform(
            settings.response_delay_min,
            settings.response_delay_max
        )
        await asyncio.sleep(delay)
        
        # Generate response from LLM
        llm_response = await self.llm.generate(prompt)
        
        # Process and validate response
        agent_response = self.controller.process_llm_response(
            llm_response,
            analysis["suggested_strategy"]
        )
        
        # Store agent message in DB
        if self.db:
            msg = Message(
                id=str(uuid.uuid4()),
                conversation_id=self.current_conversation_id,
                sender="agent",
                text=agent_response.message,
                strategy_used=agent_response.strategy_used.value,
                was_sanitized=1 if agent_response.was_sanitized else 0,
            )
            self.db.add(msg)
            
            # Update conversation risk score
            score, _ = self.scorer.calculate_score()
            self.db.query(Conversation).filter(
                Conversation.id == self.current_conversation_id
            ).update({"risk_score": score})
            
            self.db.commit()
        
        # Get current metrics
        risk_summary = self.scorer.get_summary()
        
        return {
            "response": agent_response.message,
            "strategy": agent_response.strategy_used.value,
            "was_sanitized": agent_response.was_sanitized,
            "extracted_this_turn": [
                {"type": e.indicator_type, "value": e.value}
                for e in extracted
            ],
            "risk_score": risk_summary["risk_score"],
            "risk_level": risk_summary["risk_level"],
            "scam_type": risk_summary["scam_type"],
            "conversation_state": agent_response.metadata.get("state", {}),
        }
    
    def get_conversation_history(self) -> List[Dict]:
        """Get the full conversation history."""
        if self.db and self.current_conversation_id:
            messages = self.db.query(Message).filter(
                Message.conversation_id == self.current_conversation_id
            ).order_by(Message.timestamp).all()
            
            return [
                {
                    "sender": m.sender,
                    "text": m.text,
                    "timestamp": m.timestamp.isoformat(),
                    "strategy": m.strategy_used,
                }
                for m in messages
            ]
        
        # Fall back to memory manager
        return self.controller.memory.get_full_history()
    
    def get_extracted_indicators(self) -> Dict:
        """Get all extracted indicators."""
        return self.extractor.get_summary()
    
    def get_risk_analysis(self) -> Dict:
        """Get complete risk analysis."""
        return self.scorer.get_summary()
    
    def end_conversation(self) -> Dict:
        """End the current conversation."""
        if self.db and self.current_conversation_id:
            self.db.query(Conversation).filter(
                Conversation.id == self.current_conversation_id
            ).update({
                "end_time": datetime.now(),
                "status": "ended",
                "scam_type": self.scorer.classify_scam_type(),
            })
            self.db.commit()
        
        summary = {
            "conversation_id": self.current_conversation_id,
            "status": "ended",
            "duration": self.controller.memory.get_state_summary().get("duration_seconds", 0),
            "message_count": self.controller.memory.state.message_count,
            "risk_analysis": self.get_risk_analysis(),
            "extracted_indicators": self.get_extracted_indicators(),
        }
        
        self.current_conversation_id = None
        return summary
