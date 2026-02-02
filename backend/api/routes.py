"""
API routes for the honeypot backend.
"""

from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from pydantic import BaseModel, Field
from typing import Optional, List, Dict
from sqlalchemy.orm import Session
import sys
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent.parent.parent
sys.path.insert(0, str(project_root))

from backend.database import get_db, Conversation, Message, ExtractedIndicator
from backend.services.chat_service import ChatService

router = APIRouter(prefix="/api", tags=["honeypot"])

# Store active chat services by conversation_id
active_services: Dict[str, ChatService] = {}


# Request/Response Models
class StartConversationRequest(BaseModel):
    trigger_type: str = Field(default="manual", description="How the conversation was triggered")


class StartConversationResponse(BaseModel):
    conversation_id: str
    status: str
    started_at: str


class SendMessageRequest(BaseModel):
    conversation_id: str
    message: str = Field(..., min_length=1, max_length=5000)


class AgentResponseModel(BaseModel):
    response: str
    strategy: str
    was_sanitized: bool
    extracted_this_turn: List[Dict]
    risk_score: float
    risk_level: str
    scam_type: str
    conversation_state: Dict


class MessageModel(BaseModel):
    sender: str
    text: str
    timestamp: str
    strategy: Optional[str] = None


class IndicatorModel(BaseModel):
    type: str
    value: str
    confidence: float


class RiskExplanationModel(BaseModel):
    factor: str
    description: str
    contribution: str
    occurrences: int


class RiskAnalysisModel(BaseModel):
    risk_score: float
    risk_level: str
    scam_type: str
    factors_detected: int
    total_detections: int
    explanation: List[RiskExplanationModel]


class ConversationSummaryModel(BaseModel):
    conversation_id: str
    status: str
    duration: int
    message_count: int
    risk_analysis: Dict
    extracted_indicators: Dict


# Endpoints
@router.post("/conversation/start", response_model=StartConversationResponse)
async def start_conversation(
    request: StartConversationRequest,
    db: Session = Depends(get_db)
):
    """Start a new honeypot conversation."""
    service = ChatService(db)
    result = service.start_conversation(request.trigger_type)
    
    # Store the service
    active_services[result["conversation_id"]] = service
    
    return StartConversationResponse(**result)


@router.post("/message/send", response_model=AgentResponseModel)
async def send_message(
    request: SendMessageRequest,
    db: Session = Depends(get_db)
):
    """
    Send a scammer message and receive the agent's response.
    This is the main interaction endpoint.
    """
    # Get or create service
    if request.conversation_id in active_services:
        service = active_services[request.conversation_id]
    else:
        # Try to resume from database
        conversation = db.query(Conversation).filter(
            Conversation.id == request.conversation_id
        ).first()
        
        if not conversation:
            raise HTTPException(status_code=404, detail="Conversation not found")
        
        if conversation.status != "active":
            raise HTTPException(status_code=400, detail="Conversation has ended")
        
        # Create new service and restore state
        service = ChatService(db)
        service.current_conversation_id = request.conversation_id
        active_services[request.conversation_id] = service
    
    # Process the message
    result = await service.process_scammer_message(request.message)
    
    return AgentResponseModel(**result)


@router.get("/conversation/{conversation_id}/history")
async def get_conversation_history(
    conversation_id: str,
    db: Session = Depends(get_db)
):
    """Get the full message history for a conversation."""
    messages = db.query(Message).filter(
        Message.conversation_id == conversation_id
    ).order_by(Message.timestamp).all()
    
    if not messages:
        # Check if conversation exists
        conversation = db.query(Conversation).filter(
            Conversation.id == conversation_id
        ).first()
        
        if not conversation:
            raise HTTPException(status_code=404, detail="Conversation not found")
    
    return {
        "conversation_id": conversation_id,
        "messages": [
            {
                "sender": m.sender,
                "text": m.text,
                "timestamp": m.timestamp.isoformat(),
                "strategy": m.strategy_used,
            }
            for m in messages
        ]
    }


@router.get("/conversation/{conversation_id}/indicators")
async def get_extracted_indicators(
    conversation_id: str,
    db: Session = Depends(get_db)
):
    """Get all extracted indicators for a conversation."""
    indicators = db.query(ExtractedIndicator).filter(
        ExtractedIndicator.conversation_id == conversation_id
    ).all()
    
    # Group by type
    by_type = {}
    for ind in indicators:
        if ind.indicator_type not in by_type:
            by_type[ind.indicator_type] = []
        by_type[ind.indicator_type].append({
            "value": ind.value,
            "confidence": ind.confidence,
            "extracted_at": ind.extracted_at.isoformat(),
        })
    
    return {
        "conversation_id": conversation_id,
        "total": len(indicators),
        "by_type": by_type,
        "indicators": [
            {
                "type": ind.indicator_type,
                "value": ind.value,
                "confidence": ind.confidence,
            }
            for ind in indicators
        ]
    }


@router.get("/conversation/{conversation_id}/risk")
async def get_risk_analysis(
    conversation_id: str,
    db: Session = Depends(get_db)
):
    """Get the risk analysis for a conversation."""
    if conversation_id in active_services:
        service = active_services[conversation_id]
        return service.get_risk_analysis()
    
    # Get from database
    conversation = db.query(Conversation).filter(
        Conversation.id == conversation_id
    ).first()
    
    if not conversation:
        raise HTTPException(status_code=404, detail="Conversation not found")
    
    return {
        "risk_score": conversation.risk_score,
        "risk_level": "low" if conversation.risk_score < 25 else "medium" if conversation.risk_score < 50 else "high" if conversation.risk_score < 75 else "critical",
        "scam_type": conversation.scam_type or "unknown",
    }


@router.post("/conversation/{conversation_id}/end")
async def end_conversation(
    conversation_id: str,
    db: Session = Depends(get_db)
):
    """End an active conversation and get the summary."""
    if conversation_id not in active_services:
        raise HTTPException(status_code=404, detail="Active conversation not found")
    
    service = active_services[conversation_id]
    summary = service.end_conversation()
    
    # Clean up
    del active_services[conversation_id]
    
    return summary


@router.get("/conversations")
async def list_conversations(
    limit: int = 20,
    offset: int = 0,
    db: Session = Depends(get_db)
):
    """List all conversations with basic info."""
    conversations = db.query(Conversation).order_by(
        Conversation.start_time.desc()
    ).offset(offset).limit(limit).all()
    
    return {
        "total": db.query(Conversation).count(),
        "limit": limit,
        "offset": offset,
        "conversations": [
            {
                "id": c.id,
                "start_time": c.start_time.isoformat(),
                "end_time": c.end_time.isoformat() if c.end_time else None,
                "status": c.status,
                "risk_score": c.risk_score,
                "scam_type": c.scam_type,
            }
            for c in conversations
        ]
    }


@router.get("/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "service": "honeypot-api"}
