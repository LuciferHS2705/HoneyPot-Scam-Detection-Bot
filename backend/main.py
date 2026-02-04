"""
FastAPI main application entry point.
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import sys
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from backend.api.routes import router
from api.honeypot_api import router as honeypot_router
from backend.database import init_database

# Initialize FastAPI app
app = FastAPI(
    title="🍯 AI Scam Honeypot API",
    description="""
    A modular AI-powered scam honeypot system that engages suspected scammers 
    in controlled chat environments to waste attacker time and collect intelligence.
    
    ## Features
    
    * **Conversation Management** - Start, manage, and end honeypot conversations
    * **Agent Responses** - AI-generated responses simulating a vulnerable persona
    * **Intelligence Extraction** - Automatic extraction of phone numbers, UPI IDs, URLs
    * **Risk Scoring** - Real-time risk assessment with explainable factors
    
    ## Ethical Considerations
    
    - All conversations are synthetic simulations
    - No real financial interactions occur  
    - Purpose is research and protection only
    """,
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
)

# Add CORS middleware for frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, specify exact origins
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
async def startup_event():
    """Initialize database on startup."""
    init_database()
    print("🍯 Honeypot API started successfully!")
    print("📚 API docs available at /docs")


@app.get("/")
async def root():
    """Root endpoint with API info."""
    return {
        "name": "AI Scam Honeypot API",
        "version": "1.0.0",
        "status": "running",
        "docs": "/docs",
        "health": "/api/health",
    }


# Include API routes
app.include_router(router)  # Original backend routes
app.include_router(honeypot_router)  # GUVI-compliant honeypot API



if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="localhost", port=8000, reload=True)
