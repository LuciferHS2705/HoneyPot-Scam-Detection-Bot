"""
AI Scam Honeypot Dashboard
Main Streamlit application for the honeypot system.
"""

import streamlit as st
import requests
import time
from datetime import datetime
import sys
from pathlib import Path

# Add project root to path
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root))

from frontend.components.chat_panel import render_chat_panel, render_typing_indicator
from frontend.components.intel_panel import render_intel_panel

# Configuration
API_BASE_URL = "http://localhost:8000/api"

# Page configuration
st.set_page_config(
    page_title="🍯 AI Scam Honeypot",
    page_icon="🍯",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS
st.markdown("""
<style>
    /* Hide Streamlit branding */
    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}
    
    /* Main header styling */
    .main-header {
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        color: white;
        padding: 20px 30px;
        border-radius: 15px;
        margin-bottom: 25px;
        text-align: center;
        box-shadow: 0 4px 15px rgba(102, 126, 234, 0.4);
    }
    
    .main-header h1 {
        margin: 0;
        font-size: 2rem;
        font-weight: 700;
    }
    
    .main-header p {
        margin: 8px 0 0 0;
        opacity: 0.9;
        font-size: 1rem;
    }
    
    /* Status badge */
    .status-badge {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        background: rgba(255,255,255,0.2);
        padding: 5px 15px;
        border-radius: 20px;
        font-size: 0.85rem;
        margin-top: 10px;
    }
    
    .status-dot {
        width: 10px;
        height: 10px;
        border-radius: 50%;
        background: #28a745;
        animation: pulse 1.5s infinite;
    }
    
    @keyframes pulse {
        0% { box-shadow: 0 0 0 0 rgba(40, 167, 69, 0.7); }
        70% { box-shadow: 0 0 0 10px rgba(40, 167, 69, 0); }
        100% { box-shadow: 0 0 0 0 rgba(40, 167, 69, 0); }
    }
    
    /* Input styling */
    .stTextInput > div > div > input {
        border-radius: 10px;
        border: 2px solid #e0e0e0;
        padding: 12px 15px;
        font-size: 1rem;
    }
    
    .stTextInput > div > div > input:focus {
        border-color: #667eea;
        box-shadow: 0 0 0 3px rgba(102, 126, 234, 0.2);
    }
    
    /* Button styling */
    .stButton > button {
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        color: white;
        border: none;
        padding: 10px 25px;
        border-radius: 10px;
        font-weight: 600;
        transition: all 0.3s ease;
    }
    
    .stButton > button:hover {
        transform: translateY(-2px);
        box-shadow: 0 4px 12px rgba(102, 126, 234, 0.4);
    }
    
    /* Card styling */
    .info-card {
        background: white;
        border-radius: 12px;
        padding: 20px;
        box-shadow: 0 2px 8px rgba(0,0,0,0.08);
        margin-bottom: 15px;
    }
    
    /* Divider */
    .divider {
        height: 1px;
        background: linear-gradient(90deg, transparent, #e0e0e0, transparent);
        margin: 20px 0;
    }
</style>
""", unsafe_allow_html=True)


def init_session_state():
    """Initialize session state variables."""
    if "conversation_id" not in st.session_state:
        st.session_state.conversation_id = None
    if "messages" not in st.session_state:
        st.session_state.messages = []
    if "risk_data" not in st.session_state:
        st.session_state.risk_data = {
            "risk_score": 0,
            "risk_level": "low",
            "scam_type": "unknown",
            "explanation": []
        }
    if "indicators" not in st.session_state:
        st.session_state.indicators = {"total": 0, "items": []}
    if "stats" not in st.session_state:
        st.session_state.stats = {"message_count": 0, "duration_seconds": 0}
    if "is_loading" not in st.session_state:
        st.session_state.is_loading = False
    if "api_available" not in st.session_state:
        st.session_state.api_available = check_api_health()


def check_api_health():
    """Check if the backend API is available."""
    try:
        response = requests.get(f"{API_BASE_URL}/health", timeout=2)
        return response.status_code == 200
    except:
        return False


def start_new_conversation():
    """Start a new conversation via API."""
    try:
        response = requests.post(
            f"{API_BASE_URL}/conversation/start",
            json={"trigger_type": "manual"}
        )
        if response.status_code == 200:
            data = response.json()
            st.session_state.conversation_id = data["conversation_id"]
            st.session_state.messages = []
            st.session_state.risk_data = {
                "risk_score": 0,
                "risk_level": "low",
                "scam_type": "unknown",
                "explanation": []
            }
            st.session_state.indicators = {"total": 0, "items": []}
            st.session_state.stats = {"message_count": 0, "duration_seconds": 0}
            return True
    except Exception as e:
        st.error(f"Failed to start conversation: {e}")
    return False


def send_message(message: str):
    """Send a scammer message and get agent response."""
    if not st.session_state.conversation_id:
        if not start_new_conversation():
            return None
    
    try:
        response = requests.post(
            f"{API_BASE_URL}/message/send",
            json={
                "conversation_id": st.session_state.conversation_id,
                "message": message
            },
            timeout=30
        )
        
        if response.status_code == 200:
            return response.json()
    except Exception as e:
        st.error(f"Failed to send message: {e}")
    return None


def demo_mode_response(message: str):
    """Generate a demo response when API is not available."""
    import random
    
    # Add scammer message
    st.session_state.messages.append({
        "sender": "scammer",
        "text": message,
        "timestamp": datetime.now().isoformat()
    })
    
    # Generate agent response
    responses = [
        ("Wait wait, I am not understanding. Can you explain again?", "clarify"),
        ("Sorry, my phone is very slow today. One minute please.", "stall"),
        ("Actually my son said I should not share these things. Is this safe?", "caution"),
        ("I am little confused. What you want me to do exactly?", "clarify"),
        ("Hold on, someone is at door. I'll come back quickly.", "stall"),
        ("My spectacles are somewhere, I cannot see properly what you sent.", "stall"),
        ("Sorry sorry, I was making chai. What you said?", "stall"),
        ("Is this from real bank? My daughter told me to be careful.", "caution"),
        ("Let me write this down so I don't forget...", "stall"),
        ("Beta, please have patience with me. I am old.", "engage"),
    ]
    
    response_text, strategy = random.choice(responses)
    
    time.sleep(random.uniform(1.5, 3.0))
    
    st.session_state.messages.append({
        "sender": "agent",
        "text": response_text,
        "timestamp": datetime.now().isoformat(),
        "strategy": strategy
    })
    
    # Update mock stats
    st.session_state.stats["message_count"] = len(st.session_state.messages)
    
    # Mock indicator extraction
    import re
    phone_match = re.search(r'[6-9]\d{9}', message)
    if phone_match:
        st.session_state.indicators["items"].append({
            "type": "phone",
            "value": phone_match.group(),
            "confidence": 0.9
        })
        st.session_state.indicators["total"] += 1
    
    url_match = re.search(r'https?://\S+', message)
    if url_match:
        st.session_state.indicators["items"].append({
            "type": "url",
            "value": url_match.group(),
            "confidence": 0.95
        })
        st.session_state.indicators["total"] += 1
        st.session_state.risk_data["risk_score"] = min(100, st.session_state.risk_data["risk_score"] + 30)
    
    # Update risk based on keywords
    risk_keywords = ["otp", "urgent", "password", "transfer", "send money"]
    for keyword in risk_keywords:
        if keyword in message.lower():
            st.session_state.risk_data["risk_score"] = min(100, st.session_state.risk_data["risk_score"] + 20)
            st.session_state.risk_data["explanation"].append({
                "factor": keyword.title(),
                "description": f"Detected keyword: {keyword}",
                "contribution": "+20 pts",
                "occurrences": 1
            })
    
    # Update risk level
    score = st.session_state.risk_data["risk_score"]
    if score < 25:
        st.session_state.risk_data["risk_level"] = "low"
    elif score < 50:
        st.session_state.risk_data["risk_level"] = "medium"
    elif score < 75:
        st.session_state.risk_data["risk_level"] = "high"
    else:
        st.session_state.risk_data["risk_level"] = "critical"


def main():
    """Main application."""
    init_session_state()
    
    # Header
    status_text = "API Connected" if st.session_state.api_available else "Demo Mode"
    status_color = "#28a745" if st.session_state.api_available else "#ffc107"
    
    st.markdown(f"""
    <div class="main-header">
        <h1>🍯 AI Scam Honeypot</h1>
        <p>Engage scammers. Waste their time. Collect intelligence.</p>
        <div class="status-badge">
            <div class="status-dot" style="background: {status_color};"></div>
            {status_text}
        </div>
    </div>
    """, unsafe_allow_html=True)
    
    # Sidebar
    with st.sidebar:
        st.markdown("### ⚙️ Controls")
        
        if st.button("🆕 New Conversation", use_container_width=True):
            if st.session_state.api_available:
                start_new_conversation()
            else:
                st.session_state.messages = []
                st.session_state.risk_data = {
                    "risk_score": 0,
                    "risk_level": "low",
                    "scam_type": "unknown",
                    "explanation": []
                }
                st.session_state.indicators = {"total": 0, "items": []}
            st.rerun()
        
        if st.session_state.messages:
            if st.button("🔚 End Conversation", use_container_width=True):
                st.session_state.conversation_id = None
                st.info("Conversation ended. Start a new one!")
        
        st.markdown("---")
        st.markdown("### 📋 Quick Info")
        st.markdown("""
        **How to use:**
        1. Type as a scammer in the input box
        2. Watch the AI agent respond
        3. Monitor extracted intelligence
        4. Review risk assessment
        
        **The agent will:**
        - Simulate an elderly persona
        - Stall and deflect requests
        - Never share sensitive info
        - Keep scammers engaged
        """)
        
        st.markdown("---")
        st.markdown("### ⚠️ Disclaimer")
        st.caption("""
        This is a research/demo tool.
        All conversations are simulated.
        No real financial transactions occur.
        For educational purposes only.
        """)
    
    # Main content - two columns
    col_chat, col_intel = st.columns([3, 2])
    
    with col_chat:
        # Chat panel
        render_chat_panel(st.session_state.messages)
        
        # Message input
        st.markdown("<div class='divider'></div>", unsafe_allow_html=True)
        
        with st.form(key="message_form", clear_on_submit=True):
            col1, col2 = st.columns([5, 1])
            with col1:
                user_input = st.text_input(
                    "Send as Scammer",
                    placeholder="Type a scammer message... (e.g., 'Hello sir, I am calling from bank...')",
                    label_visibility="collapsed"
                )
            with col2:
                submit_button = st.form_submit_button("Send 📤", use_container_width=True)
        
        if submit_button and user_input:
            with st.spinner("Agent is typing..."):
                if st.session_state.api_available:
                    # Add scammer message immediately
                    st.session_state.messages.append({
                        "sender": "scammer",
                        "text": user_input,
                        "timestamp": datetime.now().isoformat()
                    })
                    
                    # Get API response
                    result = send_message(user_input)
                    if result:
                        st.session_state.messages.append({
                            "sender": "agent",
                            "text": result["response"],
                            "timestamp": datetime.now().isoformat(),
                            "strategy": result["strategy"]
                        })
                        
                        # Update risk data
                        st.session_state.risk_data = {
                            "risk_score": result["risk_score"],
                            "risk_level": result["risk_level"],
                            "scam_type": result["scam_type"],
                            "explanation": st.session_state.risk_data.get("explanation", [])
                        }
                        
                        # Update indicators
                        for ind in result.get("extracted_this_turn", []):
                            st.session_state.indicators["items"].append({
                                "type": ind["type"],
                                "value": ind["value"],
                                "confidence": 0.9
                            })
                        st.session_state.indicators["total"] = len(st.session_state.indicators["items"])
                        
                        # Update stats
                        st.session_state.stats = result.get("conversation_state", {})
                else:
                    demo_mode_response(user_input)
            
            st.rerun()
    
    with col_intel:
        # Intelligence panel
        render_intel_panel(
            risk_score=st.session_state.risk_data.get("risk_score", 0),
            risk_level=st.session_state.risk_data.get("risk_level", "low"),
            scam_type=st.session_state.risk_data.get("scam_type", "unknown"),
            indicators=st.session_state.indicators,
            explanation=st.session_state.risk_data.get("explanation", []),
            stats=st.session_state.stats
        )


if __name__ == "__main__":
    main()
