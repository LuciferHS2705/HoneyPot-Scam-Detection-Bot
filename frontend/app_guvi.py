"""
Simplified Streamlit Frontend (STEP 7)

Acts ONLY as a client to the /api/honeypot endpoint.
No logic for detection, LLM, or extraction.
"""

import streamlit as st
import requests
from datetime import datetime
import os

# Configuration
API_BASE_URL = "http://localhost:8000/api"
API_KEY = os.getenv("HONEYPOT_API_KEY", "dev-api-key-12345")

# Page configuration
st.set_page_config(
    page_title="🍯 AI Scam Honeypot (GUVI Demo)",
    page_icon="🍯",
    layout="wide"
)

# Initialize session state
if "session_id" not in st.session_state:
    st.session_state.session_id = f"session-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
if "conversation_history" not in st.session_state:
    st.session_state.conversation_history = []
if "messages" not in st.session_state:
    st.session_state.messages = []

# Header
st.title("🍯 AI Scam Honeypot - GUVI Demo")
st.markdown("**API-First Architecture** | Calls `/api/honeypot` endpoint only")
st.divider()

# Sidebar
with st.sidebar:
    st.markdown("### Session Info")
    st.text(f"ID: {st.session_state.session_id}")
    st.text(f"Messages: {len(st.session_state.messages)}")
    
    if st.button("🆕 New Session"):
        st.session_state.session_id = f"session-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
        st.session_state.conversation_history = []
        st.session_state.messages = []
        st.rerun()
    
    st.divider()
    st.markdown("### How It Works")
    st.markdown("""
    1. Type as a **scammer**
    2. Agent responds via API
    3. Intelligence extracted
    4. GUVI callback sent after 8+ messages
    """)

# Main content
col1, col2 = st.columns([2, 1])

with col1:
    st.markdown("### 💬 Conversation")
    
    # Display messages
    if st.session_state.messages:
        for msg in st.session_state.messages:
            if msg["sender"] == "scammer":
                with st.chat_message("user", avatar="😈"):
                    st.markdown(f"**Scammer:** {msg['text']}")
            else:
                with st.chat_message("assistant", avatar="👴"):
                    st.markdown(f"**Agent:** {msg['text']}")
    else:
        st.info("👈 Send a scammer message to start the conversation")
    
    # Input form
    with st.form("message_form", clear_on_submit=True):
        user_input = st.text_area(
            "Scammer Message",
            placeholder="Type as a scammer (e.g., 'Urgent! Your account will be blocked. Verify now...')",
            height=100
        )
        submit_button = st.form_submit_button("📤 Send", use_container_width=True)
    
    if submit_button and user_input:
        with st.spinner("🤖 Agent is processing..."):
            try:
                # Prepare request
                request_data = {
                    "sessionId": st.session_state.session_id,
                    "message": {
                        "sender": "scammer",
                        "text": user_input,
                        "timestamp": datetime.now().isoformat()
                    },
                    "conversationHistory": st.session_state.conversation_history,
                    "metadata": {
                        "channel": "SMS",
                        "language": "English",
                        "locale": "IN"
                    }
                }
                
                # Call API
                response = requests.post(
                    f"{API_BASE_URL}/honeypot",
                    json=request_data,
                    headers={"x-api-key": API_KEY},
                    timeout=30
                )
                
                if response.status_code == 200:
                    result = response.json()
                    
                    # Add scammer message
                    scammer_msg = {
                        "sender": "scammer",
                        "text": user_input,
                        "timestamp": datetime.now().isoformat()
                    }
                    st.session_state.conversation_history.append(scammer_msg)
                    st.session_state.messages.append(scammer_msg)
                    
                    # Add agent reply
                    agent_msg = {
                        "sender": "agent",
                        "text": result["agentReply"],
                        "timestamp": datetime.now().isoformat()
                    }
                    st.session_state.conversation_history.append(agent_msg)
                    st.session_state.messages.append(agent_msg)
                    
                    # Store latest result
                    st.session_state.latest_result = result
                    
                    st.rerun()
                else:
                    st.error(f"API Error: {response.status_code} - {response.text}")
                    
            except Exception as e:
                st.error(f"Failed to call API: {str(e)}")

with col2:
    st.markdown("### 🔍 Intelligence")
    
    if "latest_result" in st.session_state:
        result = st.session_state.latest_result
        
        # Scam Detection
        if result.get("scamDetected"):
            st.success("✅ Scam Detected")
        else:
            st.info("ℹ️ Not a scam")
        
        # Extracted Intelligence
        intel = result.get("extractedIntelligence", {})
        
        if intel.get("upiIds"):
            st.markdown("**UPI IDs:**")
            for upi in intel["upiIds"]:
                st.code(upi)
        
        if intel.get("phoneNumbers"):
            st.markdown("**Phone Numbers:**")
            for phone in intel["phoneNumbers"]:
                st.code(phone)
        
        if intel.get("phishingLinks"):
            st.markdown("**Phishing Links:**")
            for link in intel["phishingLinks"]:
                st.code(link)
        
        if intel.get("suspiciousKeywords"):
            st.markdown("**Suspicious Keywords:**")
            st.write(", ".join(intel["suspiciousKeywords"][:10]))
        
        # Status
        st.divider()
        st.caption(f"Status: {result.get('status', 'unknown')}")
    else:
        st.info("No data yet. Send a message to see intelligence.")

# Footer
st.divider()
st.caption("🔒 This is a demo. All conversations are simulated. GUVI/HCL Hackathon Submission.")
