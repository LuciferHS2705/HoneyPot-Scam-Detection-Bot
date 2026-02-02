"""
Chat panel component for the Streamlit dashboard.
Displays the conversation between scammer and agent.
"""

import streamlit as st
from datetime import datetime
from typing import List, Dict


def render_message(message: Dict, show_strategy: bool = True):
    """Render a single chat message."""
    sender = message.get("sender", "unknown")
    text = message.get("text", "")
    timestamp = message.get("timestamp", "")
    strategy = message.get("strategy", None)
    
    # Parse timestamp if string
    if isinstance(timestamp, str) and timestamp:
        try:
            dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            time_str = dt.strftime("%H:%M:%S")
        except:
            time_str = timestamp
    else:
        time_str = datetime.now().strftime("%H:%M:%S")
    
    if sender == "scammer":
        # Scammer message - left aligned, red theme
        col1, col2 = st.columns([4, 1])
        with col1:
            st.markdown(f"""
            <div style="
                background: linear-gradient(135deg, #ff6b6b 0%, #ee5a5a 100%);
                color: white;
                padding: 12px 16px;
                border-radius: 12px 12px 12px 2px;
                margin-bottom: 10px;
                box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            ">
                <div style="font-weight: 600; font-size: 11px; margin-bottom: 4px; opacity: 0.9;">
                    🎭 SCAMMER • {time_str}
                </div>
                <div style="font-size: 14px; line-height: 1.4;">
                    {text}
                </div>
            </div>
            """, unsafe_allow_html=True)
    else:
        # Agent message - right aligned, teal theme
        col1, col2 = st.columns([1, 4])
        with col2:
            strategy_badge = ""
            if show_strategy and strategy:
                colors = {
                    "engage": ("#28a745", "white"),
                    "stall": ("#ffc107", "#1a1a1a"),
                    "deflect": ("#17a2b8", "white"),
                    "clarify": ("#6f42c1", "white"),
                    "caution": ("#fd7e14", "white"),
                }
                bg, fg = colors.get(strategy, ("#6c757d", "white"))
                strategy_badge = f"""
                <span style="
                    background: {bg};
                    color: {fg};
                    padding: 2px 8px;
                    border-radius: 10px;
                    font-size: 10px;
                    font-weight: 600;
                    text-transform: uppercase;
                    margin-left: 8px;
                ">{strategy}</span>
                """
            
            st.markdown(f"""
            <div style="
                background: linear-gradient(135deg, #4ecdc4 0%, #45b7aa 100%);
                color: white;
                padding: 12px 16px;
                border-radius: 12px 12px 2px 12px;
                margin-bottom: 10px;
                box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            ">
                <div style="font-weight: 600; font-size: 11px; margin-bottom: 4px; opacity: 0.9;">
                    🤖 AGENT (Kamla Devi) • {time_str} {strategy_badge}
                </div>
                <div style="font-size: 14px; line-height: 1.4;">
                    {text}
                </div>
            </div>
            """, unsafe_allow_html=True)


def render_chat_panel(messages: List[Dict], show_strategies: bool = True):
    """Render the complete chat panel."""
    
    st.markdown("""
    <div style="
        background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        color: white;
        padding: 15px 20px;
        border-radius: 12px;
        margin-bottom: 20px;
        text-align: center;
    ">
        <h3 style="margin: 0; font-size: 1.2rem;">💬 Live Conversation</h3>
        <p style="margin: 5px 0 0 0; font-size: 0.85rem; opacity: 0.9;">
            Simulated honeypot interaction
        </p>
    </div>
    """, unsafe_allow_html=True)
    
    # Create scrollable chat container
    chat_container = st.container()
    
    with chat_container:
        if not messages:
            st.info("👋 Send a message as the scammer to start the conversation.")
        else:
            for message in messages:
                render_message(message, show_strategies)
    
    return chat_container


def render_typing_indicator():
    """Show a typing indicator when agent is responding."""
    st.markdown("""
    <div style="
        display: flex;
        align-items: center;
        padding: 10px 15px;
        opacity: 0.7;
    ">
        <div style="
            display: flex;
            gap: 4px;
        ">
            <div style="
                width: 8px;
                height: 8px;
                background: #4ecdc4;
                border-radius: 50%;
                animation: bounce 1.4s ease-in-out infinite;
            "></div>
            <div style="
                width: 8px;
                height: 8px;
                background: #4ecdc4;
                border-radius: 50%;
                animation: bounce 1.4s ease-in-out 0.2s infinite;
            "></div>
            <div style="
                width: 8px;
                height: 8px;
                background: #4ecdc4;
                border-radius: 50%;
                animation: bounce 1.4s ease-in-out 0.4s infinite;
            "></div>
        </div>
        <span style="margin-left: 10px; font-size: 12px; color: #666;">
            Kamla Devi is typing...
        </span>
    </div>
    <style>
        @keyframes bounce {
            0%, 80%, 100% { transform: translateY(0); }
            40% { transform: translateY(-8px); }
        }
    </style>
    """, unsafe_allow_html=True)
