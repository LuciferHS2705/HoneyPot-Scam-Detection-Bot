"""
Intelligence panel component for the Streamlit dashboard.
Displays extracted indicators, risk scores, and analysis.
"""

import streamlit as st
from typing import List, Dict


def render_risk_gauge(score: float, level: str):
    """Render a visual risk score gauge."""
    
    # Determine colors based on level
    colors = {
        "low": ("#28a745", "🟢"),
        "medium": ("#ffc107", "🟡"),
        "high": ("#fd7e14", "🟠"),
        "critical": ("#dc3545", "🔴"),
    }
    
    color, emoji = colors.get(level, ("#6c757d", "⚪"))
    
    st.markdown(f"""
    <div style="
        background: linear-gradient(135deg, {color}dd 0%, {color} 100%);
        color: white;
        padding: 20px;
        border-radius: 12px;
        text-align: center;
        margin-bottom: 15px;
        box-shadow: 0 4px 6px rgba(0,0,0,0.1);
    ">
        <div style="font-size: 0.9rem; opacity: 0.9; margin-bottom: 5px;">
            RISK SCORE
        </div>
        <div style="font-size: 3rem; font-weight: 700; line-height: 1;">
            {score:.0f}
        </div>
        <div style="font-size: 1rem; margin-top: 5px; text-transform: uppercase; font-weight: 600;">
            {emoji} {level}
        </div>
    </div>
    """, unsafe_allow_html=True)


def render_scam_type(scam_type: str):
    """Render the detected scam type."""
    
    # Map scam types to display names and icons
    type_info = {
        "bank_fraud": ("🏦 Bank Fraud", "Impersonating bank officials to steal credentials"),
        "tech_support": ("💻 Tech Support Scam", "Fake technical support requesting remote access"),
        "lottery_scam": ("🎰 Lottery/Prize Scam", "Fake lottery or prize winnings"),
        "refund_scam": ("💰 Refund Scam", "Fake refund scheme to steal money"),
        "government_impersonation": ("🏛️ Government Impersonation", "Posing as government officials"),
        "unknown": ("❓ Unknown Type", "Scam type not yet classified"),
    }
    
    display_name, description = type_info.get(scam_type, ("❓ Unknown", ""))
    
    st.markdown(f"""
    <div style="
        background: #f8f9fa;
        border-left: 4px solid #6f42c1;
        padding: 12px 15px;
        border-radius: 0 8px 8px 0;
        margin-bottom: 15px;
    ">
        <div style="font-weight: 600; font-size: 1rem; color: #333;">
            {display_name}
        </div>
        <div style="font-size: 0.85rem; color: #666; margin-top: 4px;">
            {description}
        </div>
    </div>
    """, unsafe_allow_html=True)


def render_indicators(indicators: Dict):
    """Render extracted indicators."""
    
    st.markdown("""
    <div style="
        font-weight: 600;
        font-size: 1rem;
        margin-bottom: 10px;
        color: #333;
    ">
        🔍 Extracted Indicators
    </div>
    """, unsafe_allow_html=True)
    
    if not indicators or indicators.get("total", 0) == 0:
        st.info("No indicators extracted yet.")
        return
    
    # Icon and color mapping
    type_styles = {
        "phone": ("📱", "#007bff", "Phone Number"),
        "upi": ("💳", "#6f42c1", "UPI ID"),
        "url": ("🔗", "#dc3545", "URL"),
        "email": ("📧", "#17a2b8", "Email"),
    }
    
    for item in indicators.get("items", []):
        ind_type = item.get("type", "unknown")
        value = item.get("value", "")
        confidence = item.get("confidence", 1.0)
        
        icon, color, label = type_styles.get(ind_type, ("📄", "#6c757d", ind_type.title()))
        
        st.markdown(f"""
        <div style="
            background: #fff;
            border-left: 4px solid {color};
            padding: 10px 12px;
            border-radius: 0 8px 8px 0;
            margin-bottom: 8px;
            box-shadow: 0 1px 3px rgba(0,0,0,0.08);
        ">
            <div style="display: flex; justify-content: space-between; align-items: center;">
                <div>
                    <span style="margin-right: 6px;">{icon}</span>
                    <span style="font-weight: 600; color: #333;">{label}</span>
                </div>
                <span style="
                    font-size: 0.75rem;
                    color: #666;
                    background: #f1f3f4;
                    padding: 2px 6px;
                    border-radius: 4px;
                ">{confidence*100:.0f}% conf</span>
            </div>
            <div style="
                font-family: monospace;
                font-size: 0.9rem;
                color: #555;
                margin-top: 4px;
                word-break: break-all;
            ">
                {value}
            </div>
        </div>
        """, unsafe_allow_html=True)


def render_risk_explanation(explanation: List[Dict]):
    """Render the risk score explanation."""
    
    st.markdown("""
    <div style="
        font-weight: 600;
        font-size: 1rem;
        margin: 15px 0 10px 0;
        color: #333;
    ">
        📊 Risk Breakdown
    </div>
    """, unsafe_allow_html=True)
    
    if not explanation:
        st.info("No risk factors detected yet.")
        return
    
    for item in explanation:
        factor = item.get("factor", "")
        description = item.get("description", "")
        contribution = item.get("contribution", "")
        occurrences = item.get("occurrences", 1)
        
        st.markdown(f"""
        <div style="
            background: #fff;
            border: 1px solid #e9ecef;
            border-radius: 8px;
            padding: 10px 12px;
            margin-bottom: 8px;
        ">
            <div style="display: flex; justify-content: space-between; align-items: center;">
                <span style="font-weight: 600; color: #333;">⚠️ {factor}</span>
                <span style="
                    color: #dc3545;
                    font-weight: 600;
                    font-size: 0.9rem;
                ">{contribution}</span>
            </div>
            <div style="font-size: 0.85rem; color: #666; margin-top: 4px;">
                {description}
                {f'<span style="color: #999;"> (×{occurrences})</span>' if occurrences > 1 else ''}
            </div>
        </div>
        """, unsafe_allow_html=True)


def render_conversation_stats(stats: Dict):
    """Render conversation statistics."""
    
    message_count = stats.get("message_count", 0)
    duration = stats.get("duration_seconds", 0)
    scammer_msgs = stats.get("scammer_messages", 0)
    agent_msgs = stats.get("agent_messages", 0)
    
    # Format duration
    mins = duration // 60
    secs = duration % 60
    duration_str = f"{mins}m {secs}s" if mins > 0 else f"{secs}s"
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.markdown(f"""
        <div style="
            background: #f8f9fa;
            padding: 12px;
            border-radius: 8px;
            text-align: center;
        ">
            <div style="font-size: 1.5rem; font-weight: 700; color: #333;">
                {message_count}
            </div>
            <div style="font-size: 0.8rem; color: #666;">
                Messages
            </div>
        </div>
        """, unsafe_allow_html=True)
    
    with col2:
        st.markdown(f"""
        <div style="
            background: #f8f9fa;
            padding: 12px;
            border-radius: 8px;
            text-align: center;
        ">
            <div style="font-size: 1.5rem; font-weight: 700; color: #333;">
                {duration_str}
            </div>
            <div style="font-size: 0.8rem; color: #666;">
                Duration
            </div>
        </div>
        """, unsafe_allow_html=True)


def render_intel_panel(
    risk_score: float = 0,
    risk_level: str = "low",
    scam_type: str = "unknown",
    indicators: Dict = None,
    explanation: List[Dict] = None,
    stats: Dict = None
):
    """Render the complete intelligence panel."""
    
    st.markdown("""
    <div style="
        background: linear-gradient(135deg, #f093fb 0%, #f5576c 100%);
        color: white;
        padding: 15px 20px;
        border-radius: 12px;
        margin-bottom: 20px;
        text-align: center;
    ">
        <h3 style="margin: 0; font-size: 1.2rem;">🕵️ Intelligence Dashboard</h3>
        <p style="margin: 5px 0 0 0; font-size: 0.85rem; opacity: 0.9;">
            Real-time scam analysis
        </p>
    </div>
    """, unsafe_allow_html=True)
    
    # Risk gauge
    render_risk_gauge(risk_score, risk_level)
    
    # Scam type
    render_scam_type(scam_type)
    
    # Conversation stats
    if stats:
        render_conversation_stats(stats)
        st.markdown("<br>", unsafe_allow_html=True)
    
    # Extracted indicators
    render_indicators(indicators or {})
    
    # Risk explanation
    render_risk_explanation(explanation or [])
