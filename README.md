# 🍯 AI Scam Honeypot Agent

> A modular AI-powered scam honeypot system that engages suspected scammers in controlled chat environments to waste attacker time and passively collect scam intelligence.

## 🎯 Project Overview

This system simulates a vulnerable but believable human persona to interact with scammers via text chat. Its objectives are:

- **Keep scammers engaged** for as long as possible
- **Avoid completing** the scammer's goal
- **Passively elicit** scammer-provided indicators
- **Maintain strict** safety and ethical guardrails

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    Streamlit Dashboard                       │
│  ┌─────────────────────┐    ┌─────────────────────────────┐ │
│  │   Chat Interface    │    │   Intelligence Panel        │ │
│  │   (Real-time)       │    │   - Extracted Indicators    │ │
│  │                     │    │   - Risk Score              │ │
│  │                     │    │   - Scam Classification     │ │
│  └─────────────────────┘    └─────────────────────────────┘ │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                    FastAPI Backend                           │
│  ┌─────────┐  ┌─────────┐  ┌─────────┐  ┌───────────────┐  │
│  │ Chat    │  │ Agent   │  │ Extract │  │ Risk          │  │
│  │ API     │  │ Logic   │  │ Intel   │  │ Scoring       │  │
│  └─────────┘  └─────────┘  └─────────┘  └───────────────┘  │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                    AI Agent Core                             │
│  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────┐ │
│  │ Conversation    │  │ Prompt          │  │ Response    │ │
│  │ Controller      │  │ Builder         │  │ Validator   │ │
│  ├─────────────────┤  ├─────────────────┤  ├─────────────┤ │
│  │ Memory          │  │ Persona         │  │ Safety      │ │
│  │ Manager         │  │ Manager         │  │ Filter      │ │
│  └─────────────────┘  └─────────────────┘  └─────────────┘ │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                    SQLite Database                           │
│  conversations │ messages │ extracted_indicators             │
└─────────────────────────────────────────────────────────────┘
```

## 📁 Project Structure

```
Honeypot/
├── agent/                    # AI Agent Core Logic
│   ├── __init__.py
│   ├── controller.py         # Conversation Controller
│   ├── prompt_builder.py     # Dynamic Prompt Construction
│   ├── persona.py            # Persona Management
│   ├── response_validator.py # Safety & Validation
│   └── memory.py             # Sliding Window Memory
│
├── backend/                  # FastAPI Backend
│   ├── __init__.py
│   ├── main.py               # FastAPI App Entry
│   ├── api/
│   │   ├── __init__.py
│   │   └── routes.py         # API Endpoints
│   ├── database/
│   │   ├── __init__.py
│   │   ├── models.py         # SQLAlchemy Models
│   │   └── database.py       # DB Connection
│   └── services/
│       ├── __init__.py
│       ├── chat_service.py   # Chat Orchestration
│       ├── extraction.py     # Intelligence Extraction
│       └── risk_scoring.py   # Risk Score Calculation
│
├── frontend/                 # Streamlit Dashboard
│   ├── app.py                # Main Streamlit App
│   ├── components/
│   │   ├── chat_panel.py     # Chat Interface
│   │   └── intel_panel.py    # Intelligence Display
│   └── styles/
│       └── custom.css        # Custom Styling
│
├── config/
│   └── settings.py           # Configuration
│
├── data/
│   └── honeypot.db           # SQLite Database
│
├── requirements.txt
├── .env.example
└── README.md
```

## 🚀 Quick Start

### 1. Install Dependencies

```bash
cd Honeypot
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Configure Environment

```bash
cp .env.example .env
# Edit .env and add your LLM API key
```

### 3. Start Backend

```bash
uvicorn backend.main:app --reload --port 8000
```

### 4. Start Frontend

```bash
streamlit run frontend/app.py
```

### 5. Access Dashboard

Open `http://localhost:8501` in your browser.

## 🔧 Configuration

| Variable | Description | Default |
|----------|-------------|---------|
| `LLM_API_KEY` | Your LLM API key | Required |
| `LLM_PROVIDER` | LLM provider (openai/anthropic/google) | `google` |
| `LLM_MODEL` | Model name | `gemini-2.0-flash` |
| `DATABASE_URL` | SQLite database path | `data/honeypot.db` |

## ⚠️ Ethical Considerations

- ✅ All conversations are synthetic simulations
- ✅ No real financial interactions occur
- ✅ User consent is required before engagement
- ✅ Purpose is research and protection only
- ✅ No real personal data is used or exposed

## 📊 Features

### Agent Capabilities
- 🎭 Believable elderly persona simulation
- 🔄 Dynamic conversation stalling
- 🛡️ Built-in safety guardrails
- 📝 Context-aware responses

### Intelligence Extraction
- 📱 Phone number detection
- 💳 UPI ID extraction
- 🔗 URL identification
- 🏷️ Scam type classification

### Risk Scoring
- 📈 Real-time risk assessment
- 📋 Explainable scoring breakdown
- ⚡ Rule-based evaluation

## 🏆 Success Criteria

- ✅ Realistic 5+ minute conversations
- ✅ Automatic indicator extraction
- ✅ Clear risk summary
- ✅ Demo in under 2 minutes

---

**Built for Hackathon MVP** | Text-based | Single Persona | Local Deployment
