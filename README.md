# AI Phishing Investigation and Response Agent

**An Educational Tool for Detecting and Understanding Phishing Emails**

[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## 📚 Table of Contents

- [Overview](#overview)
- [Features](#features)
- [System Architecture](#system-architecture)
- [Installation](#installation)
- [Usage](#usage)
- [Project Structure](#project-structure)
- [Testing](#testing)
- [Evaluation](#evaluation)
- [Demo Examples](#demo-examples)
- [Limitations](#limitations)
- [Project Team](#project-team)

## 🎯 Overview

This project implements a **goal-based AI agent** that investigates suspicious emails to help university students and everyday users identify phishing attempts. The agent dynamically selects investigation tools based on available information, providing evidence-backed assessments and educational explanations.

**Key Innovation:** Unlike systems that blindly run every check, our agent genuinely decides which investigation tools are applicable based on the email's characteristics.

## ✨ Features

### Core Capabilities

- **🔍 Email Content Analysis**: Detects urgency, threats, credential requests, and suspicious patterns
- **🔗 URL Safety Inspection**: Analyzes URLs without visiting them (safe analysis)
- **📧 Sender Verification**: Checks sender address for suspicious patterns
- **⚖️ Risk Scoring**: Transparent 0-100 scoring with LOW/MEDIUM/HIGH levels
- **💡 Explainable AI**: Every warning backed by evidence from the email
- **🛡️ Safety Recommendations**: Context-aware advice for safe actions

### Agent Architecture

- **Goal-Based Decision Making**: Selects tools dynamically based on available data
- **Investigation Trace**: Shows exactly which tools were used and why
- **Evidence Collection**: Maintains clear chain of reasoning
- **Uncertainty Handling**: Acknowledges limitations and missing information

### User Interface

- **📊 Interactive Dashboard**: Real-time investigation with visual results
- **📝 Investigation History**: Track past analyses (session-based)
- **📚 Educational Mode**: Learn about phishing tactics while investigating
- **🎨 Professional Design**: Clean, accessible Streamlit interface

## 🏗️ System Architecture

### PEAS Description

**Performance Measure:**
- Accurately identify phishing indicators
- Provide evidence-backed explanations
- Minimize false positives
- Help users make safer decisions

**Environment:**
- Email content, sender, subject lines
- URLs and domain characteristics
- Suspicious language patterns

**Actuators (Actions):**
- Email content analysis
- URL safety analysis
- Sender inspection
- Risk assessment
- Explanation generation

**Sensors (Perception):**
- Text parsing and feature extraction
- URL extraction
- Pattern recognition (regex + NLP)

### Agent Decision Flow

```
1. PERCEIVE: Parse email input
2. ANALYZE: Identify available information
3. DECIDE: Select applicable tools:
   ├─ Has content? → Email analysis
   ├─ Has sender? → Sender inspection
   └─ Has URLs? → URL analysis
4. EXECUTE: Run selected tools
5. AGGREGATE: Combine evidence
6. ASSESS: Calculate risk score
7. REPORT: Generate findings
```

### Technology Stack

- **Language**: Python 3.11+
- **Web Framework**: Streamlit
- **ML/NLP**: scikit-learn (TF-IDF + Logistic Regression)
- **Data Processing**: pandas, numpy
- **Visualization**: plotly, matplotlib
- **Testing**: pytest
- **Optional**: OpenAI API for enhanced explanations

## 🚀 Installation

### Prerequisites

- Python 3.11 or higher
- pip package manager
- Virtual environment (recommended)

### Step 1: Clone/Download Project

```bash
cd ai-phishing-agent
```

### Step 2: Create Virtual Environment

**Windows:**
```bash
python -m venv venv
venv\Scripts\activate
```

**macOS/Linux:**
```bash
python3 -m venv venv
source venv/bin/activate
```

### Step 3: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 4: (Optional) Configure API Key

For enhanced LLM explanations (not required):

```bash
cp .env.example .env
# Edit .env and add your OpenAI API key
```

**Note:** The application works perfectly without an API key using rule-based explanations.

## 💻 Usage

### Running the Web Application

```bash
streamlit run app.py
```

The application will open in your browser at `http://localhost:8501`

### Using the Application

1. **Navigate to "Email Investigation"**
2. **Choose input method:**
   - Manual: Paste email content, sender, subject
   - Sample: Load pre-labeled example emails
3. **Click "Investigate Email"**
4. **Review results:**
   - Risk assessment and score
   - Detected warning signs with evidence
   - Investigation trace (agent decisions)
   - Safety recommendations
   - Educational explanations

### Command-Line Usage

```python
from src.agent import PhishingInvestigationAgent

agent = PhishingInvestigationAgent()

report = agent.investigate(
    email_text="URGENT: Verify your password now!",
    sender="security@fake-bank.com",
    subject="Account Suspended"
)

print(f"Risk Level: {report.risk_level}")
print(f"Risk Score: {report.risk_score:.1f}/100")
print(f"Indicators: {report.indicators}")
```

## 📁 Project Structure

```
ai-phishing-agent/
├── app.py                      # Main Streamlit application
├── requirements.txt            # Python dependencies
├── .env.example               # Environment variables template
├── .gitignore                 # Git ignore rules
├── README.md                  # This file
│
├── src/                       # Core modules
│   ├── agent.py              # Goal-based AI agent
│   ├── email_analyzer.py     # Email content analysis
│   ├── url_analyzer.py       # URL safety analysis
│   ├── risk_engine.py        # Risk scoring system
│   ├── explainer.py          # Explanation generation
│   ├── recommendations.py    # Safety recommendations
│   ├── models.py             # ML classifier (optional)
│   └── utils.py              # Utility functions
│
├── data/                      # Data files
│   └── sample_emails.csv     # Labeled example emails
│
├── tests/                     # Automated tests
│   ├── test_agent.py         # Agent tests
│   ├── test_email_analyzer.py # Email analyzer tests
│   ├── test_url_analyzer.py   # URL analyzer tests
│   └── test_risk_engine.py    # Risk engine tests
│
├── scripts/                   # Utility scripts
│   └── evaluate.py           # Evaluation script
│
└── docs/                      # Documentation
    ├── architecture.md        # System architecture
    └── evaluation_plan.md     # Evaluation methodology
```

## 🧪 Testing

### Run All Tests

```bash
pytest tests/ -v
```

### Run Specific Test File

```bash
pytest tests/test_agent.py -v
```

### Run with Coverage

```bash
pytest tests/ --cov=src --cov-report=html
```

### Expected Test Results

All tests should pass. The test suite covers:
- Email content analysis patterns
- URL suspicious characteristic detection
- Agent decision-making logic
- Risk scoring calculations
- Edge cases and error handling

## 📊 Evaluation

### Run Evaluation on Sample Dataset

```bash
python scripts/evaluate.py
```

This will:
1. Load labeled sample emails
2. Run investigation on each email
3. Calculate performance metrics
4. Generate visualization charts
5. Print detailed results

### Evaluation Metrics

- **Accuracy**: Overall correctness
- **Precision**: Accuracy of phishing predictions
- **Recall**: Percentage of phishing caught
- **F1-Score**: Harmonic mean of precision/recall
- **False Positive Rate**: Legitimate emails flagged incorrectly
- **False Negative Rate**: Phishing emails missed

### Sample Dataset

- **Total**: 20 emails (10 phishing, 10 legitimate)
- **Purpose**: Demonstration and testing
- **Source**: Synthetic examples based on common patterns
- **Limitation**: Not representative of real-world distribution

**Note**: This is a synthetic demonstration dataset. For production use, train on real-world labeled data.

## 🎭 Demo Examples

### Example 1: High-Risk Phishing Email

**Input:**
```
URGENT SECURITY ALERT

Your account has been suspended due to suspicious activity.

Click here to verify your password: http://192.168.1.1/verify

You have 1 hour or your account will be permanently deleted!
```

**Agent's Investigation:**
- ✓ Runs email content analysis (detects urgency + threats + credentials)
- ✓ Inspects URL (finds IP address + suspicious keywords)
- ✓ No sender info provided (notes limitation)

**Result:**
- Risk: **HIGH (85/100)**
- Indicators: Urgency, threats, credential request, IP-based URL
- Recommendation: DO NOT click, delete immediately

### Example 2: Legitimate Email

**Input:**
```
Hi Sarah,

Thanks for your email. I've reviewed the document and 
everything looks good.

Let's meet Tuesday to discuss next steps.

Best,
Mike
```

**Agent's Investigation:**
- ✓ Runs email content analysis (no suspicious patterns)
- ✓ No URLs found (skips URL analysis)
- ✓ No sender provided (notes limitation)

**Result:**
- Risk: **LOW (5/100)**
- Indicators: None
- Recommendation: Appears safe, practice general caution

### Example 3: Medium-Risk Suspicious Email

**Input:**
```
Dear Customer,

Your package delivery failed. Update your address:
http://delivery-update.tk/track

Delivery Team
```

**Agent's Investigation:**
- ✓ Email analysis (generic greeting, moderate urgency)
- ✓ URL analysis (suspicious TLD .tk)
- ✓ No sender info

**Result:**
- Risk: **MEDIUM (45/100)**
- Indicators: Generic greeting, suspicious domain
- Recommendation: Verify independently before clicking

## ⚠️ Limitations

### Technical Limitations

- **Pattern-Based**: Relies on known phishing patterns
- **No Real-Time Data**: Cannot access threat intelligence feeds
- **Static Analysis**: Cannot verify actual sender identity
- **No Attachment Analysis**: Does not inspect file attachments
- **Evasion**: Sophisticated attacks may bypass detection

### Scope Limitations

- **Educational Purpose**: Not a replacement for enterprise security
- **Synthetic Data**: Evaluation on limited synthetic dataset
- **English Only**: Optimized for English language emails
- **No Email Integration**: Requires manual copy-paste

### Important Notes

- **Always use official security tools for production email filtering**
- **This tool is for education and demonstration purposes**
- **Real-world phishing detection requires multiple layers of defense**
- **Some legitimate emails may be flagged (false positives)**
- **Some sophisticated phishing may be missed (false negatives)**

## 🎓 Educational Value

This project demonstrates:

1. **Goal-Based Agent Architecture**: Dynamic tool selection
2. **Evidence-Based AI**: Explainable decision-making
3. **Cybersecurity Awareness**: Understanding phishing tactics
4. **Software Engineering**: Modular design, testing, documentation
5. **Machine Learning**: Optional classification component
6. **User Interface Design**: Accessible, informative presentation

## 👥 Project Team

- **Pullanhiodan Sreerag**
- **Benny Jerit**
- **Nandana Bharathan Nair**
- **Sreejith Ambadath Suresh**

**Course**: Artificial Intelligence  
**Project Type**: Semester Project  
**Institution**: University  
**Year**: 2026

## 📝 License

This project is created for educational purposes.

## 🙏 Acknowledgments

- University faculty for project guidance
- Open-source community for tools and libraries
- Cybersecurity research community for phishing pattern insights

## 📧 Contact

For questions about this educational project, please contact the project team.

---

**⚠️ Disclaimer**: This is an educational tool for learning about phishing detection. It should not be used as the sole means of email security. Always use professional security tools and services for protecting against real phishing threats.

**🔒 Privacy**: This tool processes emails locally and does not store or transmit email content except optionally to OpenAI API if configured with API key for enhanced explanations.
