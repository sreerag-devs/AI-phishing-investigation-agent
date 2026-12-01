"""
AI Phishing Investigation and Response Agent
Streamlit Web Application
"""
import streamlit as st
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
from datetime import datetime
import os
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Import agent modules
from src.agent import PhishingInvestigationAgent, InvestigationReport
from src.explainer import ExplainerEngine
from src.recommendations import RecommendationEngine
from src.utils import truncate_text

# Page configuration
st.set_page_config(
    page_title="AI Phishing Investigation Agent",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS
st.markdown("""
    <style>
    .main-header {
        font-size: 2.5rem;
        color: #1f77b4;
        font-weight: bold;
        margin-bottom: 0.5rem;
    }
    .risk-high {
        background-color: #ff4444;
        color: white;
        padding: 1rem;
        border-radius: 0.5rem;
        font-weight: bold;
        font-size: 1.2rem;
    }
    .risk-medium {
        background-color: #ffaa00;
        color: white;
        padding: 1rem;
        border-radius: 0.5rem;
        font-weight: bold;
        font-size: 1.2rem;
    }
    .risk-low {
        background-color: #44aa44;
        color: white;
        padding: 1rem;
        border-radius: 0.5rem;
        font-weight: bold;
        font-size: 1.2rem;
    }
    .indicator-box {
        background-color: #f0f2f6;
        padding: 1rem;
        border-radius: 0.5rem;
        margin: 0.5rem 0;
    }
    .evidence-item {
        background-color: #e8f4f8;
        padding: 0.5rem;
        border-left: 3px solid #1f77b4;
        margin: 0.3rem 0;
    }
    </style>
    """, unsafe_allow_html=True)

# Initialize session state
if 'investigation_history' not in st.session_state:
    st.session_state.investigation_history = []

if 'agent' not in st.session_state:
    st.session_state.agent = PhishingInvestigationAgent()

if 'explainer' not in st.session_state:
    use_llm = bool(os.getenv('OPENAI_API_KEY') and os.getenv('OPENAI_API_KEY') != 'your_api_key_here')
    st.session_state.explainer = ExplainerEngine(use_llm=use_llm)

if 'recommender' not in st.session_state:
    st.session_state.recommender = RecommendationEngine()


def render_risk_badge(risk_level: str, risk_score: float):
    """Render risk level badge."""
    if risk_level == "HIGH":
        st.markdown(f'<div class="risk-high">⚠️ HIGH RISK (Score: {risk_score:.1f}/100)</div>',
                   unsafe_allow_html=True)
    elif risk_level == "MEDIUM":
        st.markdown(f'<div class="risk-medium">⚡ MEDIUM RISK (Score: {risk_score:.1f}/100)</div>',
                   unsafe_allow_html=True)
    else:
        st.markdown(f'<div class="risk-low">✓ LOW RISK (Score: {risk_score:.1f}/100)</div>',
                   unsafe_allow_html=True)


def render_investigation_trace(report: InvestigationReport):
    """Render the agent's investigation decision trace."""
    st.subheader("🔍 Investigation Trace")
    st.write("The agent decided which tools to use based on available information:")

    for step in report.investigation_trace:
        with st.expander(f"Step {step['step_number']}: {step['step']}", expanded=False):
            st.write(f"**Action:** {step['description']}")
            if step['findings']:
                st.write("**Findings:**")
                st.json(step['findings'])


def render_indicators_evidence(report: InvestigationReport):
    """Render indicators and evidence."""
    st.subheader("⚠️ Detected Warning Signs")

    if not report.indicators:
        st.success("No significant phishing indicators detected.")
        return

    for indicator in report.indicators:
        st.markdown(f'<div class="indicator-box">🔸 <strong>{indicator}</strong></div>',
                   unsafe_allow_html=True)

        # Show evidence if available
        if indicator in report.evidence:
            evidence_items = report.evidence[indicator]
            if isinstance(evidence_items, list):
                for item in evidence_items[:3]:
                    st.markdown(f'<div class="evidence-item">Evidence: {item}</div>',
                              unsafe_allow_html=True)
            else:
                st.markdown(f'<div class="evidence-item">Evidence: {evidence_items}</div>',
                          unsafe_allow_html=True)


def render_recommendations(report: InvestigationReport):
    """Render safety recommendations."""
    st.subheader("🛡️ Safety Recommendations")

    for i, recommendation in enumerate(report.recommendations, 1):
        if recommendation.startswith("🚫") or recommendation.startswith("⚠️"):
            st.error(recommendation)
        elif recommendation.startswith("✓"):
            st.success(recommendation)
        else:
            st.info(recommendation)


def dashboard_page():
    """Main dashboard page."""
    st.markdown('<h1 class="main-header">🛡️ AI Phishing Investigation Agent</h1>',
               unsafe_allow_html=True)
    st.markdown("**An Educational Tool for Detecting Phishing Emails**")

    st.markdown("---")

    # Overview metrics
    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric("Total Investigations", len(st.session_state.investigation_history))

    with col2:
        high_risk_count = sum(1 for inv in st.session_state.investigation_history
                             if inv['risk_level'] == 'HIGH')
        st.metric("High Risk Detected", high_risk_count)

    with col3:
        if st.session_state.investigation_history:
            avg_score = sum(inv['risk_score'] for inv in st.session_state.investigation_history) / len(st.session_state.investigation_history)
            st.metric("Avg Risk Score", f"{avg_score:.1f}")
        else:
            st.metric("Avg Risk Score", "N/A")

    with col4:
        medium_risk_count = sum(1 for inv in st.session_state.investigation_history
                               if inv['risk_level'] == 'MEDIUM')
        st.metric("Medium Risk Detected", medium_risk_count)

    st.markdown("---")

    # Quick start
    col1, col2 = st.columns([2, 1])

    with col1:
        st.subheader("🚀 Get Started")
        st.write("""
        This AI agent helps you investigate suspicious emails by:

        1. **Analyzing email content** for phishing language patterns
        2. **Inspecting URLs** for suspicious characteristics
        3. **Checking sender** information for red flags
        4. **Assessing risk** with evidence-based scoring
        5. **Providing recommendations** for safe actions

        The agent uses a **goal-based architecture** - it decides which investigation tools
        to use based on the information available in each email.
        """)

        if st.button("🔍 Start New Investigation", type="primary", use_container_width=True):
            st.switch_page("pages/1_Email_Investigation.py") if hasattr(st, 'switch_page') else st.info("Navigate to 'Email Investigation' page")

    with col2:
        st.subheader("📊 System Info")
        st.info(f"""
        **Agent Type:** Goal-Based
        **Analysis Tools:** 3
        **Risk Levels:** 3
        **LLM Enhanced:** {'Yes' if st.session_state.explainer.use_llm else 'No'}
        """)

        st.subheader("🎯 Key Features")
        st.success("""
        ✓ Real-time analysis
        ✓ Evidence-based
        ✓ Explainable AI
        ✓ Educational focus
        """)

    # Recent investigations
    if st.session_state.investigation_history:
        st.markdown("---")
        st.subheader("📝 Recent Investigations")

        recent_df = pd.DataFrame([
            {
                'Timestamp': inv['timestamp'],
                'Risk Level': inv['risk_level'],
                'Risk Score': f"{inv['risk_score']:.1f}",
                'Indicators': len(inv['indicators']),
            }
            for inv in st.session_state.investigation_history[-5:][::-1]
        ])

        st.dataframe(recent_df, use_container_width=True, hide_index=True)


def investigation_page():
    """Email investigation page."""
    st.markdown('<h1 class="main-header">🔍 Email Investigation</h1>',
               unsafe_allow_html=True)

    # Load sample emails
    try:
        sample_df = pd.read_csv('data/sample_emails.csv')
        samples_available = True
    except:
        samples_available = False

    # Tabs for input method
    tab1, tab2 = st.tabs(["📝 Manual Input", "📋 Load Sample"])

    with tab1:
        st.subheader("Enter Email Information")

        col1, col2 = st.columns([2, 1])

        with col1:
            sender = st.text_input("Sender Email Address (optional)",
                                  placeholder="example@domain.com")

        with col2:
            subject = st.text_input("Subject Line (optional)",
                                   placeholder="Email subject")

        email_text = st.text_area(
            "Email Content *",
            height=300,
            placeholder="Paste the email content here...\n\nThe agent will analyze:\n- Language patterns\n- Urgency and threats\n- Credential requests\n- URLs (if present)\n- Sender patterns (if provided)"
        )

        if st.button("🔍 Investigate Email", type="primary", use_container_width=True):
            if not email_text or len(email_text.strip()) < 10:
                st.error("Please enter email content (at least 10 characters)")
            else:
                investigate_email(email_text, sender, subject)

    with tab2:
        if samples_available:
            st.subheader("Load Sample Email")

            # Filter options
            col1, col2 = st.columns(2)
            with col1:
                filter_type = st.selectbox("Filter by:",
                                          ["All", "Phishing", "Legitimate"])

            # Apply filter
            if filter_type == "Phishing":
                filtered_df = sample_df[sample_df['label'] == 1]
            elif filter_type == "Legitimate":
                filtered_df = sample_df[sample_df['label'] == 0]
            else:
                filtered_df = sample_df

            # Select sample
            sample_options = [
                f"#{row['email_id']}: {row['subject'][:50]}..."
                for _, row in filtered_df.iterrows()
            ]

            selected = st.selectbox("Select a sample email:", sample_options)

            if selected:
                email_id = int(selected.split(':')[0].replace('#', ''))
                sample_row = sample_df[sample_df['email_id'] == email_id].iloc[0]

                st.info(f"**From:** {sample_row['sender']}")
                st.info(f"**Subject:** {sample_row['subject']}")
                st.text_area("Email Content Preview:",
                           value=sample_row['email_text'],
                           height=200,
                           disabled=True)

                if sample_row['label'] == 1:
                    st.warning(f"⚠️ This is a **{sample_row['category']}** example from training data")
                else:
                    st.success(f"✓ This is a **{sample_row['category']}** example from training data")

                if st.button("🔍 Investigate This Sample", type="primary"):
                    investigate_email(
                        sample_row['email_text'],
                        sample_row['sender'],
                        sample_row['subject']
                    )
        else:
            st.warning("Sample emails not available. Use manual input instead.")


def investigate_email(email_text: str, sender: str, subject: str):
    """Run investigation and display results."""

    with st.spinner("🤖 AI Agent is investigating the email..."):
        # Run investigation
        report = st.session_state.agent.investigate(email_text, sender, subject)

        # Store in history
        st.session_state.investigation_history.append({
            'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            'risk_level': report.risk_level,
            'risk_score': report.risk_score,
            'indicators': report.indicators,
            'report': report
        })

    st.success("✅ Investigation Complete!")

    st.markdown("---")

    # Display results
    st.subheader("📊 Risk Assessment")

    col1, col2 = st.columns([2, 1])

    with col1:
        render_risk_badge(report.risk_level, report.risk_score)
        st.write("")
        st.write(report.summary)

    with col2:
        # Risk gauge
        fig = go.Figure(go.Indicator(
            mode="gauge+number",
            value=report.risk_score,
            title={'text': "Risk Score"},
            gauge={
                'axis': {'range': [0, 100]},
                'bar': {'color': "darkred" if report.risk_score > 65 else "orange" if report.risk_score > 30 else "green"},
                'steps': [
                    {'range': [0, 30], 'color': "lightgreen"},
                    {'range': [30, 65], 'color': "lightyellow"},
                    {'range': [65, 100], 'color': "lightcoral"}
                ],
                'threshold': {
                    'line': {'color': "red", 'width': 4},
                    'thickness': 0.75,
                    'value': 65
                }
            }
        ))
        fig.update_layout(height=250, margin=dict(l=20, r=20, t=40, b=20))
        st.plotly_chart(fig, use_container_width=True)

    st.markdown("---")

    # Tabs for detailed results
    tab1, tab2, tab3, tab4 = st.tabs(["⚠️ Indicators", "🔍 Investigation Trace",
                                       "🛡️ Recommendations", "ℹ️ Details"])

    with tab1:
        render_indicators_evidence(report)

    with tab2:
        render_investigation_trace(report)

    with tab3:
        render_recommendations(report)

    with tab4:
        st.subheader("📋 Investigation Details")

        col1, col2 = st.columns(2)

        with col1:
            st.metric("Confidence Level", f"{report.confidence:.1%}")
            st.metric("Indicators Found", len(report.indicators))
            st.metric("URLs Analyzed", report.details.get('url_count', 0))

        with col2:
            st.metric("Email Length", f"{report.details.get('email_length', 0)} chars")
            st.metric("Tools Used", len(report.details.get('tools_used', [])))
            st.metric("Has Sender Info", "Yes" if report.details.get('has_sender') else "No")

        if report.limitations:
            st.subheader("⚠️ Limitations")
            for limitation in report.limitations:
                st.warning(limitation)

        # Educational explanation
        st.subheader("📚 Educational Explanation")
        edu_explanation = st.session_state.explainer.explain_for_education(report)
        st.info(edu_explanation)


def history_page():
    """Investigation history page."""
    st.markdown('<h1 class="main-header">📜 Investigation History</h1>',
               unsafe_allow_html=True)

    if not st.session_state.investigation_history:
        st.info("No investigations yet. Start by investigating an email!")
        return

    st.write(f"**Total Investigations:** {len(st.session_state.investigation_history)}")

    # Summary statistics
    col1, col2, col3 = st.columns(3)

    risk_counts = pd.Series([inv['risk_level'] for inv in st.session_state.investigation_history]).value_counts()

    with col1:
        st.metric("High Risk", risk_counts.get('HIGH', 0))
    with col2:
        st.metric("Medium Risk", risk_counts.get('MEDIUM', 0))
    with col3:
        st.metric("Low Risk", risk_counts.get('LOW', 0))

    # Visualization
    col1, col2 = st.columns(2)

    with col1:
        # Risk level distribution
        fig = px.pie(
            values=risk_counts.values,
            names=risk_counts.index,
            title="Risk Level Distribution",
            color=risk_counts.index,
            color_discrete_map={'HIGH': '#ff4444', 'MEDIUM': '#ffaa00', 'LOW': '#44aa44'}
        )
        st.plotly_chart(fig, use_container_width=True)

    with col2:
        # Risk scores over time
        scores_df = pd.DataFrame([
            {'Investigation': i+1, 'Risk Score': inv['risk_score']}
            for i, inv in enumerate(st.session_state.investigation_history)
        ])
        fig = px.line(scores_df, x='Investigation', y='Risk Score',
                     title="Risk Scores Over Time", markers=True)
        fig.add_hline(y=65, line_dash="dash", line_color="red", annotation_text="High Risk")
        fig.add_hline(y=30, line_dash="dash", line_color="orange", annotation_text="Medium Risk")
        st.plotly_chart(fig, use_container_width=True)

    # Detailed history table
    st.subheader("📋 Detailed History")

    history_df = pd.DataFrame([
        {
            'Time': inv['timestamp'],
            'Risk Level': inv['risk_level'],
            'Risk Score': f"{inv['risk_score']:.1f}",
            'Indicators': len(inv['indicators']),
            'Top Indicator': inv['indicators'][0] if inv['indicators'] else 'None'
        }
        for inv in st.session_state.investigation_history[::-1]
    ])

    st.dataframe(history_df, use_container_width=True, hide_index=True)

    # Clear history button
    if st.button("🗑️ Clear History", type="secondary"):
        if st.confirm("Are you sure you want to clear all investigation history?"):
            st.session_state.investigation_history = []
            st.rerun()


def about_page():
    """About the AI agent page."""
    st.markdown('<h1 class="main-header">ℹ️ About the AI Agent</h1>',
               unsafe_allow_html=True)

    st.markdown("""
    ## 🤖 Goal-Based AI Architecture

    This system implements a **goal-based AI agent** that dynamically selects investigation tools
    based on the email's characteristics.

    ### PEAS Description

    **Performance Measure:**
    - Accurately identify phishing indicators
    - Provide evidence-backed explanations
    - Minimize false positives
    - Help users make safer decisions

    **Environment:**
    - Email content (text, sender, subject, URLs)
    - Suspicious patterns and linguistic markers
    - URL structures and domain characteristics
    - User context (students, non-technical users)

    **Actuators (Actions):**
    - Email content analysis (urgency, threats, credentials)
    - Sender address inspection
    - URL extraction and safety analysis
    - Risk scoring and classification
    - Explanation generation

    **Sensors (Perception):**
    - Email text parsing
    - URL extraction
    - Pattern recognition (regex, NLP)
    - Feature extraction

    ### 🎯 How the Agent Decides

    The agent doesn't blindly run every check. Instead, it:

    1. **Perceives** the input (email text, sender, subject)
    2. **Analyzes** what information is available
    3. **Decides** which tools are applicable:
       - Has sufficient content? → Run email analysis
       - Has sender info? → Inspect sender patterns
       - Contains URLs? → Analyze URL safety
       - Short text, no URLs? → Skip irrelevant checks
    4. **Executes** selected investigation tools
    5. **Aggregates** evidence from all checks
    6. **Generates** risk assessment with recommendations

    ### 🔧 Investigation Tools

    **1. Email Content Analyzer**
    - Detects urgency and time pressure
    - Identifies threats and fear tactics
    - Recognizes credential requests
    - Finds account warnings
    - Spots impersonation attempts

    **2. URL Safety Analyzer**
    - Checks for IP addresses as hosts
    - Detects suspicious domains
    - Identifies URL shorteners
    - Finds typosquatting attempts
    - Validates domain characteristics
    - Never visits actual URLs (safe analysis)

    **3. Sender Inspector**
    - Validates sender address patterns
    - Checks for domain mismatches
    - Identifies free email providers claiming official status

    ### 📊 Risk Scoring System

    **Transparent Scoring:**
    - Email Content: 40% weight
    - URLs: 35% weight
    - Sender: 25% weight

    **Risk Levels:**
    - **LOW:** 0-29 points (Appears safe)
    - **MEDIUM:** 30-64 points (Suspicious, verify)
    - **HIGH:** 65-100 points (Likely phishing)

    ### 🎓 Educational Purpose

    This tool is designed for education, helping users:
    - Understand common phishing tactics
    - Learn to identify warning signs
    - Make informed decisions about email safety
    - Practice critical thinking about suspicious emails

    ### ⚠️ Limitations

    - Analysis based on content patterns only
    - Cannot verify actual sender identity
    - No access to real-time threat intelligence
    - Some sophisticated attacks may not be detected
    - Should not be the only security measure

    ### 👥 Project Team

    - Pullanhiodan Sreerag
    - Benny Jerit
    - Nandana Bharathan Nair
    - Sreejith Ambadath Suresh

    **Course:** Artificial Intelligence
    **Project Type:** Semester Project
    **Institution:** University
    """)


# Main navigation
def main():
    """Main application."""

    # Sidebar navigation
    st.sidebar.title("🛡️ Navigation")

    page = st.sidebar.radio(
        "Go to:",
        ["🏠 Dashboard", "🔍 Email Investigation", "📜 History", "ℹ️ About"]
    )

    st.sidebar.markdown("---")
    st.sidebar.subheader("📊 Quick Stats")
    st.sidebar.metric("Investigations", len(st.session_state.investigation_history))

    if st.session_state.investigation_history:
        high_risk = sum(1 for inv in st.session_state.investigation_history if inv['risk_level'] == 'HIGH')
        st.sidebar.metric("High Risk Found", high_risk)

    st.sidebar.markdown("---")
    st.sidebar.info("""
    **🎓 Educational Tool**

    This AI agent helps identify
    phishing emails using
    goal-based decision making.

    **Note:** This is for educational
    purposes. Always use official
    security tools for real protection.
    """)

    # Route to selected page
    if page == "🏠 Dashboard":
        dashboard_page()
    elif page == "🔍 Email Investigation":
        investigation_page()
    elif page == "📜 History":
        history_page()
    elif page == "ℹ️ About":
        about_page()


if __name__ == "__main__":
    main()
