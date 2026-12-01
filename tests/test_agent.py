"""
Tests for AI Agent
"""
import pytest
from src.agent import PhishingInvestigationAgent, InvestigationStep


def test_agent_initialization():
    """Test that agent initializes correctly."""
    agent = PhishingInvestigationAgent()
    assert agent is not None
    assert agent.email_analyzer is not None
    assert agent.url_analyzer is not None


def test_basic_investigation():
    """Test basic investigation flow."""
    agent = PhishingInvestigationAgent()

    email = "URGENT: Verify your password immediately or your account will be closed!"
    result = agent.investigate(email)

    assert result is not None
    assert result.risk_level in ["LOW", "MEDIUM", "HIGH"]
    assert 0 <= result.risk_score <= 100
    assert len(result.investigation_trace) > 0


def test_high_risk_phishing():
    """Test detection of high-risk phishing email."""
    agent = PhishingInvestigationAgent()

    phishing_email = """
    URGENT SECURITY ALERT!

    Your account has been suspended due to suspicious activity.

    Click here to verify your password and credit card: http://192.168.1.1/verify

    You have 1 hour or your account will be permanently deleted!
    """

    result = agent.investigate(phishing_email)

    assert result.risk_level in ["MEDIUM", "HIGH"]
    assert result.risk_score > 30
    assert len(result.indicators) >= 3


def test_legitimate_email():
    """Test legitimate email scores low."""
    agent = PhishingInvestigationAgent()

    legitimate = """
    Hi John,

    Thanks for your email. I've reviewed the document and everything looks good.

    Let's meet next Tuesday to discuss the next steps.

    Best,
    Sarah
    """

    result = agent.investigate(legitimate)

    assert result.risk_level == "LOW"
    assert result.risk_score < 30


def test_agent_tool_selection():
    """Test that agent selects appropriate tools."""
    agent = PhishingInvestigationAgent()

    # Email with URL
    email_with_url = "Check this out: http://suspicious.tk/page"
    result1 = agent.investigate(email_with_url)

    # Should run URL analysis
    tools_used = [step['step'] for step in result1.investigation_trace]
    assert InvestigationStep.ANALYZE_URLS.value in tools_used

    # Email without URL
    email_no_url = "Your account needs verification immediately!"
    result2 = agent.investigate(email_no_url)

    # Investigation trace should show URL analysis was considered
    assert len(result2.investigation_trace) > 0


def test_sender_inspection():
    """Test sender inspection when sender provided."""
    agent = PhishingInvestigationAgent()

    email = "Your PayPal account needs attention."
    sender = "noreply@fake-paypal.com"

    result = agent.investigate(email, sender=sender)

    # Should inspect sender
    tools_used = [step['step'] for step in result.investigation_trace]
    assert InvestigationStep.INSPECT_SENDER.value in tools_used


def test_no_sender_handling():
    """Test handling when no sender provided."""
    agent = PhishingInvestigationAgent()

    email = "URGENT: Verify your account!"
    result = agent.investigate(email, sender="")

    # Should note lack of sender info
    assert any('sender' in note.lower() for note in result.limitations)


def test_short_email_handling():
    """Test handling of very short email."""
    agent = PhishingInvestigationAgent()

    result = agent.investigate("Hi")

    # Should handle gracefully
    assert result.risk_level == "LOW"
    assert len(result.limitations) > 0


def test_investigation_trace_completeness():
    """Test that investigation trace is complete."""
    agent = PhishingInvestigationAgent()

    email = "Test email with URL: http://example.com"
    sender = "test@example.com"
    subject = "Test Subject"

    result = agent.investigate(email, sender, subject)

    # Should have multiple steps
    assert len(result.investigation_trace) >= 3

    # Should have parse, assess, and generate steps
    step_types = [step['step'] for step in result.investigation_trace]
    assert InvestigationStep.PARSE_INPUT.value in step_types
    assert InvestigationStep.ASSESS_RISK.value in step_types


def test_confidence_calculation():
    """Test confidence level calculation."""
    agent = PhishingInvestigationAgent()

    # More complete information should give higher confidence
    result1 = agent.investigate(
        "URGENT: Verify your account http://test.com",
        sender="test@example.com",
        subject="Urgent"
    )

    # Less information should give lower confidence
    result2 = agent.investigate("Hi")

    assert 0 <= result1.confidence <= 1.0
    assert 0 <= result2.confidence <= 1.0


def test_evidence_collection():
    """Test that evidence is properly collected."""
    agent = PhishingInvestigationAgent()

    email = "URGENT: Enter your password now! http://192.168.1.1/login"
    result = agent.investigate(email)

    # Should have evidence for indicators
    if result.indicators:
        assert len(result.evidence) > 0


def test_recommendations_generation():
    """Test that recommendations are generated."""
    agent = PhishingInvestigationAgent()

    email = "URGENT: Verify your password!"
    result = agent.investigate(email)

    assert len(result.recommendations) > 0
    assert isinstance(result.recommendations[0], str)


def test_details_collection():
    """Test that investigation details are collected."""
    agent = PhishingInvestigationAgent()

    email = "Test email"
    sender = "test@example.com"

    result = agent.investigate(email, sender=sender)

    assert 'email_length' in result.details
    assert 'has_sender' in result.details
    assert 'tools_used' in result.details


def test_multiple_urls():
    """Test handling of multiple URLs."""
    agent = PhishingInvestigationAgent()

    email = """
    Check these links:
    http://example1.com
    http://suspicious.tk
    http://192.168.1.1
    """

    result = agent.investigate(email)

    assert result.details.get('url_count', 0) >= 3


def test_subject_analysis():
    """Test that subject line is analyzed."""
    agent = PhishingInvestigationAgent()

    # Urgent subject
    result = agent.investigate(
        "Your account needs attention.",
        subject="URGENT: ACTION REQUIRED"
    )

    # Should detect urgency from subject
    assert result.risk_score > 0


def test_summary_generation():
    """Test summary generation."""
    agent = PhishingInvestigationAgent()

    email = "URGENT: Verify now!"
    result = agent.investigate(email)

    assert isinstance(result.summary, str)
    assert len(result.summary) > 0
    assert result.risk_level in result.summary


def test_limitations_reporting():
    """Test that limitations are reported."""
    agent = PhishingInvestigationAgent()

    # Minimal information
    result = agent.investigate("Hi", sender="", subject="")

    # Should have limitations
    assert len(result.limitations) > 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
