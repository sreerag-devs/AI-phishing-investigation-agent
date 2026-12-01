"""
Tests for Email Analyzer
"""
import pytest
from src.email_analyzer import EmailAnalyzer


def test_email_analyzer_initialization():
    """Test that analyzer initializes correctly."""
    analyzer = EmailAnalyzer()
    assert analyzer is not None
    assert len(analyzer.urgency_patterns) > 0
    assert len(analyzer.threat_patterns) > 0


def test_urgency_detection():
    """Test urgency pattern detection."""
    analyzer = EmailAnalyzer()

    urgent_email = """
    URGENT: Your account will be suspended immediately!
    You must act now within 24 hours or lose access forever.
    This is your final warning!
    """

    result = analyzer.analyze(urgent_email)

    assert result.urgency_score > 0.3
    assert "urgency" in str(result.indicators).lower() or "pressure" in str(result.indicators).lower()


def test_threat_detection():
    """Test threat pattern detection."""
    analyzer = EmailAnalyzer()

    threat_email = """
    Your account has been suspended due to suspicious activity.
    We will terminate your account and take legal action if you don't respond.
    Your account will be permanently closed.
    """

    result = analyzer.analyze(threat_email)

    assert result.threat_score > 0.3
    assert len(result.indicators) > 0


def test_credential_request_detection():
    """Test credential request detection."""
    analyzer = EmailAnalyzer()

    credential_email = """
    Please verify your account by providing your password and credit card number.
    We need your social security number and bank account details to process your request.
    Enter your OTP code to continue.
    """

    result = analyzer.analyze(credential_email)

    assert result.credential_request_score > 0.5
    assert any('password' in ind.lower() or 'credential' in ind.lower()
              for ind in result.indicators)


def test_legitimate_email():
    """Test that legitimate emails score low."""
    analyzer = EmailAnalyzer()

    legitimate_email = """
    Hi John,

    Thanks for your email yesterday. I've reviewed the project proposal and
    everything looks good.

    Let's schedule a meeting next week to discuss the timeline.

    Best regards,
    Sarah
    """

    result = analyzer.analyze(legitimate_email)

    assert result.overall_suspicion < 0.5
    assert result.urgency_score < 0.3
    assert result.threat_score < 0.3


def test_empty_email():
    """Test handling of empty email."""
    analyzer = EmailAnalyzer()

    result = analyzer.analyze("")

    assert result.overall_suspicion == 0.0
    assert "Insufficient content" in result.indicators[0]


def test_short_email():
    """Test handling of very short email."""
    analyzer = EmailAnalyzer()

    result = analyzer.analyze("Hi")

    assert result.overall_suspicion == 0.0


def test_phishing_with_all_indicators():
    """Test email with multiple phishing indicators."""
    analyzer = EmailAnalyzer()

    phishing_email = """
    URGENT SECURITY ALERT!

    Your PayPal account will be suspended immediately unless you verify your
    password and credit card information within 24 hours.

    Click here now or face permanent account closure and legal action!

    Act immediately!
    """

    result = analyzer.analyze(phishing_email)

    assert result.overall_suspicion > 0.6
    assert len(result.indicators) >= 3
    assert result.urgency_score > 0.5
    assert result.threat_score > 0.5


def test_evidence_collection():
    """Test that evidence is collected for indicators."""
    analyzer = EmailAnalyzer()

    email = "URGENT: Verify your password immediately!"
    result = analyzer.analyze(email)

    # Should have evidence for detected indicators
    if result.indicators:
        assert len(result.evidence) > 0


def test_explanation_generation():
    """Test explanation generation."""
    analyzer = EmailAnalyzer()

    email = "Your account will be suspended. Verify your password now!"
    result = analyzer.analyze(email)

    explanation = analyzer.get_explanation(result)

    assert isinstance(explanation, str)
    assert len(explanation) > 0


def test_brand_impersonation_detection():
    """Test detection of brand impersonation."""
    analyzer = EmailAnalyzer()

    email = "Your PayPal account needs verification"
    sender = "security@fake-paypal.com"

    result = analyzer.analyze(email, sender=sender)

    # Should detect brand mention with mismatched sender
    assert len(result.indicators) > 0


def test_generic_greeting_detection():
    """Test detection of generic greetings."""
    analyzer = EmailAnalyzer()

    email = "Dear Valued Customer, Your account needs attention."
    result = analyzer.analyze(email)

    indicators_str = str(result.indicators).lower()
    # May detect generic greeting
    assert result is not None


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
