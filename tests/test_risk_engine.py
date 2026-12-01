"""
Tests for Risk Engine
"""
import pytest
from src.risk_engine import RiskEngine
from src.email_analyzer import EmailAnalyzer, EmailAnalysisResult
from src.url_analyzer import URLAnalyzer


def test_risk_engine_initialization():
    """Test that risk engine initializes correctly."""
    engine = RiskEngine()
    assert engine is not None
    assert sum(engine.weights.values()) == 1.0
    assert len(engine.thresholds) == 3


def test_risk_assessment_basic():
    """Test basic risk assessment."""
    engine = RiskEngine()

    # Create mock email analysis
    email_analysis = EmailAnalysisResult(
        indicators=["urgency", "threats"],
        evidence={"urgency": ["urgent", "now"], "threats": ["suspend"]},
        urgency_score=0.7,
        threat_score=0.6,
        credential_request_score=0.0,
        overall_suspicion=0.65,
        details={}
    )

    result = engine.assess_risk(email_analysis=email_analysis)

    assert 'risk_level' in result
    assert 'risk_score' in result
    assert 'component_scores' in result
    assert result['risk_level'] in ["LOW", "MEDIUM", "HIGH"]
    assert 0 <= result['risk_score'] <= 100


def test_high_risk_assessment():
    """Test high risk email assessment."""
    engine = RiskEngine()

    email_analysis = EmailAnalysisResult(
        indicators=["urgency", "threats", "credentials"],
        evidence={},
        urgency_score=0.8,
        threat_score=0.9,
        credential_request_score=0.9,
        overall_suspicion=0.9,
        details={}
    )

    result = engine.assess_risk(email_analysis=email_analysis)

    assert result['risk_level'] in ["MEDIUM", "HIGH"]
    assert result['risk_score'] > 50


def test_low_risk_assessment():
    """Test low risk email assessment."""
    engine = RiskEngine()

    email_analysis = EmailAnalysisResult(
        indicators=[],
        evidence={},
        urgency_score=0.0,
        threat_score=0.0,
        credential_request_score=0.0,
        overall_suspicion=0.1,
        details={}
    )

    result = engine.assess_risk(email_analysis=email_analysis)

    assert result['risk_level'] == "LOW"
    assert result['risk_score'] < 30


def test_component_scoring():
    """Test component score calculation."""
    engine = RiskEngine()

    email_analysis = EmailAnalysisResult(
        indicators=["test"],
        evidence={},
        urgency_score=0.5,
        threat_score=0.5,
        credential_request_score=0.5,
        overall_suspicion=0.5,
        details={}
    )

    result = engine.assess_risk(
        email_analysis=email_analysis,
        sender_suspicious=True,
        sender_warnings=["test warning"]
    )

    assert 'email_content' in result['component_scores']
    assert 'sender' in result['component_scores']
    assert all(0 <= score <= 100 for score in result['component_scores'].values())


def test_recommendations_high_risk():
    """Test recommendations for high risk email."""
    engine = RiskEngine()

    email_analysis = EmailAnalysisResult(
        indicators=["credentials"],
        evidence={},
        urgency_score=0.8,
        threat_score=0.8,
        credential_request_score=0.9,
        overall_suspicion=0.9,
        details={}
    )

    recommendations = engine.generate_recommendations(
        "HIGH",
        email_analysis=email_analysis
    )

    assert len(recommendations) > 0
    assert any("DO NOT" in rec for rec in recommendations)


def test_recommendations_low_risk():
    """Test recommendations for low risk email."""
    engine = RiskEngine()

    recommendations = engine.generate_recommendations("LOW")

    assert len(recommendations) > 0
    assert any("safe" in rec.lower() for rec in recommendations)


def test_url_scoring():
    """Test URL risk scoring."""
    engine = RiskEngine()
    analyzer = URLAnalyzer()

    # High risk URL
    high_risk_url = analyzer.analyze("http://192.168.1.1/login")

    result = engine.assess_risk(url_analyses=[high_risk_url])

    assert result['component_scores']['urls'] > 0


def test_sender_scoring():
    """Test sender risk scoring."""
    engine = RiskEngine()

    result = engine.assess_risk(
        sender_suspicious=True,
        sender_warnings=["noreply", "domain mismatch"],
        has_sender=True
    )

    assert result['component_scores']['sender'] > 0


def test_weighted_score_calculation():
    """Test weighted score calculation."""
    engine = RiskEngine()

    component_scores = {
        'email_content': 50.0,
        'urls': 70.0,
        'sender': 30.0
    }

    weighted = engine._calculate_weighted_score(component_scores)

    assert 0 <= weighted <= 100
    # Should be weighted average
    expected = (50 * 0.40) + (70 * 0.35) + (30 * 0.25)
    assert abs(weighted - expected) < 1.0


def test_risk_level_thresholds():
    """Test risk level determination."""
    engine = RiskEngine()

    assert engine._determine_risk_level(15) == "LOW"
    assert engine._determine_risk_level(45) == "MEDIUM"
    assert engine._determine_risk_level(75) == "HIGH"


def test_missing_components():
    """Test handling of missing analysis components."""
    engine = RiskEngine()

    # Only email analysis, no URLs or sender
    email_analysis = EmailAnalysisResult(
        indicators=["test"],
        evidence={},
        urgency_score=0.5,
        threat_score=0.5,
        credential_request_score=0.5,
        overall_suspicion=0.5,
        details={}
    )

    result = engine.assess_risk(
        email_analysis=email_analysis,
        has_urls=False,
        has_sender=False
    )

    # Should still work
    assert result['risk_level'] in ["LOW", "MEDIUM", "HIGH"]
    assert len(result['reasoning']) > 0


def test_explanation_generation():
    """Test risk explanation generation."""
    engine = RiskEngine()

    assessment = {
        'risk_level': 'HIGH',
        'risk_score': 85.0,
        'component_scores': {
            'email_content': 90.0,
            'urls': 80.0,
            'sender': 70.0
        },
        'reasoning': ['High urgency detected', 'Suspicious URLs found']
    }

    explanation = engine.get_risk_explanation(assessment)

    assert isinstance(explanation, str)
    assert 'HIGH' in explanation
    assert '85' in explanation


def test_credential_request_weight():
    """Test that credential requests increase risk significantly."""
    engine = RiskEngine()

    # High credential request score
    email_analysis = EmailAnalysisResult(
        indicators=["credentials"],
        evidence={},
        urgency_score=0.2,
        threat_score=0.2,
        credential_request_score=0.9,
        overall_suspicion=0.7,
        details={}
    )

    result = engine.assess_risk(email_analysis=email_analysis)

    # Should be medium or high risk
    assert result['risk_score'] > 30


def test_multiple_indicators_boost():
    """Test that multiple indicators increase risk."""
    engine = RiskEngine()

    # Multiple indicators
    email_analysis = EmailAnalysisResult(
        indicators=["urgency", "threats", "credentials", "generic greeting"],
        evidence={},
        urgency_score=0.4,
        threat_score=0.4,
        credential_request_score=0.4,
        overall_suspicion=0.5,
        details={}
    )

    result1 = engine.assess_risk(email_analysis=email_analysis)

    # Fewer indicators
    email_analysis2 = EmailAnalysisResult(
        indicators=["urgency"],
        evidence={},
        urgency_score=0.4,
        threat_score=0.4,
        credential_request_score=0.4,
        overall_suspicion=0.5,
        details={}
    )

    result2 = engine.assess_risk(email_analysis=email_analysis2)

    # Multiple indicators should score higher
    assert result1['risk_score'] >= result2['risk_score']


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
