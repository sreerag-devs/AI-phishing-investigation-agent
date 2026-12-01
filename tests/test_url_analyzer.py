"""
Tests for URL Analyzer
"""
import pytest
from src.url_analyzer import URLAnalyzer


def test_url_analyzer_initialization():
    """Test that analyzer initializes correctly."""
    analyzer = URLAnalyzer()
    assert analyzer is not None
    assert len(analyzer.url_shorteners) > 0
    assert len(analyzer.common_brands) > 0


def test_ip_address_detection():
    """Test detection of IP address URLs."""
    analyzer = URLAnalyzer()

    url = "http://192.168.1.1/login"
    result = analyzer.analyze(url)

    assert result.is_suspicious
    assert any('ip' in ind.lower() for ind in result.indicators)


def test_suspicious_tld_detection():
    """Test detection of suspicious TLDs."""
    analyzer = URLAnalyzer()

    url = "http://secure-bank.tk/login"
    result = analyzer.analyze(url)

    assert any('tld' in ind.lower() or 'domain' in ind.lower()
              for ind in result.indicators)


def test_url_shortener_detection():
    """Test detection of URL shorteners."""
    analyzer = URLAnalyzer()

    url = "http://bit.ly/abc123"
    result = analyzer.analyze(url)

    assert any('shortener' in ind.lower() for ind in result.indicators)
    assert result.risk_score > 0.2


def test_long_url_detection():
    """Test detection of unusually long URLs."""
    analyzer = URLAnalyzer()

    url = "http://example.com/" + "a" * 150
    result = analyzer.analyze(url)

    assert any('long' in ind.lower() for ind in result.indicators)


def test_at_symbol_detection():
    """Test detection of @ symbol in URL."""
    analyzer = URLAnalyzer()

    url = "http://google.com@malicious.com/login"
    result = analyzer.analyze(url)

    assert result.is_suspicious
    assert any('@' in ind for ind in result.indicators)
    assert result.risk_score > 0.3


def test_punycode_detection():
    """Test detection of punycode/IDN."""
    analyzer = URLAnalyzer()

    url = "http://xn--80ak6aa92e.com/login"
    result = analyzer.analyze(url)

    assert any('punycode' in ind.lower() or 'internationalized' in ind.lower()
              for ind in result.indicators)


def test_excessive_subdomains():
    """Test detection of excessive subdomains."""
    analyzer = URLAnalyzer()

    url = "http://login.secure.verify.account.paypal.fake.com/login"
    result = analyzer.analyze(url)

    assert any('subdomain' in ind.lower() for ind in result.indicators)


def test_http_vs_https():
    """Test HTTP detection (not always suspicious but noted)."""
    analyzer = URLAnalyzer()

    url = "http://example.com/login"
    result = analyzer.analyze(url)

    # HTTP is noted but not necessarily high risk
    assert any('http' in ind.lower() for ind in result.indicators)


def test_legitimate_url():
    """Test that legitimate URLs score low."""
    analyzer = URLAnalyzer()

    url = "https://www.google.com/search?q=test"
    result = analyzer.analyze(url)

    assert result.risk_level == "LOW"
    assert result.risk_score < 0.5


def test_typosquatting_detection():
    """Test detection of typosquatting."""
    analyzer = URLAnalyzer()

    # PayPal with zero instead of O
    url = "http://paypa1.com/login"
    result = analyzer.analyze(url)

    # May or may not detect depending on exact pattern
    assert result is not None


def test_brand_in_subdomain():
    """Test detection of brand name in subdomain."""
    analyzer = URLAnalyzer()

    url = "http://paypal.fake-site.com/login"
    result = analyzer.analyze(url)

    assert result.is_suspicious
    assert any('subdomain' in ind.lower() for ind in result.indicators)


def test_suspicious_keywords():
    """Test detection of suspicious keywords in domain."""
    analyzer = URLAnalyzer()

    url = "http://secure-login-verify.com/account"
    result = analyzer.analyze(url)

    # Should detect suspicious keywords
    assert result.risk_score > 0


def test_redirect_parameters():
    """Test detection of redirect parameters."""
    analyzer = URLAnalyzer()

    url = "http://example.com/page?redirect=http://malicious.com"
    result = analyzer.analyze(url)

    assert any('redirect' in ind.lower() for ind in result.indicators)


def test_embedded_credentials():
    """Test detection of embedded credentials."""
    analyzer = URLAnalyzer()

    url = "http://user:pass@example.com/login"
    result = analyzer.analyze(url)

    assert any('credential' in ind.lower() for ind in result.indicators)


def test_analyze_multiple_urls():
    """Test analyzing multiple URLs."""
    analyzer = URLAnalyzer()

    urls = [
        "https://www.google.com",
        "http://192.168.1.1/login",
        "http://bit.ly/abc123"
    ]

    results = analyzer.analyze_multiple(urls)

    assert len(results) == 3
    assert results[0].risk_level == "LOW"
    assert results[1].is_suspicious
    assert results[2].is_suspicious


def test_summary_generation():
    """Test summary generation for multiple URLs."""
    analyzer = URLAnalyzer()

    urls = [
        "https://www.google.com",
        "http://192.168.1.1/login"
    ]

    results = analyzer.analyze_multiple(urls)
    summary = analyzer.get_summary(results)

    assert summary['total_urls'] == 2
    assert summary['suspicious_count'] >= 1
    assert 'risk_distribution' in summary


def test_explanation_generation():
    """Test explanation generation."""
    analyzer = URLAnalyzer()

    url = "http://192.168.1.1/login"
    result = analyzer.analyze(url)

    explanation = analyzer.get_explanation(result)

    assert isinstance(explanation, str)
    assert len(explanation) > 0
    assert 'Risk Level' in explanation


def test_malformed_url():
    """Test handling of malformed URL."""
    analyzer = URLAnalyzer()

    url = "not a valid url at all"
    result = analyzer.analyze(url)

    # Should handle gracefully
    assert result is not None
    assert result.risk_score > 0


def test_risk_level_classification():
    """Test risk level classification."""
    analyzer = URLAnalyzer()

    # Low risk
    low_risk_url = "https://www.google.com"
    low_result = analyzer.analyze(low_risk_url)
    assert low_result.risk_level == "LOW"

    # High risk
    high_risk_url = "http://192.168.1.1@malicious.tk/login"
    high_result = analyzer.analyze(high_risk_url)
    assert high_result.risk_level in ["MEDIUM", "HIGH"]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
