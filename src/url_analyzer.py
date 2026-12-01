"""
URL Analyzer
Safely analyzes URLs extracted from emails without visiting them.
Detects suspicious patterns, domain characteristics, and potential threats.
"""
import re
from typing import Dict, List, Any, Tuple, Optional
from dataclasses import dataclass
from urllib.parse import urlparse, parse_qs, unquote
import tldextract


@dataclass
class URLAnalysisResult:
    """Results from URL analysis."""
    url: str
    is_suspicious: bool
    risk_level: str  # "LOW", "MEDIUM", "HIGH"
    indicators: List[str]
    evidence: Dict[str, Any]
    risk_score: float  # 0-1


class URLAnalyzer:
    """Analyzes URLs for phishing indicators without visiting them."""

    def __init__(self):
        """Initialize URL analyzer with detection patterns."""

        # Known URL shorteners (often used to hide real destination)
        self.url_shorteners = [
            'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd',
            'buff.ly', 'adf.ly', 'bit.do', 'short.link', 'tiny.cc',
            'cli.gs', 'pic.gd', 'tb.lk', 'qr.ae', 'cutt.ly', 'rb.gy'
        ]

        # Common legitimate brands (for homograph/typosquatting detection)
        self.common_brands = [
            'paypal', 'amazon', 'microsoft', 'google', 'apple', 'facebook',
            'netflix', 'instagram', 'twitter', 'linkedin', 'ebay', 'yahoo',
            'bankofamerica', 'wellsfargo', 'chase', 'citibank', 'usbank'
        ]

        # Suspicious TLDs (often used in phishing)
        self.suspicious_tlds = [
            '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.click',
            '.link', '.download', '.stream', '.zip', '.loan'
        ]

    def analyze(self, url: str) -> URLAnalysisResult:
        """
        Analyze a single URL for phishing indicators.

        Args:
            url: URL string to analyze

        Returns:
            URLAnalysisResult object
        """
        indicators = []
        evidence = {}
        risk_score = 0.0

        # Normalize URL
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url

        try:
            parsed = urlparse(url)
            extracted = tldextract.extract(url)

            # Check for IP address as host
            if self._is_ip_address(parsed.netloc):
                indicators.append("Uses IP address instead of domain")
                evidence["IP address host"] = parsed.netloc
                risk_score += 0.3

            # Check for suspicious port numbers
            if ':' in parsed.netloc and not parsed.netloc.endswith(':443') and not parsed.netloc.endswith(':80'):
                port = parsed.netloc.split(':')[-1]
                if port.isdigit() and port not in ['80', '443']:
                    indicators.append("Unusual port number")
                    evidence["Unusual port"] = port
                    risk_score += 0.15

            # Check for HTTP instead of HTTPS (note: not always suspicious)
            if parsed.scheme == 'http':
                indicators.append("Uses HTTP instead of HTTPS")
                evidence["Insecure protocol"] = "HTTP"
                risk_score += 0.1

            # Check URL length
            if len(url) > 150:
                indicators.append("Unusually long URL")
                evidence["URL length"] = len(url)
                risk_score += 0.15

            # Check for excessive subdomains
            subdomain_count = len([s for s in extracted.subdomain.split('.') if s])
            if subdomain_count > 3:
                indicators.append("Excessive subdomains")
                evidence["Subdomain count"] = subdomain_count
                evidence["Subdomains"] = extracted.subdomain
                risk_score += 0.2

            # Check for @ symbol (can hide real domain)
            if '@' in url:
                indicators.append("@ symbol in URL (hides real destination)")
                evidence["@ in URL"] = "Everything before @ is ignored by browser"
                risk_score += 0.4

            # Check for suspicious domain patterns
            domain = extracted.domain + '.' + extracted.suffix

            # Check for URL shorteners
            if any(shortener in domain for shortener in self.url_shorteners):
                indicators.append("URL shortener (hides real destination)")
                evidence["URL shortener"] = domain
                risk_score += 0.25

            # Check for homograph/typosquatting
            typosquat = self._check_typosquatting(extracted.domain)
            if typosquat:
                indicators.append("Possible typosquatting")
                evidence["Similar to brand"] = typosquat
                risk_score += 0.35

            # Check for suspicious TLD
            if extracted.suffix in self.suspicious_tlds or '.' + extracted.suffix in self.suspicious_tlds:
                indicators.append("Suspicious top-level domain")
                evidence["TLD"] = extracted.suffix
                risk_score += 0.2

            # Check for punycode/IDN (internationalized domain names)
            if 'xn--' in url:
                indicators.append("Punycode/internationalized domain (possible homograph attack)")
                evidence["Punycode detected"] = "Domain contains non-ASCII characters"
                risk_score += 0.3

            # Check for suspicious keywords in domain
            suspicious_keywords = ['secure', 'account', 'verify', 'login', 'update',
                                   'banking', 'confirm', 'suspend', 'wallet']
            domain_lower = domain.lower()
            found_keywords = [kw for kw in suspicious_keywords if kw in domain_lower]
            if found_keywords:
                indicators.append("Suspicious keywords in domain")
                evidence["Suspicious keywords"] = found_keywords
                risk_score += 0.15

            # Check for misleading subdomain (e.g., paypal.fake-site.com)
            if extracted.subdomain:
                subdomain_parts = extracted.subdomain.split('.')
                brand_in_subdomain = [brand for brand in self.common_brands
                                     if brand in extracted.subdomain.lower()]
                if brand_in_subdomain and extracted.domain.lower() not in self.common_brands:
                    indicators.append("Brand name in subdomain, not main domain")
                    evidence["Brand in subdomain"] = brand_in_subdomain
                    risk_score += 0.3

            # Check for excessive dashes or numbers
            if extracted.domain.count('-') > 2:
                indicators.append("Multiple hyphens in domain")
                evidence["Hyphen count"] = extracted.domain.count('-')
                risk_score += 0.1

            # Check for suspicious path patterns
            path_lower = parsed.path.lower()
            if any(pattern in path_lower for pattern in ['/login', '/verify', '/account', '/secure', '/update']):
                indicators.append("Suspicious path keywords")
                evidence["Path contains"] = [p for p in ['/login', '/verify', '/account'] if p in path_lower]
                risk_score += 0.1

            # Check for embedded credentials in URL
            if parsed.username or parsed.password:
                indicators.append("Embedded credentials in URL")
                evidence["Has credentials"] = "Username/password embedded in URL"
                risk_score += 0.25

            # Check for suspicious query parameters
            if parsed.query:
                query_params = parse_qs(parsed.query)
                suspicious_params = ['redirect', 'url', 'link', 'goto', 'return']
                found_params = [p for p in suspicious_params if p in query_params]
                if found_params:
                    indicators.append("Redirect parameters (possible link manipulation)")
                    evidence["Redirect params"] = found_params
                    risk_score += 0.15

        except Exception as e:
            indicators.append("Malformed or suspicious URL structure")
            evidence["Parse error"] = str(e)
            risk_score = 0.5

        # Cap risk score at 1.0
        risk_score = min(risk_score, 1.0)

        # Determine risk level
        if risk_score < 0.3:
            risk_level = "LOW"
            is_suspicious = False
        elif risk_score < 0.6:
            risk_level = "MEDIUM"
            is_suspicious = True
        else:
            risk_level = "HIGH"
            is_suspicious = True

        return URLAnalysisResult(
            url=url,
            is_suspicious=is_suspicious,
            risk_level=risk_level,
            indicators=indicators,
            evidence=evidence,
            risk_score=risk_score
        )

    def analyze_multiple(self, urls: List[str]) -> List[URLAnalysisResult]:
        """
        Analyze multiple URLs.

        Args:
            urls: List of URL strings

        Returns:
            List of URLAnalysisResult objects
        """
        return [self.analyze(url) for url in urls]

    def _is_ip_address(self, netloc: str) -> bool:
        """Check if netloc is an IP address."""
        # Remove port if present
        host = netloc.split(':')[0]

        # Check IPv4
        ipv4_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        if re.match(ipv4_pattern, host):
            return True

        # Check IPv6 (simplified)
        if ':' in host and '[' in netloc:
            return True

        return False

    def _check_typosquatting(self, domain: str) -> Optional[str]:
        """
        Check if domain is similar to common brands (typosquatting).

        Args:
            domain: Domain name to check

        Returns:
            Brand name if similar, None otherwise
        """
        domain_lower = domain.lower()

        for brand in self.common_brands:
            # Exact match with extra characters
            if brand in domain_lower and domain_lower != brand:
                if len(domain_lower) - len(brand) <= 3:
                    return brand

            # Common substitutions
            substitutions = {
                'o': '0', '0': 'o',
                'i': 'l', 'l': 'i', 'l': '1', '1': 'l',
                'a': '@', 's': '$', 'e': '3',
            }

            # Check for character substitution
            for old, new in substitutions.items():
                modified_brand = brand.replace(old, new)
                if modified_brand == domain_lower:
                    return brand

        return None

    def get_summary(self, results: List[URLAnalysisResult]) -> Dict[str, Any]:
        """
        Generate summary statistics for multiple URL analysis results.

        Args:
            results: List of URLAnalysisResult objects

        Returns:
            Summary dictionary
        """
        if not results:
            return {
                'total_urls': 0,
                'suspicious_count': 0,
                'risk_distribution': {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0}
            }

        return {
            'total_urls': len(results),
            'suspicious_count': sum(1 for r in results if r.is_suspicious),
            'risk_distribution': {
                'LOW': sum(1 for r in results if r.risk_level == 'LOW'),
                'MEDIUM': sum(1 for r in results if r.risk_level == 'MEDIUM'),
                'HIGH': sum(1 for r in results if r.risk_level == 'HIGH'),
            },
            'avg_risk_score': sum(r.risk_score for r in results) / len(results),
            'max_risk_score': max(r.risk_score for r in results),
        }

    def get_explanation(self, result: URLAnalysisResult) -> str:
        """
        Generate human-readable explanation for URL analysis.

        Args:
            result: URLAnalysisResult object

        Returns:
            Explanation string
        """
        if not result.indicators:
            return f"The URL appears to have no significant suspicious characteristics."

        explanation_parts = [
            f"URL Risk Level: {result.risk_level} (score: {result.risk_score:.2f})",
            f"\nDetected {len(result.indicators)} warning sign(s):"
        ]

        for indicator in result.indicators:
            explanation_parts.append(f"• {indicator}")
            if indicator in result.evidence:
                evidence_item = result.evidence[indicator]
                if isinstance(evidence_item, list):
                    for item in evidence_item[:2]:
                        explanation_parts.append(f"  - {item}")
                else:
                    explanation_parts.append(f"  - {evidence_item}")

        return "\n".join(explanation_parts)
