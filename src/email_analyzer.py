"""
Email Content Analyzer
Detects suspicious patterns, urgency, threats, and credential requests in email content.
"""
import re
from typing import Dict, List, Any, Tuple
from dataclasses import dataclass
import numpy as np


@dataclass
class EmailAnalysisResult:
    """Results from email content analysis."""
    indicators: List[str]  # List of detected warning signs
    evidence: Dict[str, List[str]]  # Evidence for each indicator
    urgency_score: float  # 0-1 score for urgency/pressure
    threat_score: float  # 0-1 score for threats
    credential_request_score: float  # 0-1 score for sensitive info requests
    overall_suspicion: float  # 0-1 aggregate suspicion score
    details: Dict[str, Any]  # Additional analysis details


class EmailAnalyzer:
    """Analyzes email content for phishing indicators."""

    def __init__(self):
        """Initialize analyzer with detection patterns."""

        # Urgency and time pressure patterns
        self.urgency_patterns = [
            r'\b(?:urgent|immediately|asap|right away|act now|time[- ]sensitive)\b',
            r'\b(?:expires?|expir(?:ing|ation)|deadline|limited time)\b',
            r'\b(?:within \d+\s*(?:hours?|minutes?|days?))\b',
            r'\b(?:today|tonight|now|right now)\b',
            r'\b(?:last chance|final (?:notice|warning|reminder))\b',
        ]

        # Threat and fear patterns
        self.threat_patterns = [
            r'\b(?:suspend(?:ed)?|terminat(?:e|ed|ion)|close[sd]?|block(?:ed)?|restrict(?:ed)?)\s+(?:your\s+)?account\b',
            r'\b(?:account|access|service)\s+(?:will be|has been|is)\s+(?:suspended|terminated|closed|blocked|restricted)\b',
            r'\b(?:unauthorized|suspicious|unusual)\s+(?:activity|access|login|transaction)\b',
            r'\b(?:security|fraud|scam)\s+(?:alert|warning|notice)\b',
            r'\b(?:confirm|verify)\s+(?:your\s+)?(?:identity|account|information)\s+(?:immediately|now|today)\b',
            r'\blegal action\b',
            r'\b(?:compromise|hack(?:ed)?|breach(?:ed)?)\b',
        ]

        # Credential and sensitive information requests
        self.credential_patterns = [
            r'\b(?:password|passwd|pwd)\b',
            r'\b(?:social security|ssn|tax id)\b',
            r'\b(?:credit card|debit card|card number|cvv|cvc)\b',
            r'\b(?:bank account|routing number|account number)\b',
            r'\b(?:pin|personal identification number)\b',
            r'\b(?:otp|one[- ]time\s+(?:password|code))\b',
            r'\b(?:login credentials|username and password)\b',
            r'\b(?:verify|confirm|update|validate)\s+(?:your\s+)?(?:password|account|information|details|payment)\b',
        ]

        # Account-related warnings
        self.account_warning_patterns = [
            r'\byour account (?:has been|will be|is)\b',
            r'\baccount verification\b',
            r'\baccount (?:suspension|termination|closure)\b',
            r'\bunusual (?:activity|sign[- ]in)\b',
            r'\bsecurity (?:alert|notification|warning)\b',
        ]

        # Payment and financial requests
        self.payment_patterns = [
            r'\b(?:payment|invoice|bill|charge|fee)\s+(?:overdue|due|required|pending)\b',
            r'\b(?:refund|reimbursement|rebate)\s+(?:pending|available|processing)\b',
            r'\b(?:transfer|wire|send)\s+(?:money|funds|payment)\b',
            r'\b(?:update|verify)\s+(?:payment|billing)\s+(?:information|method|details)\b',
        ]

        # Impersonation indicators
        self.impersonation_patterns = [
            r'\b(?:IT department|IT support|tech support|help desk|security team)\b',
            r'\b(?:customer service|support team|billing department)\b',
            r'\b(?:CEO|CFO|manager|director|administrator)\b',
            r'\bfrom\s+(?:paypal|amazon|microsoft|google|apple|bank)\b',
        ]

        # Suspicious greeting patterns
        self.generic_greeting_patterns = [
            r'^(?:dear|hello|hi)\s+(?:user|customer|member|sir|madam|valued customer)\b',
            r'^(?:dear|hello|hi)\s+(?:sir/madam|ladies and gentlemen)\b',
        ]

        # Common legitimate organizations often impersonated
        self.common_brands = [
            'paypal', 'amazon', 'microsoft', 'google', 'apple', 'facebook',
            'netflix', 'bank of america', 'wells fargo', 'chase', 'citibank',
            'irs', 'usps', 'fedex', 'ups', 'dhl'
        ]

    def analyze(self, email_text: str, sender: str = "", subject: str = "") -> EmailAnalysisResult:
        """
        Analyze email content for phishing indicators.

        Args:
            email_text: The email body content
            sender: Sender email address (optional)
            subject: Email subject line (optional)

        Returns:
            EmailAnalysisResult with detected indicators and scores
        """
        if not email_text or len(email_text.strip()) < 10:
            return EmailAnalysisResult(
                indicators=["Insufficient content for analysis"],
                evidence={},
                urgency_score=0.0,
                threat_score=0.0,
                credential_request_score=0.0,
                overall_suspicion=0.0,
                details={}
            )

        # Combine all text for analysis
        full_text = f"{subject} {email_text}".lower()

        indicators = []
        evidence = {}

        # Check urgency
        urgency_matches = self._find_pattern_matches(full_text, self.urgency_patterns)
        urgency_score = min(len(urgency_matches) / 3.0, 1.0)
        if urgency_matches:
            indicators.append("Time pressure and urgency")
            evidence["Time pressure and urgency"] = urgency_matches[:3]

        # Check threats
        threat_matches = self._find_pattern_matches(full_text, self.threat_patterns)
        threat_score = min(len(threat_matches) / 2.0, 1.0)
        if threat_matches:
            indicators.append("Threats or fear tactics")
            evidence["Threats or fear tactics"] = threat_matches[:3]

        # Check credential requests
        credential_matches = self._find_pattern_matches(full_text, self.credential_patterns)
        credential_request_score = min(len(credential_matches) / 2.0, 1.0)
        if credential_matches:
            indicators.append("Requests for sensitive information")
            evidence["Requests for sensitive information"] = credential_matches[:3]

        # Check account warnings
        account_warning_matches = self._find_pattern_matches(full_text, self.account_warning_patterns)
        if account_warning_matches:
            indicators.append("Account security warnings")
            evidence["Account security warnings"] = account_warning_matches[:2]

        # Check payment requests
        payment_matches = self._find_pattern_matches(full_text, self.payment_patterns)
        if payment_matches:
            indicators.append("Unusual payment requests")
            evidence["Unusual payment requests"] = payment_matches[:2]

        # Check impersonation
        impersonation_matches = self._find_pattern_matches(full_text, self.impersonation_patterns)
        if impersonation_matches:
            indicators.append("Claims to be from authority/organization")
            evidence["Claims to be from authority/organization"] = impersonation_matches[:2]

        # Check generic greetings
        generic_greeting_matches = self._find_pattern_matches(full_text, self.generic_greeting_patterns)
        if generic_greeting_matches:
            indicators.append("Generic greeting (not personalized)")
            evidence["Generic greeting"] = generic_greeting_matches[:1]

        # Check for brand impersonation
        brand_mentions = [brand for brand in self.common_brands if brand in full_text]
        if brand_mentions and sender:
            sender_domain = sender.split('@')[-1].lower() if '@' in sender else ""
            mismatched_brands = [b for b in brand_mentions if b not in sender_domain]
            if mismatched_brands:
                indicators.append("Brand name doesn't match sender")
                evidence["Brand name doesn't match sender"] = [f"Mentions '{b}' but sender is {sender}" for b in mismatched_brands[:2]]

        # Check for excessive punctuation/capitalization
        if self._check_excessive_emphasis(email_text):
            indicators.append("Excessive emphasis (caps/punctuation)")
            evidence["Excessive emphasis"] = ["Multiple exclamation marks or excessive capitalization detected"]

        # Calculate overall suspicion score
        overall_suspicion = self._calculate_overall_score(
            urgency_score, threat_score, credential_request_score, len(indicators)
        )

        details = {
            'text_length': len(email_text),
            'pattern_matches': len(indicators),
            'has_subject': bool(subject),
            'has_sender': bool(sender),
        }

        return EmailAnalysisResult(
            indicators=indicators,
            evidence=evidence,
            urgency_score=urgency_score,
            threat_score=threat_score,
            credential_request_score=credential_request_score,
            overall_suspicion=overall_suspicion,
            details=details
        )

    def _find_pattern_matches(self, text: str, patterns: List[str]) -> List[str]:
        """Find all pattern matches in text and return matched strings."""
        matches = []
        for pattern in patterns:
            found = re.finditer(pattern, text, re.IGNORECASE)
            for match in found:
                matched_text = match.group(0)
                if matched_text not in matches:
                    matches.append(matched_text)
        return matches

    def _check_excessive_emphasis(self, text: str) -> bool:
        """Check for excessive use of capitals or punctuation."""
        # Count exclamation marks
        exclamation_count = text.count('!')
        if exclamation_count > 3:
            return True

        # Check for sequences of capitals
        capital_sequences = re.findall(r'\b[A-Z]{4,}\b', text)
        if len(capital_sequences) > 2:
            return True

        # Check for excessive question marks
        question_count = text.count('?')
        if question_count > 5:
            return True

        return False

    def _calculate_overall_score(
        self, urgency: float, threat: float, credential: float, indicator_count: int
    ) -> float:
        """Calculate overall suspicion score from component scores."""
        # Weight the different factors
        weighted_score = (
            urgency * 0.25 +
            threat * 0.35 +
            credential * 0.40
        )

        # Boost based on number of different indicators
        indicator_boost = min(indicator_count / 10.0, 0.3)

        overall = min(weighted_score + indicator_boost, 1.0)
        return overall

    def get_explanation(self, result: EmailAnalysisResult) -> str:
        """
        Generate human-readable explanation of analysis results.

        Args:
            result: EmailAnalysisResult object

        Returns:
            Explanation string
        """
        if not result.indicators:
            return "No significant phishing indicators detected in the email content."

        explanation_parts = [
            f"Detected {len(result.indicators)} warning sign(s):"
        ]

        for indicator in result.indicators:
            explanation_parts.append(f"• {indicator}")
            if indicator in result.evidence and result.evidence[indicator]:
                examples = result.evidence[indicator][:2]
                for example in examples:
                    explanation_parts.append(f"  - Example: \"{example}\"")

        score_explanation = []
        if result.urgency_score > 0.3:
            score_explanation.append(f"High urgency language (score: {result.urgency_score:.2f})")
        if result.threat_score > 0.3:
            score_explanation.append(f"Threatening content (score: {result.threat_score:.2f})")
        if result.credential_request_score > 0.3:
            score_explanation.append(f"Requests sensitive information (score: {result.credential_request_score:.2f})")

        if score_explanation:
            explanation_parts.append("\nKey concerns:")
            explanation_parts.extend([f"• {s}" for s in score_explanation])

        return "\n".join(explanation_parts)
