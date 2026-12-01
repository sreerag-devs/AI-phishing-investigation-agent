"""
Risk Engine
Calculates risk scores and generates safety recommendations.
"""
from typing import Dict, List, Any, Optional
from dataclasses import dataclass

from .email_analyzer import EmailAnalysisResult
from .url_analyzer import URLAnalysisResult


@dataclass
class RiskAssessment:
    """Risk assessment result."""
    risk_level: str  # "LOW", "MEDIUM", "HIGH"
    risk_score: float  # 0-100
    component_scores: Dict[str, float]
    reasoning: List[str]


class RiskEngine:
    """
    Calculates phishing risk scores and generates recommendations.
    Uses a transparent, documented scoring system.
    """

    def __init__(self):
        """Initialize risk engine with scoring weights."""
        # Component weights (must sum to 1.0)
        self.weights = {
            'email_content': 0.40,
            'urls': 0.35,
            'sender': 0.25,
        }

        # Risk level thresholds
        self.thresholds = {
            'LOW': (0, 30),
            'MEDIUM': (30, 65),
            'HIGH': (65, 100),
        }

    def assess_risk(
        self,
        email_analysis: Optional[EmailAnalysisResult] = None,
        url_analyses: Optional[List[URLAnalysisResult]] = None,
        sender_suspicious: bool = False,
        sender_warnings: Optional[List[str]] = None,
        has_urls: bool = True,
        has_sender: bool = True,
    ) -> Dict[str, Any]:
        """
        Calculate overall phishing risk score.

        Args:
            email_analysis: Email content analysis result
            url_analyses: List of URL analysis results
            sender_suspicious: Whether sender shows suspicious patterns
            sender_warnings: List of sender warning messages
            has_urls: Whether email contains URLs
            has_sender: Whether sender information was provided

        Returns:
            Dictionary with risk_level, risk_score, and component breakdown
        """
        component_scores = {}
        reasoning = []

        # Email content score (0-100)
        if email_analysis:
            content_score = self._calculate_content_score(email_analysis)
            component_scores['email_content'] = content_score

            if content_score > 60:
                reasoning.append(f"Email content shows strong phishing indicators (score: {content_score:.1f})")
            elif content_score > 30:
                reasoning.append(f"Email content shows moderate suspicious patterns (score: {content_score:.1f})")
        else:
            component_scores['email_content'] = 0.0
            reasoning.append("No email content analysis available")

        # URL score (0-100)
        if url_analyses:
            url_score = self._calculate_url_score(url_analyses)
            component_scores['urls'] = url_score

            suspicious_url_count = sum(1 for u in url_analyses if u.is_suspicious)
            if url_score > 60:
                reasoning.append(f"{suspicious_url_count} highly suspicious URL(s) detected (score: {url_score:.1f})")
            elif url_score > 30:
                reasoning.append(f"{suspicious_url_count} moderately suspicious URL(s) detected (score: {url_score:.1f})")
        elif has_urls:
            # URLs present but not analyzed (shouldn't happen)
            component_scores['urls'] = 30.0
            reasoning.append("URLs present but analysis incomplete")
        else:
            # No URLs in email - neutral score
            component_scores['urls'] = 0.0
            reasoning.append("No URLs found in email")

        # Sender score (0-100)
        if has_sender:
            sender_score = self._calculate_sender_score(sender_suspicious, sender_warnings or [])
            component_scores['sender'] = sender_score

            if sender_score > 60:
                reasoning.append(f"Sender address shows suspicious patterns (score: {sender_score:.1f})")
            elif sender_score > 30:
                reasoning.append(f"Sender address has some concerns (score: {sender_score:.1f})")
        else:
            component_scores['sender'] = 0.0
            reasoning.append("No sender information provided for verification")

        # Calculate weighted overall score
        overall_score = self._calculate_weighted_score(component_scores)

        # Adjust for component availability
        available_components = sum(1 for score in component_scores.values() if score > 0)
        if available_components < 3:
            reasoning.append(f"Limited information available ({available_components}/3 components analyzed)")

        # Determine risk level
        risk_level = self._determine_risk_level(overall_score)

        return {
            'risk_level': risk_level,
            'risk_score': overall_score,
            'component_scores': component_scores,
            'reasoning': reasoning,
        }

    def _calculate_content_score(self, analysis: EmailAnalysisResult) -> float:
        """
        Calculate risk score from email content analysis.

        Returns score 0-100.
        """
        # Base score from overall suspicion (0-1 scale)
        base_score = analysis.overall_suspicion * 100

        # Add points for high-risk components
        if analysis.threat_score > 0.6:
            base_score += 15
        elif analysis.threat_score > 0.3:
            base_score += 8

        if analysis.credential_request_score > 0.6:
            base_score += 20
        elif analysis.credential_request_score > 0.3:
            base_score += 10

        if analysis.urgency_score > 0.6:
            base_score += 10
        elif analysis.urgency_score > 0.3:
            base_score += 5

        # Add points for multiple indicators
        indicator_bonus = min(len(analysis.indicators) * 3, 15)
        base_score += indicator_bonus

        # Cap at 100
        return min(base_score, 100.0)

    def _calculate_url_score(self, url_analyses: List[URLAnalysisResult]) -> float:
        """
        Calculate risk score from URL analyses.

        Returns score 0-100.
        """
        if not url_analyses:
            return 0.0

        # Get the highest risk URL score
        max_url_risk = max(result.risk_score for result in url_analyses)

        # Convert from 0-1 to 0-100
        base_score = max_url_risk * 100

        # Add points for multiple suspicious URLs
        suspicious_count = sum(1 for r in url_analyses if r.is_suspicious)
        if suspicious_count > 1:
            base_score += min(suspicious_count * 5, 15)

        # High risk URLs get extra weight
        high_risk_count = sum(1 for r in url_analyses if r.risk_level == "HIGH")
        if high_risk_count > 0:
            base_score += high_risk_count * 10

        # Cap at 100
        return min(base_score, 100.0)

    def _calculate_sender_score(self, suspicious: bool, warnings: List[str]) -> float:
        """
        Calculate risk score from sender analysis.

        Returns score 0-100.
        """
        if not suspicious:
            return 0.0

        # Base score for any suspicion
        score = 40.0

        # Add points per warning
        score += len(warnings) * 15

        # Cap at 100
        return min(score, 100.0)

    def _calculate_weighted_score(self, component_scores: Dict[str, float]) -> float:
        """
        Calculate weighted average of component scores.

        Returns score 0-100.
        """
        total_score = 0.0
        total_weight = 0.0

        for component, weight in self.weights.items():
            if component in component_scores:
                score = component_scores[component]
                total_score += score * weight
                total_weight += weight

        # Normalize if not all components available
        if total_weight > 0:
            return total_score / total_weight * sum(self.weights.values())
        else:
            return 0.0

    def _determine_risk_level(self, score: float) -> str:
        """Determine risk level from score."""
        for level, (low, high) in self.thresholds.items():
            if low <= score < high:
                return level
        return "HIGH"  # Scores >= 65

    def generate_recommendations(
        self,
        risk_level: str,
        email_analysis: Optional[EmailAnalysisResult] = None,
        url_analyses: Optional[List[URLAnalysisResult]] = None,
        sender_suspicious: bool = False,
    ) -> List[str]:
        """
        Generate safety recommendations based on risk assessment.

        Args:
            risk_level: Risk level (LOW/MEDIUM/HIGH)
            email_analysis: Email analysis result
            url_analyses: URL analysis results
            sender_suspicious: Whether sender is suspicious

        Returns:
            List of recommendation strings
        """
        recommendations = []

        if risk_level == "HIGH":
            recommendations.append("🚫 DO NOT click any links in this email")
            recommendations.append("🚫 DO NOT respond to this email or provide any information")
            recommendations.append("🚫 DO NOT download any attachments")
            recommendations.append("🗑️ Delete this email immediately or report it as phishing")

            if email_analysis and email_analysis.credential_request_score > 0.5:
                recommendations.append("⚠️ NEVER share passwords, OTPs, or banking details via email")

        elif risk_level == "MEDIUM":
            recommendations.append("⚠️ Be cautious - verify before taking any action")
            recommendations.append("🔍 If this claims to be from a known organization, contact them directly using official contact information (not information from this email)")

            if url_analyses and any(u.is_suspicious for u in url_analyses):
                recommendations.append("🔗 Hover over links to see the real destination before clicking (better: don't click)")

            if sender_suspicious:
                recommendations.append("📧 Verify the sender's email address carefully - it may not be who it claims to be")

            recommendations.append("🤔 Ask yourself: Was I expecting this email? Does it make sense?")

        else:  # LOW
            recommendations.append("✓ This email appears relatively safe based on available analysis")
            recommendations.append("💡 Still practice general email safety:")
            recommendations.append("  • Verify sender identity if requesting sensitive actions")
            recommendations.append("  • Be cautious with unexpected links or attachments")
            recommendations.append("  • When in doubt, contact the sender through official channels")

        # Add specific recommendations based on indicators
        if email_analysis:
            if email_analysis.urgency_score > 0.5:
                recommendations.append("⏰ Pressure tactics are a common phishing technique - legitimate organizations rarely demand immediate action")

            if email_analysis.threat_score > 0.5:
                recommendations.append("😰 Legitimate companies don't threaten customers - verify through official channels")

        # Add general advice
        if risk_level in ["MEDIUM", "HIGH"]:
            recommendations.append("📱 When verifying, use official contact information from the organization's official website (search independently)")
            recommendations.append("🛡️ Report suspicious emails to your IT department or email provider")

        return recommendations

    def get_risk_explanation(self, assessment: Dict[str, Any]) -> str:
        """
        Generate human-readable explanation of risk assessment.

        Args:
            assessment: Risk assessment dictionary

        Returns:
            Explanation string
        """
        lines = [
            f"Overall Risk: {assessment['risk_level']} (Score: {assessment['risk_score']:.1f}/100)",
            "\nComponent Breakdown:"
        ]

        for component, score in assessment['component_scores'].items():
            component_name = component.replace('_', ' ').title()
            lines.append(f"  • {component_name}: {score:.1f}/100")

        if assessment['reasoning']:
            lines.append("\nKey Factors:")
            for reason in assessment['reasoning']:
                lines.append(f"  • {reason}")

        return "\n".join(lines)
