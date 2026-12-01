"""
Recommendation Generator
Provides context-aware safety recommendations based on investigation results.
"""
from typing import List, Dict, Any, Optional
from dataclasses import dataclass


@dataclass
class RecommendationSet:
    """Set of recommendations with priority levels."""
    critical: List[str]  # Must-do actions
    important: List[str]  # Should-do actions
    general: List[str]  # Good practices
    educational: List[str]  # Learning points


class RecommendationEngine:
    """
    Generates context-aware safety recommendations.
    Provides actionable advice based on specific threats detected.
    """

    def generate_recommendations(
        self,
        risk_level: str,
        indicators: List[str],
        has_urls: bool = False,
        has_suspicious_urls: bool = False,
        requests_credentials: bool = False,
        uses_threats: bool = False,
        sender_suspicious: bool = False,
    ) -> RecommendationSet:
        """
        Generate prioritized recommendations based on detected threats.

        Args:
            risk_level: Overall risk level (LOW/MEDIUM/HIGH)
            indicators: List of detected indicators
            has_urls: Whether email contains URLs
            has_suspicious_urls: Whether URLs are suspicious
            requests_credentials: Whether email requests sensitive info
            uses_threats: Whether email uses threatening language
            sender_suspicious: Whether sender is suspicious

        Returns:
            RecommendationSet with prioritized actions
        """
        critical = []
        important = []
        general = []
        educational = []

        # HIGH RISK recommendations
        if risk_level == "HIGH":
            critical.append("🚫 DO NOT click any links in this email")
            critical.append("🚫 DO NOT provide any personal information, passwords, or financial details")
            critical.append("🚫 DO NOT download or open any attachments")
            critical.append("🗑️ Delete this email immediately or report it as phishing")

            if requests_credentials:
                critical.append("⚠️ Legitimate organizations NEVER ask for passwords, OTPs, or PINs via email")

            if uses_threats:
                important.append("😰 Threatening language is a red flag - legitimate companies don't threaten customers")

            important.append("📱 If this claims to be from a real organization, contact them directly using official contact information (search for it independently)")
            important.append("🛡️ Report this email to your IT department, email provider, or the organization being impersonated")

        # MEDIUM RISK recommendations
        elif risk_level == "MEDIUM":
            important.append("⚠️ Exercise caution - verify the sender and content before taking any action")
            important.append("🔍 If this claims to be from a known organization, contact them using official channels (not information from this email)")

            if has_suspicious_urls:
                important.append("🔗 Do not click links - manually type the organization's website address instead")
                general.append("💡 Hover over links to preview the destination (but better not to click)")

            if sender_suspicious:
                important.append("📧 Verify the sender's email address matches the claimed organization")

            important.append("🤔 Ask yourself: Was I expecting this? Does this request make sense?")
            general.append("📞 When in doubt, call the organization using a phone number from their official website")

        # LOW RISK recommendations
        else:
            general.append("✓ This email appears relatively safe based on analysis")
            general.append("💡 Continue practicing good email security habits:")
            general.append("  • Verify sender identity for any sensitive requests")
            general.append("  • Be cautious with unexpected links or attachments")
            general.append("  • Think before you click")

            if has_urls:
                general.append("  • Even for low-risk emails, verify URLs before clicking")

        # Add educational content
        educational.append("📚 Common phishing tactics to watch for:")
        educational.append("  • Creating urgency or pressure to act immediately")
        educational.append("  • Threatening consequences (account closure, legal action)")
        educational.append("  • Requesting passwords, OTPs, or financial information")
        educational.append("  • Impersonating trusted organizations")
        educational.append("  • Using generic greetings instead of your name")

        educational.append("\n🎯 How to verify suspicious emails:")
        educational.append("  • Check sender's email address carefully")
        educational.append("  • Look for grammar and spelling errors")
        educational.append("  • Hover over links to see real destination")
        educational.append("  • Contact organization through official channels")
        educational.append("  • Trust your instincts - if it feels wrong, it probably is")

        return RecommendationSet(
            critical=critical,
            important=important,
            general=general,
            educational=educational
        )

    def get_quick_actions(self, risk_level: str) -> List[str]:
        """
        Get quick action items for the risk level.

        Args:
            risk_level: Risk level (LOW/MEDIUM/HIGH)

        Returns:
            List of quick action recommendations
        """
        if risk_level == "HIGH":
            return [
                "Delete this email immediately",
                "Do not click any links",
                "Do not provide any information",
                "Report as phishing",
            ]
        elif risk_level == "MEDIUM":
            return [
                "Verify sender independently",
                "Do not click links yet",
                "Contact organization directly if needed",
                "Be skeptical of any requests",
            ]
        else:
            return [
                "Appears safe, but stay vigilant",
                "Verify before sharing sensitive info",
                "Check sender if suspicious",
            ]

    def get_reporting_guidance(self) -> Dict[str, str]:
        """
        Get guidance on where to report phishing attempts.

        Returns:
            Dictionary of reporting channels and instructions
        """
        return {
            "Email Provider": "Forward to spam@example.com or use 'Report Phishing' button",
            "IT Department": "Contact your organization's IT security team if work-related",
            "FTC": "Report to reportfraud.ftc.gov (US)",
            "Anti-Phishing Working Group": "Forward to reportphishing@apwg.org",
            "Organization Being Impersonated": "Report to the legitimate organization's fraud department",
        }

    def get_prevention_tips(self) -> List[str]:
        """Get general phishing prevention tips."""
        return [
            "🛡️ Enable two-factor authentication (2FA) on all important accounts",
            "🔒 Use a password manager to avoid typing passwords on fake sites",
            "📧 Configure email filters and spam protection",
            "🎓 Stay informed about current phishing tactics",
            "⚡ Keep software and security tools up to date",
            "👥 Report suspicious emails to help protect others",
            "🔍 Verify before you trust - always authenticate requests independently",
            "💻 Use different passwords for different accounts",
            "📱 Be extra cautious on mobile devices where URLs are harder to inspect",
            "🏢 Complete security awareness training if offered by your organization",
        ]

    def get_indicator_explanation(self, indicator: str) -> Optional[str]:
        """
        Get educational explanation for a specific indicator.

        Args:
            indicator: Indicator string

        Returns:
            Explanation or None
        """
        explanations = {
            "urgency": "Legitimate organizations rarely demand immediate action. Pressure tactics are designed to make you act before thinking.",
            "threat": "Real companies don't threaten customers. Threats of account closure or legal action are common phishing tactics.",
            "credential": "Never share passwords, PINs, or OTPs via email. Legitimate organizations never ask for this information by email.",
            "url": "Suspicious URLs may lead to fake websites designed to steal your information. Always verify before clicking.",
            "sender": "Phishing emails often use fake sender addresses that look similar to legitimate ones. Check carefully.",
            "generic greeting": "Phishing emails often use 'Dear Customer' instead of your name because they're sent to many people.",
            "payment": "Unexpected payment requests or refund offers are common phishing tactics. Verify independently.",
            "impersonation": "Phishing emails often claim to be from IT, support, or executives to appear authoritative.",
        }

        indicator_lower = indicator.lower()
        for key, explanation in explanations.items():
            if key in indicator_lower:
                return explanation

        return None
