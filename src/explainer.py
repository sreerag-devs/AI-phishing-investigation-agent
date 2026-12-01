"""
Explainer Module
Generates human-readable explanations for phishing detection results.
Optionally uses LLM for enhanced natural language explanations.
"""
import os
from typing import Dict, List, Any, Optional
from dataclasses import dataclass

# Optional OpenAI integration
try:
    from openai import OpenAI
    OPENAI_AVAILABLE = True
except ImportError:
    OPENAI_AVAILABLE = False


@dataclass
class Explanation:
    """Structured explanation of phishing investigation."""
    summary: str
    detailed_findings: List[str]
    key_warnings: List[str]
    technical_details: Optional[str] = None


class ExplainerEngine:
    """
    Generates explanations for phishing investigation results.
    Works with or without LLM integration.
    """

    def __init__(self, use_llm: bool = False):
        """
        Initialize explainer.

        Args:
            use_llm: Whether to use LLM for enhanced explanations (requires API key)
        """
        self.use_llm = use_llm and OPENAI_AVAILABLE
        self.llm_client = None

        if self.use_llm:
            api_key = os.getenv('OPENAI_API_KEY')
            if api_key and api_key != 'your_api_key_here':
                try:
                    self.llm_client = OpenAI(api_key=api_key)
                except Exception:
                    self.use_llm = False

    def explain_investigation(
        self,
        report: Any,  # InvestigationReport
        detailed: bool = True
    ) -> Explanation:
        """
        Generate explanation for investigation report.

        Args:
            report: InvestigationReport object
            detailed: Whether to include detailed technical information

        Returns:
            Explanation object
        """
        # Generate rule-based explanation
        summary = self._generate_summary(report)
        detailed_findings = self._generate_detailed_findings(report)
        key_warnings = self._extract_key_warnings(report)
        technical_details = self._generate_technical_details(report) if detailed else None

        # Optionally enhance with LLM
        if self.use_llm and self.llm_client:
            try:
                enhanced_summary = self._enhance_with_llm(report, summary, detailed_findings)
                if enhanced_summary:
                    summary = enhanced_summary
            except Exception as e:
                # Fall back to rule-based explanation
                pass

        return Explanation(
            summary=summary,
            detailed_findings=detailed_findings,
            key_warnings=key_warnings,
            technical_details=technical_details
        )

    def _generate_summary(self, report: Any) -> str:
        """Generate summary explanation."""
        return report.summary

    def _generate_detailed_findings(self, report: Any) -> List[str]:
        """Generate detailed findings list."""
        findings = []

        # Group indicators by category
        for indicator in report.indicators:
            finding = f"• {indicator}"

            # Add evidence if available
            if indicator in report.evidence:
                evidence_items = report.evidence[indicator]
                if isinstance(evidence_items, list) and evidence_items:
                    finding += f"\n  Evidence: {', '.join(str(e) for e in evidence_items[:2])}"
                elif evidence_items:
                    finding += f"\n  Evidence: {evidence_items}"

            findings.append(finding)

        if not findings:
            findings.append("• No significant phishing indicators detected")

        return findings

    def _extract_key_warnings(self, report: Any) -> List[str]:
        """Extract most critical warnings."""
        warnings = []

        if report.risk_level == "HIGH":
            warnings.append("⚠️ HIGH RISK - Exercise extreme caution")

            # Identify top concerns
            if any('credential' in ind.lower() or 'password' in ind.lower()
                   for ind in report.indicators):
                warnings.append("🔐 Attempts to steal login credentials or sensitive information")

            if any('threat' in ind.lower() or 'suspend' in ind.lower()
                   for ind in report.indicators):
                warnings.append("😰 Uses fear tactics and threatening language")

            if any('url' in ind.lower() or 'link' in ind.lower()
                   for ind in report.indicators):
                warnings.append("🔗 Contains highly suspicious links")

        elif report.risk_level == "MEDIUM":
            warnings.append("⚡ MEDIUM RISK - Verify before taking action")

            if any('sender' in ind.lower() for ind in report.indicators):
                warnings.append("📧 Sender address shows suspicious patterns")

        else:
            if report.indicators:
                warnings.append("✓ Low risk, but some minor concerns detected")
            else:
                warnings.append("✓ No significant threats detected")

        return warnings

    def _generate_technical_details(self, report: Any) -> str:
        """Generate technical details section."""
        details = []

        details.append(f"Risk Score: {report.risk_score:.1f}/100")
        details.append(f"Confidence Level: {report.confidence:.1%}")

        if report.details:
            details.append(f"\nAnalysis Details:")
            details.append(f"• Email length: {report.details.get('email_length', 'N/A')} characters")
            details.append(f"• URLs found: {report.details.get('url_count', 0)}")
            details.append(f"• Tools used: {', '.join(report.details.get('tools_used', []))}")

        if report.limitations:
            details.append(f"\nLimitations:")
            for limitation in report.limitations[:3]:
                details.append(f"• {limitation}")

        return "\n".join(details)

    def _enhance_with_llm(
        self,
        report: Any,
        base_summary: str,
        findings: List[str]
    ) -> Optional[str]:
        """
        Enhance explanation using LLM (optional).

        Args:
            report: Investigation report
            base_summary: Rule-based summary
            findings: List of findings

        Returns:
            Enhanced summary or None
        """
        if not self.llm_client:
            return None

        # Prepare structured findings for LLM
        findings_text = "\n".join(findings)

        prompt = f"""You are explaining phishing email analysis results to non-technical users.

VERIFIED FINDINGS:
{findings_text}

RISK LEVEL: {report.risk_level}
RISK SCORE: {report.risk_score:.1f}/100

Generate a clear, concise explanation (2-3 sentences) that:
1. Summarizes the main concerns in simple language
2. Only mentions findings that are in the VERIFIED FINDINGS above
3. Expresses appropriate uncertainty where applicable
4. Does NOT invent or hallucinate additional problems

Keep it educational and helpful, not alarmist."""

        try:
            response = self.llm_client.chat.completions.create(
                model=os.getenv('OPENAI_MODEL', 'gpt-3.5-turbo'),
                messages=[
                    {"role": "system", "content": "You explain cybersecurity findings to non-technical users accurately and clearly."},
                    {"role": "user", "content": prompt}
                ],
                max_tokens=200,
                temperature=0.3
            )

            enhanced = response.choices[0].message.content.strip()

            # Basic validation - ensure it's not too different from original
            if enhanced and len(enhanced) > 50 and len(enhanced) < 500:
                return enhanced

        except Exception as e:
            # Silently fall back to rule-based
            pass

        return None

    def explain_for_education(self, report: Any) -> str:
        """
        Generate educational explanation suitable for learning.

        Args:
            report: Investigation report

        Returns:
            Educational explanation text
        """
        sections = []

        sections.append("📚 EDUCATIONAL BREAKDOWN\n")
        sections.append("This analysis tool helps you identify common phishing tactics:\n")

        # Explain what was found
        if report.indicators:
            sections.append("DETECTED WARNING SIGNS:")
            for i, indicator in enumerate(report.indicators[:5], 1):
                sections.append(f"{i}. {indicator}")

                # Add educational context
                if 'urgency' in indicator.lower():
                    sections.append("   → Legitimate organizations rarely demand immediate action")
                elif 'threat' in indicator.lower():
                    sections.append("   → Real companies don't threaten customers")
                elif 'password' in indicator.lower() or 'credential' in indicator.lower():
                    sections.append("   → Never share passwords via email - ever")
                elif 'url' in indicator.lower() or 'link' in indicator.lower():
                    sections.append("   → Hover over links to see where they really go")
                elif 'sender' in indicator.lower():
                    sections.append("   → Check the sender's email address carefully")

                sections.append("")

        else:
            sections.append("✓ No major warning signs detected, but always stay vigilant.\n")

        # Add general learning points
        sections.append("GENERAL PHISHING AWARENESS:")
        sections.append("• Phishing emails try to create urgency and fear")
        sections.append("• They often impersonate trusted organizations")
        sections.append("• Legitimate companies won't ask for passwords via email")
        sections.append("• When in doubt, contact the organization directly using official channels")
        sections.append("• Trust your instincts - if something feels off, it probably is")

        return "\n".join(sections)
