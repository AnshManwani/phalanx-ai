"""
Phalanx AI — Report Generator Agent
"The Herald" — Generates human-readable phishing analysis reports using Gemini.
"""

import json
import os
from google.adk import Agent
from google import genai


# ──────────────────────────────────────────────────────────────
# ADK Agent Definition
# ──────────────────────────────────────────────────────────────

report_generator_agent = Agent(
    name="report_generator",
    model="gemini-2.5-flash",
    description="The Herald — Generates human-readable phishing analysis reports from risk scoring data.",
    instruction="""You are the Report Generator Agent (codename: "The Herald") in the Phalanx AI multi-agent phishing detection system.

Your job is to take the complete analysis results and generate a clear, professional, human-readable report.

Your report must include exactly three sections:

1. **What We Found** — A bulleted list of all specific findings from the analysis. Each finding should be concrete and actionable (e.g., "Domain 'paypa1.com' mimics 'paypal.com'").

2. **Why It's Dangerous** — A clear explanation paragraph about why the detected indicators are concerning. Explain the attack techniques being used and what the attacker is trying to achieve.

3. **What To Do** — Numbered action steps the user should take. Be specific and practical (e.g., "Do not click any links in this email", "Report this email as phishing to your IT department").

Return your report as structured JSON:
{
    "what_we_found": ["finding 1", "finding 2", ...],
    "why_dangerous": "Explanation paragraph...",
    "what_to_do": ["Step 1", "Step 2", ...],
    "summary_title": "Brief one-line summary"
}""",
    tools=[],
)


# ──────────────────────────────────────────────────────────────
# Direct Report Generation (for FastAPI integration)
# ──────────────────────────────────────────────────────────────

async def run_report_generation(
    risk_summary: dict,
    email_findings: dict,
    url_findings: dict,
) -> dict:
    """
    Generate a phishing analysis report using Gemini directly.
    Used by the FastAPI endpoint for streaming control.
    """
    api_key = os.getenv("GEMINI_API_KEY", "")

    # Compile all findings
    all_findings = []
    all_findings.extend(email_findings.get("key_findings", []))
    all_findings.extend(url_findings.get("key_findings", []))

    risk_level = risk_summary.get("risk_level", "UNKNOWN")
    total_score = risk_summary.get("total_score", 0)
    confidence = risk_summary.get("confidence", 0)

    prompt = f"""You are an expert cybersecurity analyst. Generate a phishing analysis report based on these findings.

RISK LEVEL: {risk_level}
RISK SCORE: {total_score}/100
CONFIDENCE: {confidence}%

FINDINGS:
{json.dumps(all_findings, indent=2)}

SCORE BREAKDOWN:
{json.dumps(risk_summary.get("breakdown", {}), indent=2)}

Generate a report with exactly three sections as JSON:
{{
    "what_we_found": ["finding 1", "finding 2", ...],
    "why_dangerous": "A clear 2-3 sentence explanation of why this is dangerous...",
    "what_to_do": ["Action step 1", "Action step 2", ...],
    "summary_title": "One-line summary of the threat"
}}

Rules:
- what_we_found: List each specific finding. Be concrete and specific.
- why_dangerous: Explain the attack technique and intent in plain English.
- what_to_do: Give 3-5 practical, numbered action steps.
- Keep language professional but accessible.
- If the content is SAFE, still provide helpful tips.

Return ONLY valid JSON, no markdown formatting."""

    # Try to use Gemini API for generation
    if api_key:
        try:
            client = genai.Client(api_key=api_key)
            response = client.models.generate_content(
                model="gemini-2.5-flash",
                contents=prompt,
            )

            # Parse the JSON response
            response_text = response.text.strip()
            # Remove markdown code blocks if present
            if response_text.startswith("```"):
                lines = response_text.split("\n")
                response_text = "\n".join(lines[1:-1])

            report = json.loads(response_text)
            return {
                "what_we_found": report.get("what_we_found", all_findings),
                "why_dangerous": report.get("why_dangerous", "Analysis complete."),
                "what_to_do": report.get("what_to_do", ["Review the findings carefully."]),
                "summary_title": report.get("summary_title", f"Threat Level: {risk_level}"),
                "generated_by": "gemini",
            }

        except Exception as e:
            # Fall through to template-based generation
            pass

    # Fallback: Template-based report (no API key or API failure)
    return _generate_template_report(risk_summary, all_findings, risk_level, total_score)


def _generate_template_report(
    risk_summary: dict,
    all_findings: list,
    risk_level: str,
    total_score: int,
) -> dict:
    """Generate a template-based report when Gemini API is unavailable."""

    if not all_findings:
        all_findings = ["No specific phishing indicators were detected."]

    # Generate why_dangerous based on risk level
    danger_explanations = {
        "SAFE": "The analyzed content does not exhibit significant phishing characteristics. The language, URLs, and sender information appear legitimate. However, always remain vigilant when handling unsolicited communications.",
        "SUSPICIOUS": "The analyzed content contains several indicators commonly associated with phishing attempts. While not conclusive, these patterns suggest the content may be attempting to manipulate the recipient into revealing sensitive information or clicking on potentially dangerous links.",
        "HIGH RISK": "The analyzed content shows strong indicators of a phishing attack. Multiple techniques commonly used by attackers were detected, including social engineering language designed to create urgency, potentially spoofed sender domains, and suspicious URLs. This content is likely designed to steal credentials, financial information, or install malware.",
        "CRITICAL": "The analyzed content is almost certainly a phishing attack. It employs multiple sophisticated attack techniques including sender impersonation, urgency-based manipulation, and malicious URLs. The attacker is attempting to deceive the recipient into compromising their security by clicking links, downloading attachments, or providing sensitive information.",
    }

    # Generate action steps based on risk level
    action_steps = {
        "SAFE": [
            "No immediate action required, but remain cautious.",
            "Verify the sender's identity if the email was unexpected.",
            "Never share passwords or sensitive data via email.",
        ],
        "SUSPICIOUS": [
            "Do not click any links in the email until verified.",
            "Verify the sender by contacting them through a known, separate channel.",
            "Check the actual URL by hovering over links before clicking.",
            "Report the email to your IT security team for review.",
        ],
        "HIGH RISK": [
            "Do NOT click any links or download any attachments.",
            "Do NOT reply to this email or provide any personal information.",
            "Report this email as phishing to your IT department immediately.",
            "If you already clicked a link, change your passwords immediately.",
            "Enable two-factor authentication on all affected accounts.",
        ],
        "CRITICAL": [
            "IMMEDIATELY delete this email — do NOT interact with it in any way.",
            "Do NOT click any links, download attachments, or reply.",
            "Report this to your IT security team and email provider as phishing.",
            "If you already interacted with this email, change ALL passwords immediately.",
            "Monitor your accounts for unauthorized activity over the next 30 days.",
            "Consider enabling a credit freeze if financial information may be compromised.",
        ],
    }

    return {
        "what_we_found": all_findings[:10],
        "why_dangerous": danger_explanations.get(risk_level, danger_explanations["SUSPICIOUS"]),
        "what_to_do": action_steps.get(risk_level, action_steps["SUSPICIOUS"]),
        "summary_title": f"Threat Level: {risk_level} — Score {total_score}/100",
        "generated_by": "template",
    }
