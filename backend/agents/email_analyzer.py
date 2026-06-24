"""
Phalanx AI — Email Analyzer Agent
"The Scout" — Analyzes email text using NLP + Gemini for phishing indicators.
"""

import json
import os
from google.adk import Agent
from skills.nlp_skill import (
    detect_urgency_language,
    detect_sender_spoofing,
    detect_grammar_errors,
    detect_suspicious_attachments,
)


# ──────────────────────────────────────────────────────────────
# Tool Functions (exposed to the ADK Agent)
# ──────────────────────────────────────────────────────────────

def analyze_email_urgency(email_text: str) -> dict:
    """Analyze email text for urgency-based phishing language patterns."""
    return detect_urgency_language(email_text)


def analyze_sender_domains(email_text: str) -> dict:
    """Analyze email text for sender domain spoofing using Levenshtein distance."""
    return detect_sender_spoofing(email_text)


def analyze_grammar(email_text: str) -> dict:
    """Analyze email text for grammar errors and suspicious formatting patterns."""
    return detect_grammar_errors(email_text)


def analyze_attachments(email_text: str) -> dict:
    """Analyze email text for mentions of suspicious file attachments."""
    return detect_suspicious_attachments(email_text)


# ──────────────────────────────────────────────────────────────
# ADK Agent Definition
# ──────────────────────────────────────────────────────────────

email_analyzer_agent = Agent(
    name="email_analyzer",
    model="gemini-2.5-flash",
    description="The Scout — Analyzes email content for phishing indicators including urgency language, sender spoofing, grammar errors, and suspicious attachments.",
    instruction="""You are the Email Analyzer Agent (codename: "The Scout") in the Phalanx AI multi-agent phishing detection system.

Your job is to thoroughly analyze email text for phishing indicators. You MUST use ALL four analysis tools on the provided email text:

1. analyze_email_urgency — Detect urgency-based manipulation language
2. analyze_sender_domains — Detect sender domain spoofing  
3. analyze_grammar — Detect grammar errors and suspicious patterns
4. analyze_attachments — Detect suspicious attachment mentions

After running all tools, compile a comprehensive analysis with:
- A summary of all findings
- Individual scores from each analysis
- The most concerning findings highlighted
- Your professional assessment of the email's legitimacy

Return your findings as a structured JSON response with these fields:
{
    "urgency": { ... tool results ... },
    "spoofing": { ... tool results ... },
    "grammar": { ... tool results ... },
    "attachments": { ... tool results ... },
    "summary": "Brief overall assessment",
    "key_findings": ["finding 1", "finding 2", ...],
    "total_indicators": <number>
}""",
    tools=[
        analyze_email_urgency,
        analyze_sender_domains,
        analyze_grammar,
        analyze_attachments,
    ],
)


# ──────────────────────────────────────────────────────────────
# Direct Analysis Function (for FastAPI integration)
# ──────────────────────────────────────────────────────────────

async def run_email_analysis(email_text: str) -> dict:
    """
    Run complete email analysis directly (without ADK Runner).
    Used by the FastAPI endpoint for streaming control.
    """
    urgency = detect_urgency_language(email_text)
    spoofing = detect_sender_spoofing(email_text)
    grammar = detect_grammar_errors(email_text)
    attachments = detect_suspicious_attachments(email_text)

    key_findings = []

    if urgency["score"] > 0:
        key_findings.append(f"Urgency language detected: {urgency['detail']}")
    if spoofing["score"] > 0:
        for sd in spoofing.get("spoofed_domains", []):
            key_findings.append(f"Domain '{sd['found_domain']}' mimics '{sd['looks_like']}'")
    if grammar["score"] > 0:
        key_findings.extend(grammar.get("grammar_issues", [])[:3])
    if attachments["score"] > 0:
        key_findings.extend(attachments.get("attachment_findings", [])[:2])

    return {
        "urgency": urgency,
        "spoofing": spoofing,
        "grammar": grammar,
        "attachments": attachments,
        "summary": f"Email analysis complete. Found {len(key_findings)} indicator(s).",
        "key_findings": key_findings[:10],
        "total_indicators": len(key_findings),
        "scores": {
            "urgency": urgency["score"],
            "spoofing": spoofing["score"],
            "grammar": grammar["score"],
            "attachments": attachments["score"],
        }
    }
