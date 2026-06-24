"""
Phalanx AI — Risk Scorer Agent
"The Strategist" — Applies weighted scoring model to combine all findings.
"""

import json
from google.adk import Agent
from skills.risk_calc_skill import (
    calculate_risk_score,
    get_risk_level,
    generate_risk_summary,
)


# ──────────────────────────────────────────────────────────────
# Tool Functions (exposed to the ADK Agent)
# ──────────────────────────────────────────────────────────────

def compute_risk_score(
    urgency_score: int,
    url_score: int,
    spoofing_score: int,
    grammar_score: int,
    attachment_score: int,
) -> dict:
    """Compute the weighted risk score from individual category scores.
    
    Args:
        urgency_score: Urgency language score (0-25)
        url_score: Suspicious URLs score (0-30)  
        spoofing_score: Sender spoofing score (0-25)
        grammar_score: Grammar errors score (0-10)
        attachment_score: Suspicious attachments score (0-10)
    
    Returns:
        Complete risk assessment with total score, breakdown, level, and confidence.
    """
    risk_data = calculate_risk_score(
        urgency_score=urgency_score,
        url_score=url_score,
        spoofing_score=spoofing_score,
        grammar_score=grammar_score,
        attachment_score=attachment_score,
    )
    return generate_risk_summary(risk_data)


def determine_risk_level(score: int) -> dict:
    """Determine the risk level (SAFE/SUSPICIOUS/HIGH RISK/CRITICAL) for a given score (0-100)."""
    return get_risk_level(score)


# ──────────────────────────────────────────────────────────────
# ADK Agent Definition
# ──────────────────────────────────────────────────────────────

risk_scorer_agent = Agent(
    name="risk_scorer",
    model="gemini-2.5-flash",
    description="The Strategist — Computes weighted risk scores from all agent findings to determine threat level.",
    instruction="""You are the Risk Scorer Agent (codename: "The Strategist") in the Phalanx AI multi-agent phishing detection system.

Your job is to take the findings from the Email Analyzer and URL Scanner agents and compute a final risk score.

Use the compute_risk_score tool with these parameters:
- urgency_score (0-25): From email urgency language analysis
- url_score (0-30): From URL scanning results
- spoofing_score (0-25): From sender domain spoofing analysis
- grammar_score (0-10): From grammar error detection
- attachment_score (0-10): From suspicious attachment detection

The tool will return:
- total_score: Combined weighted score (0-100)
- risk_level: SAFE (0-30) / SUSPICIOUS (31-60) / HIGH RISK (61-85) / CRITICAL (86-100)
- risk_color: green/yellow/orange/red
- confidence: Confidence percentage
- breakdown: Per-category score breakdown

Return the complete risk assessment as structured JSON.""",
    tools=[
        compute_risk_score,
        determine_risk_level,
    ],
)


# ──────────────────────────────────────────────────────────────
# Direct Analysis Function (for FastAPI integration)
# ──────────────────────────────────────────────────────────────

async def run_risk_scoring(email_scores: dict, url_score: int) -> dict:
    """
    Run risk scoring directly (without ADK Runner).
    Used by the FastAPI endpoint for streaming control.
    
    Args:
        email_scores: Dict with urgency, spoofing, grammar, attachments scores
        url_score: URL scanning total score (0-30)
    """
    risk_data = calculate_risk_score(
        urgency_score=email_scores.get("urgency", 0),
        url_score=url_score,
        spoofing_score=email_scores.get("spoofing", 0),
        grammar_score=email_scores.get("grammar", 0),
        attachment_score=email_scores.get("attachments", 0),
    )

    summary = generate_risk_summary(risk_data)
    return summary
