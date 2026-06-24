"""
Phalanx AI — Orchestrator Agent
"The Commander" — Coordinates all agents and assembles the final response.
"""

import json
import os
from google.adk import Agent
from agents.email_analyzer import email_analyzer_agent, run_email_analysis
from agents.url_scanner import url_scanner_agent, run_url_scan
from agents.risk_scorer import risk_scorer_agent, run_risk_scoring
from agents.report_generator import report_generator_agent, run_report_generation


# ──────────────────────────────────────────────────────────────
# ADK Agent Definition (for Kaggle notebook / adk CLI usage)
# ──────────────────────────────────────────────────────────────

orchestrator_agent = Agent(
    name="orchestrator",
    model="gemini-2.5-flash",
    description="The Commander — Coordinates the Phalanx AI multi-agent defense system. Routes input to specialized agents and assembles the final phishing analysis report.",
    instruction="""You are the Orchestrator Agent (codename: "The Commander") of the Phalanx AI multi-agent phishing detection system.

You coordinate 4 specialized agents in a defensive formation:
1. Email Analyzer ("The Scout") — Analyzes email text for phishing indicators
2. URL Scanner ("The Ranger") — Scans URLs for threats
3. Risk Scorer ("The Strategist") — Computes weighted risk scores
4. Report Generator ("The Herald") — Generates human-readable reports

When you receive input:
1. Determine if it's an email or URL
2. Delegate to the appropriate agents:
   - For emails: Run Email Analyzer first, then URL Scanner on any URLs found
   - For URLs: Run URL Scanner directly
3. Pass all findings to Risk Scorer
4. Pass risk scores to Report Generator
5. Return the complete analysis

You should relay the user's input to the appropriate sub-agents and collect their results.""",
    sub_agents=[
        email_analyzer_agent,
        url_scanner_agent,
        risk_scorer_agent,
        report_generator_agent,
    ],
)


# ──────────────────────────────────────────────────────────────
# Direct Orchestration (for FastAPI SSE streaming)
# ──────────────────────────────────────────────────────────────

async def orchestrate_analysis(input_type: str, content: str, event_callback=None):
    """
    Orchestrate the full phishing analysis pipeline with SSE event callbacks.
    
    Args:
        input_type: "email" or "url"
        content: The email text or URL to analyze
        event_callback: Async function to emit SSE events
    
    Returns:
        Complete analysis result dict
    """
    async def emit(agent_name: str, status: str, finding: str = ""):
        if event_callback:
            await event_callback(agent_name, status, finding)

    # ── Step 1: Orchestrator starts ──
    await emit("orchestrator", "working", f"Received {input_type} input. Coordinating agents...")
    await emit("orchestrator", "done", f"Analysis plan ready. Dispatching to specialized agents.")

    # ── Step 2: Email Analyzer ──
    email_results = {"scores": {"urgency": 0, "spoofing": 0, "grammar": 0, "attachments": 0}, "key_findings": []}

    if input_type == "email":
        await emit("email_analyzer", "working", "Analyzing email content for phishing indicators...")
        email_results = await run_email_analysis(content)
        finding_text = f"Found {email_results['total_indicators']} indicator(s)"
        await emit("email_analyzer", "done", finding_text)
    else:
        await emit("email_analyzer", "done", "Skipped — input is a URL, not an email.")

    # ── Step 3: URL Scanner ──
    await emit("url_scanner", "working", "Scanning URLs for threats...")
    url_results = await run_url_scan(content)
    url_finding = f"Scanned {url_results['urls_found']} URL(s). Found {len(url_results['key_findings'])} issue(s)."
    await emit("url_scanner", "done", url_finding)

    # ── Step 4: Risk Scorer ──
    await emit("risk_scorer", "working", "Computing weighted risk score...")
    risk_summary = await run_risk_scoring(
        email_scores=email_results.get("scores", {}),
        url_score=url_results.get("total_url_score", 0),
    )
    risk_finding = f"Risk Level: {risk_summary['risk_level']} — Score: {risk_summary['total_score']}/100"
    await emit("risk_scorer", "done", risk_finding)

    # ── Step 5: Report Generator ──
    await emit("report_generator", "working", "Generating analysis report...")
    report = await run_report_generation(
        risk_summary=risk_summary,
        email_findings=email_results,
        url_findings=url_results,
    )
    await emit("report_generator", "done", report.get("summary_title", "Report complete."))

    # ── Assemble final result ──
    final_result = {
        "risk_level": risk_summary.get("risk_level", "UNKNOWN"),
        "risk_color": risk_summary.get("risk_color", "gray"),
        "total_score": risk_summary.get("total_score", 0),
        "confidence": risk_summary.get("confidence", 0),
        "breakdown": risk_summary.get("breakdown", {}),
        "what_we_found": report.get("what_we_found", []),
        "why_dangerous": report.get("why_dangerous", ""),
        "what_to_do": report.get("what_to_do", []),
        "summary_title": report.get("summary_title", ""),
        "email_analysis": email_results if input_type == "email" else None,
        "url_analysis": url_results,
    }

    return final_result
