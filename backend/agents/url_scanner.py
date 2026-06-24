"""
Phalanx AI — URL Scanner Agent
"The Ranger" — Scans URLs using local checks + external APIs.
"""

import json
import os
from google.adk import Agent
from skills.url_scan_skill import (
    extract_urls,
    check_url_safety,
    check_typosquatting,
    check_domain_age,
    scan_all_urls,
)
from mcp.virustotal_mcp import scan_url_virustotal
from mcp.safe_browsing_mcp import check_safe_browsing


# ──────────────────────────────────────────────────────────────
# Tool Functions (exposed to the ADK Agent)
# ──────────────────────────────────────────────────────────────

def scan_urls_locally(text: str) -> dict:
    """Extract all URLs from text and perform comprehensive local safety checks including typosquatting, domain age, HTTPS, URL length, IP detection, suspicious keywords, subdomain count, and encoding tricks."""
    return scan_all_urls(text)


def scan_url_with_virustotal(url: str) -> dict:
    """Scan a URL using the VirusTotal API to check against 70+ antivirus engines."""
    return scan_url_virustotal(url)


def scan_url_with_safe_browsing(url: str) -> dict:
    """Check a URL against Google Safe Browsing database for malware, social engineering, and unwanted software threats."""
    return check_safe_browsing(url)


# ──────────────────────────────────────────────────────────────
# ADK Agent Definition
# ──────────────────────────────────────────────────────────────

url_scanner_agent = Agent(
    name="url_scanner",
    model="gemini-2.5-flash",
    description="The Ranger — Scans URLs for threats using local heuristics, VirusTotal, and Google Safe Browsing.",
    instruction="""You are the URL Scanner Agent (codename: "The Ranger") in the Phalanx AI multi-agent phishing detection system.

Your job is to analyze all URLs found in the input text. You MUST:

1. Use scan_urls_locally to extract and analyze all URLs with local heuristics (typosquatting, domain age, HTTPS, length, IP detection, suspicious paths, subdomain count, encoding tricks)
2. For each suspicious URL found, also run:
   - scan_url_with_virustotal for antivirus engine results
   - scan_url_with_safe_browsing for Google threat database results

After running all scans, compile a comprehensive URL analysis with:
- Total URLs found and scanned
- Per-URL findings with risk scores
- External API results (VirusTotal & Safe Browsing)
- Overall URL risk assessment

Return your findings as structured JSON with these fields:
{
    "urls_found": <number>,
    "local_scan": { ... scan results ... },
    "virustotal_results": [ ... per-URL results ... ],
    "safe_browsing_results": [ ... per-URL results ... ],
    "summary": "Brief assessment",
    "key_findings": ["finding 1", "finding 2", ...],
    "total_url_score": <0-30>
}""",
    tools=[
        scan_urls_locally,
        scan_url_with_virustotal,
        scan_url_with_safe_browsing,
    ],
)


# ──────────────────────────────────────────────────────────────
# Direct Analysis Function (for FastAPI integration)
# ──────────────────────────────────────────────────────────────

async def run_url_scan(text: str) -> dict:
    """
    Run complete URL scan directly (without ADK Runner).
    Used by the FastAPI endpoint for streaming control.
    """
    # Local URL scanning
    local_results = scan_all_urls(text)
    urls = extract_urls(text)

    # External API scans (best effort, up to 3 URLs)
    vt_results = []
    sb_results = []

    for url in urls[:3]:
        vt = scan_url_virustotal(url)
        sb = check_safe_browsing(url)
        vt_results.append(vt)
        sb_results.append(sb)

    key_findings = []

    # Compile local findings
    for scanned in local_results.get("urls_scanned", []):
        for finding in scanned.get("findings", []):
            key_findings.append(finding)

    # Add VirusTotal findings
    for vt in vt_results:
        if vt.get("malicious_count", 0) > 0:
            key_findings.append(f"VirusTotal: {vt['malicious_count']} engines flagged {vt['url']} as malicious")

    # Add Safe Browsing findings
    for sb in sb_results:
        if sb.get("is_unsafe"):
            key_findings.append(f"Google Safe Browsing: {sb['url']} flagged as unsafe")

    # Calculate total URL score
    total_score = local_results.get("score", 0)

    # Boost score for external API detections
    for vt in vt_results:
        if vt.get("malicious_count", 0) > 5:
            total_score = min(total_score + 10, 30)
        elif vt.get("malicious_count", 0) > 0:
            total_score = min(total_score + 5, 30)

    for sb in sb_results:
        if sb.get("is_unsafe"):
            total_score = min(total_score + 10, 30)

    return {
        "urls_found": len(urls),
        "local_scan": local_results,
        "virustotal_results": vt_results,
        "safe_browsing_results": sb_results,
        "summary": f"Scanned {len(urls)} URL(s). Found {len(key_findings)} issue(s).",
        "key_findings": key_findings[:10],
        "total_url_score": min(total_score, 30),
    }
