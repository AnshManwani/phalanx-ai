"""
Phalanx AI — VirusTotal MCP Tool
Wraps the VirusTotal v3 API for URL scanning.
"""

import os
import requests
from typing import Optional


VIRUSTOTAL_API_URL = "https://www.virustotal.com/api/v3/urls"


def scan_url_virustotal(url: str, api_key: Optional[str] = None) -> dict:
    """
    Scan a URL using the VirusTotal v3 API.
    
    Args:
        url: The URL to scan.
        api_key: VirusTotal API key. Falls back to VIRUSTOTAL_API_KEY env var.
    
    Returns:
        Dict with detection stats, malicious count, and vendor details.
    """
    api_key = api_key or os.getenv("VIRUSTOTAL_API_KEY", "")
    
    if not api_key:
        return {
            "url": url,
            "status": "skipped",
            "detail": "VirusTotal API key not configured. Skipping external scan.",
            "malicious_count": 0,
            "suspicious_count": 0,
            "total_scanners": 0,
        }

    headers = {
        "x-apikey": api_key,
        "Content-Type": "application/x-www-form-urlencoded",
    }

    try:
        # Step 1: Submit URL for scanning
        submit_response = requests.post(
            VIRUSTOTAL_API_URL,
            headers=headers,
            data={"url": url},
            timeout=15,
        )

        if submit_response.status_code == 401:
            return {
                "url": url,
                "status": "error",
                "detail": "VirusTotal API key is invalid.",
                "malicious_count": 0,
                "suspicious_count": 0,
                "total_scanners": 0,
            }

        if submit_response.status_code != 200:
            return {
                "url": url,
                "status": "error",
                "detail": f"VirusTotal submission failed (HTTP {submit_response.status_code}).",
                "malicious_count": 0,
                "suspicious_count": 0,
                "total_scanners": 0,
            }

        submit_data = submit_response.json()
        analysis_id = submit_data.get("data", {}).get("id", "")

        if not analysis_id:
            return {
                "url": url,
                "status": "error",
                "detail": "No analysis ID returned from VirusTotal.",
                "malicious_count": 0,
                "suspicious_count": 0,
                "total_scanners": 0,
            }

        # Step 2: Get analysis results
        analysis_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
        analysis_response = requests.get(
            analysis_url,
            headers={"x-apikey": api_key},
            timeout=15,
        )

        if analysis_response.status_code != 200:
            return {
                "url": url,
                "status": "error",
                "detail": f"VirusTotal analysis fetch failed (HTTP {analysis_response.status_code}).",
                "malicious_count": 0,
                "suspicious_count": 0,
                "total_scanners": 0,
            }

        analysis_data = analysis_response.json()
        stats = analysis_data.get("data", {}).get("attributes", {}).get("stats", {})

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)
        total = malicious + suspicious + harmless + undetected

        return {
            "url": url,
            "status": "completed",
            "malicious_count": malicious,
            "suspicious_count": suspicious,
            "harmless_count": harmless,
            "undetected_count": undetected,
            "total_scanners": total,
            "detail": f"{malicious} scanners flagged as malicious, {suspicious} as suspicious out of {total} total.",
        }

    except requests.exceptions.Timeout:
        return {
            "url": url,
            "status": "timeout",
            "detail": "VirusTotal API request timed out.",
            "malicious_count": 0,
            "suspicious_count": 0,
            "total_scanners": 0,
        }
    except requests.exceptions.RequestException as e:
        return {
            "url": url,
            "status": "error",
            "detail": f"VirusTotal API request failed: {str(e)[:100]}",
            "malicious_count": 0,
            "suspicious_count": 0,
            "total_scanners": 0,
        }
