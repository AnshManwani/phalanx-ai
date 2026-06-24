"""
Phalanx AI — Google Safe Browsing MCP Tool
Wraps the Google Safe Browsing Lookup API v4.
"""

import os
import requests
from typing import Optional


SAFE_BROWSING_API_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


def check_safe_browsing(url: str, api_key: Optional[str] = None) -> dict:
    """
    Check a URL against Google Safe Browsing API v4.
    
    Args:
        url: The URL to check.
        api_key: Google Safe Browsing API key. Falls back to GOOGLE_SAFE_BROWSING_API_KEY env var.
    
    Returns:
        Dict with threat matches found.
    """
    api_key = api_key or os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "")
    
    if not api_key:
        return {
            "url": url,
            "status": "skipped",
            "is_unsafe": False,
            "threats": [],
            "detail": "Google Safe Browsing API key not configured. Skipping external check.",
        }

    payload = {
        "client": {
            "clientId": "phalanx-ai",
            "clientVersion": "1.0.0",
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        response = requests.post(
            f"{SAFE_BROWSING_API_URL}?key={api_key}",
            json=payload,
            timeout=10,
        )

        if response.status_code == 400:
            return {
                "url": url,
                "status": "error",
                "is_unsafe": False,
                "threats": [],
                "detail": "Google Safe Browsing API returned bad request. Check API key.",
            }

        if response.status_code != 200:
            return {
                "url": url,
                "status": "error",
                "is_unsafe": False,
                "threats": [],
                "detail": f"Safe Browsing API returned HTTP {response.status_code}.",
            }

        data = response.json()
        matches = data.get("matches", [])

        if matches:
            threats = []
            for match in matches:
                threats.append({
                    "threat_type": match.get("threatType", "UNKNOWN"),
                    "platform": match.get("platformType", "UNKNOWN"),
                })

            return {
                "url": url,
                "status": "completed",
                "is_unsafe": True,
                "threats": threats,
                "detail": f"Google Safe Browsing flagged {len(threats)} threat(s): {', '.join(t['threat_type'] for t in threats)}.",
            }
        else:
            return {
                "url": url,
                "status": "completed",
                "is_unsafe": False,
                "threats": [],
                "detail": "No threats found by Google Safe Browsing.",
            }

    except requests.exceptions.Timeout:
        return {
            "url": url,
            "status": "timeout",
            "is_unsafe": False,
            "threats": [],
            "detail": "Google Safe Browsing API request timed out.",
        }
    except requests.exceptions.RequestException as e:
        return {
            "url": url,
            "status": "error",
            "is_unsafe": False,
            "threats": [],
            "detail": f"Safe Browsing API request failed: {str(e)[:100]}",
        }
