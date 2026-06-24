"""
Phalanx AI — URL Scan Skill
URL parsing, extraction, and local safety check functions.
"""

import re
import socket
from urllib.parse import urlparse, unquote
from typing import Optional
from Levenshtein import distance as levenshtein_distance

try:
    import whois
    WHOIS_AVAILABLE = True
except Exception:
    WHOIS_AVAILABLE = False


# ──────────────────────────────────────────────────────────────
# URL Extraction
# ──────────────────────────────────────────────────────────────

URL_REGEX = re.compile(
    r'https?://[^\s<>"\')\]},;]+|'
    r'(?:www\.)[^\s<>"\')\]},;]+|'
    r'(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|org|net|edu|gov|io|co|info|biz|me|xyz|top|tk|ml|ga|cf|gq|ru|cn|de|uk|fr|it|es|br|in|au|ca|nl|be|ch|at|dk|se|no|fi|pl|cz|pt|gr|hu|ro|bg|hr|sk|si|lt|lv|ee|ie|lu|mt|cy)(?:/[^\s<>"\')\]},;]*)?'
)


def extract_urls(text: str) -> list[str]:
    """Extract all URLs from text content."""
    urls = URL_REGEX.findall(text)
    # Normalize: strip trailing punctuation
    cleaned = []
    for url in urls:
        url = url.rstrip(".,;:!?)")
        if not url.startswith("http"):
            url = "http://" + url
        cleaned.append(url)
    return list(set(cleaned))


# ──────────────────────────────────────────────────────────────
# Typosquatting Detection
# ──────────────────────────────────────────────────────────────

POPULAR_DOMAINS = [
    "paypal.com", "google.com", "apple.com", "microsoft.com",
    "amazon.com", "facebook.com", "instagram.com", "twitter.com",
    "netflix.com", "linkedin.com", "dropbox.com", "icloud.com",
    "wellsfargo.com", "bankofamerica.com", "chase.com", "citi.com",
    "outlook.com", "hotmail.com", "yahoo.com", "gmail.com",
    "ebay.com", "walmart.com", "spotify.com", "steam.com",
    "discord.com", "github.com", "reddit.com", "whatsapp.com",
]


def check_typosquatting(domain: str) -> dict:
    """
    Check if a domain is a typosquat of a popular domain.
    Uses Levenshtein distance to detect similar-looking domains.
    """
    domain_base = domain.split(".")[0].lower()
    results = []

    for popular in POPULAR_DOMAINS:
        popular_base = popular.split(".")[0]
        if domain.lower() == popular:
            continue
        dist = levenshtein_distance(domain_base, popular_base)
        if 0 < dist <= 2 and len(domain_base) >= 3:
            results.append({
                "suspicious_domain": domain,
                "looks_like": popular,
                "distance": dist,
            })

    return {
        "is_typosquat": len(results) > 0,
        "matches": results[:5],
    }


# ──────────────────────────────────────────────────────────────
# Domain Age Check (WHOIS)
# ──────────────────────────────────────────────────────────────

def check_domain_age(domain: str) -> dict:
    """
    Check domain age via WHOIS. Newly registered domains are suspicious.
    """
    if not WHOIS_AVAILABLE:
        return {
            "domain": domain,
            "age_days": None,
            "is_new": None,
            "detail": "WHOIS lookup not available.",
        }

    try:
        w = whois.whois(domain)
        creation_date = w.creation_date

        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        if creation_date:
            from datetime import datetime
            if isinstance(creation_date, datetime):
                age = (datetime.now() - creation_date).days
                is_new = age < 90
                return {
                    "domain": domain,
                    "age_days": age,
                    "is_new": is_new,
                    "creation_date": creation_date.isoformat(),
                    "detail": f"Domain is {age} days old." + (" (SUSPICIOUS: newly registered)" if is_new else ""),
                }

        return {
            "domain": domain,
            "age_days": None,
            "is_new": None,
            "detail": "Could not determine domain creation date.",
        }

    except Exception as e:
        return {
            "domain": domain,
            "age_days": None,
            "is_new": None,
            "detail": f"WHOIS lookup failed: {str(e)[:100]}",
        }


# ──────────────────────────────────────────────────────────────
# Comprehensive URL Safety Check
# ──────────────────────────────────────────────────────────────

SUSPICIOUS_PATH_KEYWORDS = [
    "/login", "/verify", "/secure", "/update", "/confirm",
    "/account", "/signin", "/validate", "/authenticate",
    "/banking", "/payment", "/billing", "/wallet",
    "/reset", "/recover", "/unlock", "/restore",
    "/submit", "/form", "/redirect", "/track",
]


def check_url_safety(url: str) -> dict:
    """
    Perform comprehensive local safety checks on a URL.
    Returns a detailed findings dict and risk score contribution.
    """
    findings = []
    risk_points = 0

    try:
        parsed = urlparse(url)
    except Exception:
        return {
            "url": url,
            "findings": ["Could not parse URL"],
            "risk_points": 15,
        }

    # 1. HTTP vs HTTPS check
    if parsed.scheme == "http":
        findings.append("Uses insecure HTTP (not HTTPS)")
        risk_points += 5

    # 2. URL length check
    if len(url) > 200:
        findings.append(f"Extremely long URL ({len(url)} chars) — often used to hide malicious paths")
        risk_points += 5
    elif len(url) > 100:
        findings.append(f"Long URL ({len(url)} chars)")
        risk_points += 2

    # 3. IP address URL detection
    hostname = parsed.hostname or ""
    try:
        socket.inet_aton(hostname)
        findings.append(f"URL uses raw IP address ({hostname}) instead of domain name")
        risk_points += 8
    except socket.error:
        pass

    # 4. Suspicious path keywords
    path_lower = (parsed.path or "").lower()
    query_lower = (parsed.query or "").lower()
    full_path = path_lower + "?" + query_lower

    matched_keywords = [kw for kw in SUSPICIOUS_PATH_KEYWORDS if kw in full_path]
    if matched_keywords:
        findings.append(f"Suspicious path keywords: {', '.join(matched_keywords[:4])}")
        risk_points += min(len(matched_keywords) * 2, 6)

    # 5. Excessive subdomains
    if hostname:
        subdomain_count = hostname.count(".")
        if subdomain_count >= 4:
            findings.append(f"Excessive subdomains ({subdomain_count} dots) — used to impersonate legitimate sites")
            risk_points += 5
        elif subdomain_count >= 3:
            findings.append(f"Multiple subdomains ({subdomain_count} dots)")
            risk_points += 2

    # 6. Special character / encoding tricks
    decoded_url = unquote(url)
    if decoded_url != url:
        encoded_chars = len(url) - len(decoded_url)
        if encoded_chars > 5:
            findings.append(f"URL contains encoded characters ({encoded_chars} encoded) — possible obfuscation")
            risk_points += 4

    # 7. @ symbol in URL (credential trick)
    if "@" in url:
        findings.append("URL contains @ symbol — may redirect to attacker-controlled server")
        risk_points += 6

    # 8. Data URI or javascript URI
    if url.lower().startswith("data:") or url.lower().startswith("javascript:"):
        findings.append("Uses data: or javascript: URI scheme — potential XSS attack")
        risk_points += 10

    # 9. Typosquatting check
    if hostname:
        typo_result = check_typosquatting(hostname)
        if typo_result["is_typosquat"]:
            for match in typo_result["matches"]:
                findings.append(
                    f"Domain '{match['suspicious_domain']}' looks like '{match['looks_like']}' "
                    f"(Levenshtein distance: {match['distance']})"
                )
                risk_points += 8

    return {
        "url": url,
        "findings": findings,
        "risk_points": min(risk_points, 30),
        "checks_passed": max(0, 9 - len(findings)),
        "checks_total": 9,
    }


def scan_all_urls(text: str) -> dict:
    """
    Extract and scan all URLs in text.
    Returns combined findings and a score (0-30).
    """
    urls = extract_urls(text)

    if not urls:
        return {
            "urls_found": 0,
            "urls_scanned": [],
            "total_risk_points": 0,
            "score": 0,
            "detail": "No URLs found in the input.",
        }

    scanned = []
    total_risk = 0

    for url in urls[:10]:  # Limit to 10 URLs
        result = check_url_safety(url)
        scanned.append(result)
        total_risk += result["risk_points"]

        # Domain age check for first 3 URLs
        if len(scanned) <= 3:
            parsed = urlparse(url)
            if parsed.hostname:
                age_result = check_domain_age(parsed.hostname)
                if age_result.get("is_new"):
                    result["findings"].append(f"Newly registered domain ({age_result.get('age_days', '?')} days old)")
                    total_risk += 5

    score = min(total_risk, 30)

    return {
        "urls_found": len(urls),
        "urls_scanned": scanned,
        "total_risk_points": total_risk,
        "score": score,
        "detail": f"Scanned {len(scanned)} URLs. Total risk points: {total_risk}.",
    }
