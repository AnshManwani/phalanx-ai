"""
Phalanx AI — NLP Skill
Text pattern analysis functions for phishing detection.
"""

import re
from typing import Optional
from Levenshtein import distance as levenshtein_distance


# ──────────────────────────────────────────────────────────────
# Urgency Language Detection
# ──────────────────────────────────────────────────────────────

URGENCY_PHRASES = [
    r"act\s+now",
    r"immediate\s+action",
    r"urgent",
    r"account\s+(suspended|locked|compromised|disabled|restricted)",
    r"verify\s+(your|account|identity|information)",
    r"confirm\s+(your|account|identity|information)",
    r"unauthorized\s+(access|activity|transaction)",
    r"suspicious\s+activity",
    r"your\s+account\s+(has\s+been|was|will\s+be)",
    r"within\s+\d+\s+(hours?|minutes?|days?)",
    r"expire[sd]?",
    r"limited\s+time",
    r"click\s+(here|below|now|immediately)",
    r"failure\s+to\s+(respond|verify|confirm|act)",
    r"do\s+not\s+ignore",
    r"important\s+(notice|update|alert|warning)",
    r"security\s+(alert|warning|notice|update)",
    r"password\s+(reset|change|expired|expiring)",
    r"unusual\s+(sign.?in|login|activity)",
    r"we\s+(noticed|detected|found)\s+(suspicious|unusual|unauthorized)",
    r"update\s+(your|payment|billing)\s+(information|details|method)",
    r"risk\s+of\s+(losing|suspension|termination)",
    r"take\s+action",
    r"respond\s+(immediately|now|urgently)",
    r"final\s+(warning|notice|reminder)",
    r"last\s+chance",
    r"don'?t\s+miss",
    r"won\s+(a|the)?\s*(prize|lottery|reward|gift)",
    r"congratulations",
    r"selected\s+(as\s+a\s+)?winner",
]

URGENCY_KEYWORDS = [
    "urgent", "immediately", "suspended", "locked", "verify",
    "compromised", "unauthorized", "alert", "warning", "expire",
    "deadline", "penalty", "restrict", "terminate", "disable",
]


def detect_urgency_language(text: str) -> dict:
    """
    Detect urgency-based language patterns in email text.
    Returns matched phrases, keyword count, and a score (0-25).
    """
    text_lower = text.lower()
    matched_phrases = []

    for pattern in URGENCY_PHRASES:
        matches = re.findall(pattern, text_lower)
        if matches:
            matched_phrases.append(pattern.replace(r"\s+", " ").replace("\\", ""))

    keyword_hits = [kw for kw in URGENCY_KEYWORDS if kw in text_lower]

    # Score: more urgency phrases and keywords = higher score
    phrase_score = min(len(matched_phrases) * 4, 15)
    keyword_score = min(len(keyword_hits) * 2, 10)
    total_score = min(phrase_score + keyword_score, 25)

    return {
        "matched_phrases": matched_phrases[:10],
        "keyword_hits": keyword_hits,
        "urgency_count": len(matched_phrases) + len(keyword_hits),
        "score": total_score,
        "detail": f"Found {len(matched_phrases)} urgency phrases and {len(keyword_hits)} urgency keywords."
    }


# ──────────────────────────────────────────────────────────────
# Sender Spoofing Detection
# ──────────────────────────────────────────────────────────────

LEGITIMATE_DOMAINS = [
    "paypal.com", "google.com", "apple.com", "microsoft.com",
    "amazon.com", "facebook.com", "instagram.com", "twitter.com",
    "netflix.com", "linkedin.com", "dropbox.com", "icloud.com",
    "wellsfargo.com", "bankofamerica.com", "chase.com", "citi.com",
    "americanexpress.com", "usps.com", "fedex.com", "ups.com",
    "dhl.com", "irs.gov", "who.int", "cdc.gov",
    "outlook.com", "hotmail.com", "yahoo.com", "gmail.com",
    "ebay.com", "walmart.com", "target.com", "bestbuy.com",
    "spotify.com", "steam.com", "twitch.tv", "discord.com",
]


def detect_sender_spoofing(text: str) -> dict:
    """
    Detect sender domain spoofing using Levenshtein distance.
    Looks for domains in text that are suspiciously similar to known brands.
    Returns spoofed domains found and a score (0-25).
    """
    # Extract email addresses and domains from text
    email_pattern = r'[\w\.\-\+]+@([\w\.\-]+\.\w+)'
    from_pattern = r'[Ff]rom[:\s]+.*?@([\w\.\-]+\.\w+)'
    domain_pattern = r'(?:https?://)?(?:www\.)?([\w\.\-]+\.\w+)'

    found_domains = set()
    for pattern in [email_pattern, from_pattern, domain_pattern]:
        for match in re.finditer(pattern, text):
            domain = match.group(1).lower().strip()
            if len(domain) > 3 and "." in domain:
                found_domains.add(domain)

    spoofed_domains = []

    for found in found_domains:
        found_base = found.split(".")[0]
        for legit in LEGITIMATE_DOMAINS:
            legit_base = legit.split(".")[0]

            # Skip if they are exactly the same
            if found == legit:
                continue

            dist = levenshtein_distance(found_base, legit_base)

            # Flag if very close but not identical
            if 0 < dist <= 2 and len(found_base) >= 3:
                spoofed_domains.append({
                    "found_domain": found,
                    "looks_like": legit,
                    "levenshtein_distance": dist,
                })

    score = min(len(spoofed_domains) * 12, 25)

    return {
        "spoofed_domains": spoofed_domains[:5],
        "domains_checked": len(found_domains),
        "score": score,
        "detail": f"Found {len(spoofed_domains)} domains that appear to impersonate known brands." if spoofed_domains else "No domain spoofing detected."
    }


# ──────────────────────────────────────────────────────────────
# Grammar Error Detection
# ──────────────────────────────────────────────────────────────

GRAMMAR_PATTERNS = [
    (r'\b(your|you\'re)\b.*\b(your|you\'re)\b', "Possible your/you're confusion"),
    (r'\b(their|there|they\'re)\b.*\b(their|there|they\'re)\b', "Possible their/there/they're confusion"),
    (r'\b(its|it\'s)\b.*\b(its|it\'s)\b', "Possible its/it's confusion"),
    (r'[A-Z]{2,}\s+[A-Z]{2,}\s+[A-Z]{2,}', "Excessive capitalization"),
    (r'!!+|!\?|\?\?+', "Excessive punctuation"),
    (r'\b(kindly|dear\s+(sir|madam|customer|user|valued))\b', "Overly formal/generic greeting"),
    (r'\b(plz|pls|u\s|ur\s|thx|bcoz|bcuz)\b', "Informal abbreviations in formal context"),
    (r'(\w)\1{3,}', "Repeated characters"),
    (r'\$\s*\d{1,3}(,\d{3})*(\.\d{2})?\s*(usd|dollars?|USD)', "Currency mentioned (potential lure)"),
    (r'\b(click|press|tap)\s+(here|below|this|the)\s+(link|button|url)\b', "Click-bait language"),
    (r'(?<=[a-z])\s{2,}(?=[a-z])', "Double spacing (copy-paste artifact)"),
]


def detect_grammar_errors(text: str) -> dict:
    """
    Detect grammar errors and suspicious text patterns.
    Returns matched patterns and a score (0-10).
    """
    text_lower = text.lower()
    findings = []

    for pattern, description in GRAMMAR_PATTERNS:
        if re.search(pattern, text_lower, re.IGNORECASE):
            findings.append(description)

    # Check for mixed character sets (homoglyph attacks)
    latin_chars = set("abcdefghijklmnopqrstuvwxyz")
    non_latin_count = sum(1 for c in text_lower if c.isalpha() and c not in latin_chars)
    if non_latin_count > 3:
        findings.append("Contains non-Latin characters (possible homoglyph attack)")

    score = min(len(findings) * 3, 10)

    return {
        "grammar_issues": findings[:8],
        "issue_count": len(findings),
        "score": score,
        "detail": f"Found {len(findings)} grammar/formatting issues." if findings else "No major grammar issues detected."
    }


# ──────────────────────────────────────────────────────────────
# Suspicious Attachment Detection
# ──────────────────────────────────────────────────────────────

DANGEROUS_EXTENSIONS = [
    ".exe", ".bat", ".cmd", ".scr", ".pif", ".js", ".vbs",
    ".wsf", ".msi", ".dll", ".com", ".hta", ".ps1", ".reg",
    ".lnk", ".jar", ".iso", ".img", ".dmg",
]

SUSPICIOUS_EXTENSIONS = [
    ".zip", ".rar", ".7z", ".tar", ".gz",
    ".doc", ".docm", ".xls", ".xlsm", ".ppt", ".pptm",
    ".pdf", ".html", ".htm",
]

ATTACHMENT_KEYWORDS = [
    "attachment", "attached", "enclosed", "see attached",
    "find attached", "download", "open the file",
    "open the document", "open the attachment",
    "password protected", "password is", "password:",
    "invoice", "receipt", "statement", "document",
]


def detect_suspicious_attachments(text: str) -> dict:
    """
    Detect mentions of suspicious attachments in email text.
    Returns findings and a score (0-10).
    """
    text_lower = text.lower()
    findings = []

    # Check for dangerous file extensions mentioned
    for ext in DANGEROUS_EXTENSIONS:
        if ext in text_lower:
            findings.append(f"Dangerous file type mentioned: {ext}")

    # Check for suspicious extensions
    for ext in SUSPICIOUS_EXTENSIONS:
        if ext in text_lower:
            pattern = re.compile(rf'\b\w+{re.escape(ext)}\b', re.IGNORECASE)
            if pattern.search(text):
                findings.append(f"File attachment mentioned: {ext}")

    # Check for attachment-related keywords
    keyword_hits = [kw for kw in ATTACHMENT_KEYWORDS if kw in text_lower]
    if keyword_hits:
        findings.append(f"Attachment language: {', '.join(keyword_hits[:3])}")

    # Check for password-protected attachment indicators
    if re.search(r'password\s*(is|:)\s*\S+', text_lower):
        findings.append("Password provided for attachment (common phishing tactic)")

    score = min(len(findings) * 3, 10)

    return {
        "attachment_findings": findings[:6],
        "finding_count": len(findings),
        "score": score,
        "detail": f"Found {len(findings)} suspicious attachment indicators." if findings else "No suspicious attachment mentions detected."
    }
