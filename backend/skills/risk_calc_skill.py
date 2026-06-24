"""
Phalanx AI — Risk Calculation Skill
Weighted scoring model for phishing risk assessment.
"""


# ──────────────────────────────────────────────────────────────
# Risk Score Calculation
# ──────────────────────────────────────────────────────────────

WEIGHT_CONFIG = {
    "urgency_language": {"max": 25, "weight": 1.0},
    "suspicious_urls": {"max": 30, "weight": 1.0},
    "sender_spoofing": {"max": 25, "weight": 1.0},
    "grammar_errors": {"max": 10, "weight": 1.0},
    "suspicious_attachments": {"max": 10, "weight": 1.0},
}

RISK_THRESHOLDS = [
    {"min": 0, "max": 30, "level": "SAFE", "color": "green", "description": "This content appears safe."},
    {"min": 31, "max": 60, "level": "SUSPICIOUS", "color": "yellow", "description": "This content has some suspicious elements."},
    {"min": 61, "max": 85, "level": "HIGH RISK", "color": "orange", "description": "This content is likely a phishing attempt."},
    {"min": 86, "max": 100, "level": "CRITICAL", "color": "red", "description": "This content is almost certainly a phishing attack."},
]


def calculate_risk_score(
    urgency_score: int = 0,
    url_score: int = 0,
    spoofing_score: int = 0,
    grammar_score: int = 0,
    attachment_score: int = 0,
) -> dict:
    """
    Calculate weighted risk score from individual component scores.
    
    Args:
        urgency_score: 0-25 from NLP urgency detection
        url_score: 0-30 from URL scanning
        spoofing_score: 0-25 from sender spoofing detection
        grammar_score: 0-10 from grammar error detection
        attachment_score: 0-10 from attachment detection
    
    Returns:
        Dict with total score, breakdown, risk level, and confidence.
    """
    # Clamp each score to its maximum
    urgency_score = max(0, min(urgency_score, 25))
    url_score = max(0, min(url_score, 30))
    spoofing_score = max(0, min(spoofing_score, 25))
    grammar_score = max(0, min(grammar_score, 10))
    attachment_score = max(0, min(attachment_score, 10))

    total_score = urgency_score + url_score + spoofing_score + grammar_score + attachment_score
    total_score = max(0, min(total_score, 100))

    # Calculate confidence based on how many categories contributed
    contributing_categories = sum([
        urgency_score > 0,
        url_score > 0,
        spoofing_score > 0,
        grammar_score > 0,
        attachment_score > 0,
    ])

    # Higher confidence when multiple categories flag issues
    if total_score >= 86:
        base_confidence = 90
    elif total_score >= 61:
        base_confidence = 75
    elif total_score >= 31:
        base_confidence = 60
    else:
        base_confidence = 85  # High confidence it's safe

    # Boost confidence by number of contributing categories
    confidence = min(base_confidence + (contributing_categories * 3), 99)

    return {
        "total_score": total_score,
        "breakdown": {
            "urgency_language": {"score": urgency_score, "max": 25},
            "suspicious_urls": {"score": url_score, "max": 30},
            "sender_spoofing": {"score": spoofing_score, "max": 25},
            "grammar_errors": {"score": grammar_score, "max": 10},
            "suspicious_attachments": {"score": attachment_score, "max": 10},
        },
        "confidence": confidence,
    }


def get_risk_level(score: int) -> dict:
    """
    Map a risk score (0-100) to a risk level and description.
    """
    score = max(0, min(score, 100))

    for threshold in RISK_THRESHOLDS:
        if threshold["min"] <= score <= threshold["max"]:
            return {
                "level": threshold["level"],
                "color": threshold["color"],
                "description": threshold["description"],
                "score": score,
            }

    # Fallback
    return {
        "level": "UNKNOWN",
        "color": "gray",
        "description": "Unable to determine risk level.",
        "score": score,
    }


def generate_risk_summary(risk_data: dict) -> dict:
    """
    Generate a complete risk summary combining score and level.
    """
    total_score = risk_data.get("total_score", 0)
    risk_level = get_risk_level(total_score)
    confidence = risk_data.get("confidence", 0)

    return {
        "total_score": total_score,
        "risk_level": risk_level["level"],
        "risk_color": risk_level["color"],
        "risk_description": risk_level["description"],
        "confidence": confidence,
        "breakdown": risk_data.get("breakdown", {}),
    }
