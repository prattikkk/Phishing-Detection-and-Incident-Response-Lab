from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, List
from uuid import uuid4

from src.mitre_mapping import map_indicators_to_attack

INDICATOR_LABELS = {
    "suspicious_sender_domain": "Suspicious sender domain",
    "weird_subject_line": "Weird or manipulative subject line",
    "urgent_language": "Urgent pressure language",
    "url_mismatch": "URL/domain mismatch",
    "shortened_url": "Shortened URL used",
    "attachment_or_fake_file": "Attachment or fake file lure",
    "fake_login_page": "Credential harvesting or fake login cues",
}


def describe_indicators(indicators: List[str]) -> List[str]:
    return [INDICATOR_LABELS.get(name, name.replace("_", " ").title()) for name in indicators]


def score_to_severity(score: float) -> str:
    if score >= 85:
        return "high"
    if score >= 70:
        return "medium"
    return "low"


def suggested_actions(score: float, indicators: List[str]) -> List[str]:
    actions = [
        "Quarantine the email in the mail gateway or SIEM-linked queue.",
        "Block sender domain and listed URLs on email/web controls.",
        "Search for similar emails across all user mailboxes.",
    ]

    if "attachment_or_fake_file" in indicators:
        actions.append("Submit attachment to sandbox analysis before any release.")

    if "fake_login_page" in indicators:
        actions.append("Force password reset and MFA check for potentially affected users.")

    if score >= 85:
        actions.append("Escalate to Tier-2 SOC analyst for immediate containment.")

    return actions


def build_user_notification(subject: str) -> str:
    subject_text = str(subject or "(no subject)")
    return (
        "Security Notice:\n"
        f"A message with subject '{subject_text}' was flagged as potential phishing.\n"
        "Please do not click links, open attachments, or reply to this message.\n"
        "If you already interacted with it, contact SOC immediately."
    )


def build_alert(email: Dict[str, object], risk_score: float, indicators: List[str], threshold: float) -> Dict[str, object]:
    now = datetime.now(timezone.utc)
    alert_id = f"ALRT-{now.strftime('%Y%m%d')}-{uuid4().hex[:8].upper()}"

    return {
        "alert_id": alert_id,
        "created_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "message_id": str(email.get("id", "unknown")),
        "sender": str(email.get("sender", "")),
        "subject": str(email.get("subject", "")),
        "risk_score": round(float(risk_score), 2),
        "severity": score_to_severity(risk_score),
        "classification": "phishing" if risk_score >= threshold else "suspicious",
        "suspicious_indicators": describe_indicators(indicators),
        "suggested_actions": suggested_actions(risk_score, indicators),
        "user_notification_draft": build_user_notification(str(email.get("subject", ""))),
        "mitre_attack_mapping": map_indicators_to_attack(indicators),
    }
