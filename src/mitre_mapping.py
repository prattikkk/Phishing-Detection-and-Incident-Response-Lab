from __future__ import annotations

from typing import Dict, List


def map_indicators_to_attack(indicators: List[str]) -> List[Dict[str, str]]:
    techniques: List[Dict[str, str]] = []

    def add_technique(tech_id: str, tactic: str, technique: str, reason: str) -> None:
        existing_ids = {entry["id"] for entry in techniques}
        if tech_id in existing_ids:
            return
        techniques.append(
            {
                "id": tech_id,
                "tactic": tactic,
                "technique": technique,
                "reason": reason,
            }
        )

    indicator_set = set(indicators)

    if "attachment_or_fake_file" in indicator_set:
        add_technique(
            "T1566.001",
            "Initial Access",
            "Phishing: Spearphishing Attachment",
            "Attachment-driven lure detected.",
        )

    if {"shortened_url", "url_mismatch", "fake_login_page"} & indicator_set:
        add_technique(
            "T1566.002",
            "Initial Access",
            "Phishing: Spearphishing Link",
            "Link-based social engineering pattern detected.",
        )

    if "fake_login_page" in indicator_set:
        add_technique(
            "T1056.003",
            "Credential Access",
            "Input Capture: Web Portal Capture",
            "Potential credential harvesting via fake login flow.",
        )

    if "attachment_or_fake_file" in indicator_set:
        add_technique(
            "T1204.002",
            "Execution",
            "User Execution: Malicious File",
            "User may be tricked into opening a malicious file.",
        )

    if {"shortened_url", "url_mismatch", "fake_login_page"} & indicator_set:
        add_technique(
            "T1204.001",
            "Execution",
            "User Execution: Malicious Link",
            "User may be tricked into clicking a malicious link.",
        )

    return techniques
