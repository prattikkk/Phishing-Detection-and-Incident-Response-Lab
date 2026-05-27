from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Dict, List, Tuple
from urllib.parse import urlparse

URL_REGEX = re.compile(r"https?://[^\s)\]>\"']+")

SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
}

TRUSTED_BRAND_DOMAINS = {
    "microsoft": "microsoft.com",
    "google": "google.com",
    "paypal": "paypal.com",
    "amazon": "amazon.com",
    "github": "github.com",
    "bank": "bank.com",
}

KNOWN_SUSPICIOUS_SENDER_DOMAINS = {
    "micr0soft-support.com",
    "paypa1-verification.com",
    "amaz0n-login-check.com",
    "dropbox-files.net",
    "secure-docs-share.com",
}

URGENT_TERMS = {
    "urgent",
    "immediately",
    "action required",
    "verify now",
    "suspend",
    "disabled",
    "expiring",
    "do not delay",
    "confidential",
}

CREDENTIAL_TERMS = {
    "login",
    "sign in",
    "verify your account",
    "confirm identity",
    "password",
    "credentials",
    "authentication",
    "mfa",
}

MALICIOUS_FILE_HINTS = {
    ".html",
    ".htm",
    ".exe",
    ".zip",
    ".rar",
    ".docm",
    ".xlsm",
}

INDICATOR_WEIGHTS = {
    "suspicious_sender_domain": 20,
    "weird_subject_line": 10,
    "urgent_language": 15,
    "url_mismatch": 20,
    "shortened_url": 15,
    "attachment_or_fake_file": 15,
    "fake_login_page": 20,
}


@dataclass
class IndicatorAnalysis:
    score: float
    indicators: List[str]
    details: Dict[str, str]


def _to_text(value: object) -> str:
    if value is None:
        return ""

    if isinstance(value, float) and math.isnan(value):
        return ""

    text = str(value)
    if text.strip().lower() == "nan":
        return ""

    return text


def _to_bool(value: object) -> bool:
    if isinstance(value, bool):
        return value
    text = _to_text(value).strip().lower()
    return text in {"1", "true", "yes", "y", "t"}


def extract_sender_domain(sender: object) -> str:
    sender_text = _to_text(sender).strip().lower()
    if "@" in sender_text:
        return sender_text.split("@")[-1]
    return sender_text


def extract_urls_from_text(text: object) -> List[str]:
    return [_clean_url(url) for url in URL_REGEX.findall(_to_text(text))]


def _clean_url(url: str) -> str:
    return url.strip().rstrip(".,;:)")


def domain_from_url(url: str) -> str:
    raw = _clean_url(str(url or "")).strip()
    if not raw:
        return ""

    candidate = raw if "://" in raw else f"http://{raw}"

    try:
        parsed = urlparse(candidate)
    except ValueError:
        sanitized = candidate.replace("[", "").replace("]", "")
        try:
            parsed = urlparse(sanitized)
        except ValueError:
            return ""

    return parsed.netloc.lower().replace("www.", "").split(":")[0].strip()


def normalize_urls(raw_urls: object, body_text: object) -> List[str]:
    urls: List[str] = []
    raw_urls_text = _to_text(raw_urls)

    if raw_urls_text.strip():
        for piece in raw_urls_text.split(";"):
            item = _clean_url(piece)
            if item:
                urls.append(item)

    urls.extend(extract_urls_from_text(body_text))

    deduped: List[str] = []
    seen = set()
    for url in urls:
        if not url:
            continue
        if url in seen:
            continue
        deduped.append(url)
        seen.add(url)
    return deduped


def _has_urgent_language(subject: str, body: str) -> Tuple[bool, str]:
    combined = f"{subject} {body}".lower()
    for term in URGENT_TERMS:
        if term in combined:
            return True, f"Urgent term detected: {term}"
    return False, ""


def _has_weird_subject_line(subject: str) -> Tuple[bool, str]:
    if not subject.strip():
        return False, ""

    exclamation_count = subject.count("!")
    letters = [c for c in subject if c.isalpha()]
    uppercase_ratio = 0.0
    if letters:
        uppercase_ratio = sum(1 for c in letters if c.isupper()) / len(letters)

    suspicious_terms = ["verify", "action required", "password", "urgent", "alert"]
    lower_subject = subject.lower()
    matched_term = next((term for term in suspicious_terms if term in lower_subject), "")

    if exclamation_count >= 3:
        return True, "Subject has repeated exclamation marks"
    if uppercase_ratio > 0.7 and len(subject) >= 10:
        return True, "Subject is mostly uppercase"
    if matched_term and uppercase_ratio > 0.45:
        return True, f"Subject combines urgency with suspicious term: {matched_term}"
    return False, ""


def _is_suspicious_sender_domain(sender_domain: str, subject: str, body: str) -> Tuple[bool, str]:
    if not sender_domain:
        return False, ""

    if sender_domain in KNOWN_SUSPICIOUS_SENDER_DOMAINS:
        return True, "Sender domain in suspicious list"

    if re.search(r"\d", sender_domain) and "-" in sender_domain:
        return True, "Sender domain has typo-squatting pattern"

    risky_tlds = (".ru", ".xyz", ".top", ".cc")
    if sender_domain.endswith(risky_tlds):
        return True, "Sender uses risky top-level domain"

    combined = f"{subject} {body}".lower()
    for brand, expected_domain in TRUSTED_BRAND_DOMAINS.items():
        if brand in combined and expected_domain not in sender_domain:
            return True, f"Brand mention does not match sender domain for {brand}"

    return False, ""


def _has_shortened_url(urls: List[str]) -> Tuple[bool, str]:
    for url in urls:
        domain = domain_from_url(url)
        if domain in SHORTENER_DOMAINS:
            return True, f"Shortened URL domain detected: {domain}"
    return False, ""


def _domain_is_trusted(domain: str) -> bool:
    if not domain:
        return False
    trusted_domains = {
        "contoso.com",
        "company.com",
        "github.com",
        "slack.com",
        "bank.com",
        "microsoft.com",
        "google.com",
        "paypal.com",
        "amazon.com",
        "university.edu",
        "gov.in",
    }
    return any(domain == trusted or domain.endswith(f".{trusted}") for trusted in trusted_domains)


def _has_url_mismatch(subject: str, body: str, urls: List[str]) -> Tuple[bool, str]:
    if not urls:
        return False, ""

    combined = f"{subject} {body}".lower()
    url_domains = [domain_from_url(url) for url in urls]

    for brand, expected_domain in TRUSTED_BRAND_DOMAINS.items():
        if brand in combined and all(expected_domain not in domain for domain in url_domains):
            return True, f"Brand {brand} referenced but links point elsewhere"

    return False, ""


def _has_attachment_or_fake_file(has_attachment: bool, body: str) -> Tuple[bool, str]:
    if has_attachment:
        return True, "Email includes attachment"

    lower_body = body.lower()
    for extension in MALICIOUS_FILE_HINTS:
        if extension in lower_body:
            return True, f"Body references suspicious file type: {extension}"

    return False, ""


def _has_fake_login_page(body: str, urls: List[str]) -> Tuple[bool, str]:
    lower_body = body.lower()
    has_credential_prompt = any(term in lower_body for term in CREDENTIAL_TERMS)

    if not has_credential_prompt:
        return False, ""

    if not urls:
        return True, "Credential prompt present with no transparent destination"

    for url in urls:
        domain = domain_from_url(url)
        if not _domain_is_trusted(domain):
            return True, f"Credential prompt points to non-trusted domain: {domain}"

    return False, ""


def analyze_email(email: Dict[str, object]) -> IndicatorAnalysis:
    sender = _to_text(email.get("sender", ""))
    subject = _to_text(email.get("subject", ""))
    body = _to_text(email.get("body", ""))
    has_attachment = _to_bool(email.get("has_attachment", False))
    urls = normalize_urls(email.get("urls", ""), body)
    sender_domain = extract_sender_domain(sender)

    checks = {
        "suspicious_sender_domain": _is_suspicious_sender_domain(sender_domain, subject, body),
        "weird_subject_line": _has_weird_subject_line(subject),
        "urgent_language": _has_urgent_language(subject, body),
        "url_mismatch": _has_url_mismatch(subject, body, urls),
        "shortened_url": _has_shortened_url(urls),
        "attachment_or_fake_file": _has_attachment_or_fake_file(has_attachment, body),
        "fake_login_page": _has_fake_login_page(body, urls),
    }

    indicators: List[str] = []
    details: Dict[str, str] = {}
    raw_score = 0

    for indicator, (matched, reason) in checks.items():
        if not matched:
            continue
        indicators.append(indicator)
        details[indicator] = reason
        raw_score += INDICATOR_WEIGHTS[indicator]

    return IndicatorAnalysis(
        score=float(min(raw_score, 100)),
        indicators=indicators,
        details=details,
    )
