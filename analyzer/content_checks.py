"""Content checks: urgency keywords (English + German), credential requests."""

from __future__ import annotations

import re

URGENCY_KEYWORDS = [
    # English
    "urgent",
    "immediately",
    "act now",
    "final notice",
    "account suspended",
    "account blocked",
    "account locked",
    "account will be closed",
    "within 24 hours",
    "within 48 hours",
    "verify your account",
    "confirm your identity",
    "unauthorized login",
    "suspicious activity",
    "security alert",
    "last warning",
    "expires today",
    "update your payment",
    "failure to comply",
    # German
    "dringend",
    "sofort",
    "gesperrt",
    "konto gesperrt",
    "konto wurde gesperrt",
    "innerhalb von 24 stunden",
    "innerhalb von 48 stunden",
    "letzte mahnung",
    "letzte warnung",
    "warnung",
    "verdächtige aktivität",
    "unbefugter zugriff",
    "sicherheitsalert",
    "sicherheitshinweis",
    "deaktiviert",
    "eingeschränkt",
    "läuft heute ab",
]

CREDENTIAL_KEYWORDS = [
    # English
    "password",
    "credentials",
    "login",
    "log in",
    "sign in",
    "verify your account",
    "confirm your account",
    "update your details",
    "payment information",
    "credit card",
    "pin",
    # German
    "passwort",
    "zugangsdaten",
    "anmelden",
    "einloggen",
    "bestätigen sie ihr konto",
    "konto bestätigen",
    "kontodaten",
    "kreditkarte",
]


def find_hits(text: str, keywords: list[str]) -> list[str]:
    """Return keywords that occur as whole words in the text (case-insensitive)."""
    body = (text or "").lower()
    hits: list[str] = []
    for keyword in keywords:
        pattern = rf"(?<!\w){re.escape(keyword.lower())}(?!\w)"
        if re.search(pattern, body) and keyword not in hits:
            hits.append(keyword)
    return hits


def summarize_content(parsed) -> dict:
    return {
        "urgency_hits": find_hits(parsed.body_text, URGENCY_KEYWORDS),
        "credential_hits": find_hits(parsed.body_text, CREDENTIAL_KEYWORDS),
    }


def check_content(parsed) -> list[dict]:
    findings: list[dict] = []
    summary = summarize_content(parsed)

    urgency = summary["urgency_hits"]
    if len(urgency) >= 2:
        findings.append(
            {
                "area": "Content",
                "title": "Urgency language",
                "detail": "Urgency keywords: " + ", ".join(f'"{k}"' for k in urgency),
                "points": 10,
            }
        )

    creds = summary["credential_hits"]
    if creds:
        findings.append(
            {
                "area": "Content",
                "title": "Credential request",
                "detail": "Credential-related words: " + ", ".join(f'"{k}"' for k in creds),
                "points": 10,
            }
        )

    return findings
