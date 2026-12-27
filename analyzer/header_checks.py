"""Sender, authentication and routing checks."""

from __future__ import annotations

import re
from email.utils import parseaddr

from .url_checks import BRANDS, brand_lookalikes, registered_domain


def _finding(area: str, title: str, detail: str, points: int) -> dict:
    return {"area": area, "title": title, "detail": detail, "points": points}


def sender_info(parsed) -> dict:
    """Split the From header into display name, address and domain."""
    name, address = parseaddr(parsed.sender or "")
    return {
        "display_name": name,
        "address": address,
        "domain": registered_domain(address),
    }


def check_headers(parsed) -> list[dict]:
    findings: list[dict] = []
    sender = sender_info(parsed)
    from_domain = sender["domain"]
    auth = parsed.auth_results or {}

    # --- Authentication: SPF / DKIM / DMARC ---
    spf = auth.get("spf", "none")
    if spf == "fail":
        findings.append(
            _finding("Authentication", "SPF fail", "Sending IP is not authorised for the From domain.", 20)
        )
    elif spf == "softfail":
        findings.append(
            _finding("Authentication", "SPF softfail", "Sending IP is probably not authorised for the From domain.", 10)
        )

    dkim = auth.get("dkim", "none")
    if dkim == "fail":
        findings.append(_finding("Authentication", "DKIM fail", "The DKIM signature is not valid.", 15))
    elif dkim == "none":
        findings.append(_finding("Authentication", "DKIM none", "No valid DKIM signature found.", 15))

    dmarc = auth.get("dmarc", "none")
    if dmarc == "fail":
        findings.append(_finding("Authentication", "DMARC fail", "The email fails the DMARC policy of the From domain.", 20))

    # --- Reply-To / Return-Path mismatch ---
    reply_to_addr = parseaddr(parsed.reply_to or "")[1]
    reply_to_domain = registered_domain(reply_to_addr)
    if reply_to_domain and from_domain and reply_to_domain != from_domain:
        findings.append(
            _finding(
                "Header",
                "Reply-To domain mismatch",
                f"From domain {from_domain} != Reply-To domain {reply_to_domain}",
                15,
            )
        )

    return_path_addr = parseaddr(parsed.return_path or "")[1]
    return_path_domain = registered_domain(return_path_addr)
    if return_path_domain and from_domain and return_path_domain != from_domain:
        findings.append(
            _finding(
                "Header",
                "Return-Path domain mismatch",
                f"From domain {from_domain} != Return-Path domain {return_path_domain}",
                10,
            )
        )

    # --- Display name spoofing ---
    display = (sender["display_name"] or "").lower()
    if display:
        for brand, allowed in BRANDS.items():
            if re.search(rf"(?<!\w){re.escape(brand)}(?!\w)", display) and from_domain not in allowed:
                findings.append(
                    _finding(
                        "Sender",
                        "Display name brand spoofing",
                        f'Display name "{sender["display_name"]}" names brand "{brand}", '
                        f"but the domain is {from_domain or 'unknown'} "
                        f'(legit: {", ".join(sorted(allowed))})',
                        20,
                    )
                )
                break

    # --- Lookalike sender domain ---
    if from_domain:
        for hit in brand_lookalikes(from_domain):
            if any(
                f["title"] == "Lookalike domain" and hit["domain"] in f["detail"]
                for f in findings
            ):
                continue
            findings.append(
                _finding(
                    "Domain",
                    "Lookalike domain",
                    f'{hit["domain"]} imitates brand "{hit["brand"]}" '
                    f'(legit: {", ".join(hit["legit_domains"])})',
                    15,
                )
            )
            break

    return findings
