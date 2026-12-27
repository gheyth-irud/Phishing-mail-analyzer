"""Weighted risk scoring and verdict."""

from __future__ import annotations

from datetime import datetime, timezone

from . import attachment_checks, content_checks, header_checks, url_checks

VERDICTS = [
    {
        "max": 29,
        "level": "benign",
        "icon": "✅",
        "label": "Likely benign",
        "action": "Close the ticket.",
    },
    {
        "max": 59,
        "level": "suspicious",
        "icon": "⚠️",
        "label": "Suspicious",
        "action": "Send the email for manual review.",
    },
    {
        "max": 10**9,
        "level": "malicious",
        "icon": "🚨",
        "label": "Malicious",
        "action": "Block sender/domain, search for other recipients, reset credentials if a user clicked.",
    },
]


def _finding(area: str, title: str, detail: str, points: int) -> dict:
    return {"area": area, "title": title, "detail": detail, "points": points}


def verdict_for(score: int) -> dict:
    for verdict in VERDICTS:
        if score <= verdict["max"]:
            return verdict
    return VERDICTS[-1]


def score_findings(findings: list[dict]) -> int:
    return max(0, sum(int(f.get("points", 0)) for f in findings))


def enrichment_findings(enrichment: dict | None) -> list[dict]:
    """Turn online lookup results into scored findings."""
    findings: list[dict] = []
    if not enrichment:
        return findings

    for url, data in (enrichment.get("urls") or {}).items():
        data = data or {}
        vt = data.get("virustotal")
        if vt:
            malicious = int(vt.get("malicious", 0))
            if malicious >= 2:
                findings.append(
                    _finding(
                        "URLs",
                        "Malicious URL (VirusTotal)",
                        f"{url} — {malicious}/{vt.get('total')} engines flag it",
                        40,
                    )
                )
            elif malicious == 1:
                findings.append(
                    _finding(
                        "URLs",
                        "Suspicious URL (VirusTotal)",
                        f"{url} — 1/{vt.get('total')} engine flags it",
                        10,
                    )
                )
        urlscan = data.get("urlscan")
        if urlscan and int(urlscan.get("malicious", 0)) > 0:
            findings.append(
                _finding(
                    "URLs",
                    "Malicious URL (URLScan.io)",
                    f"{url} — URLScan.io reports malicious scans",
                    15,
                )
            )

    for sha, data in (enrichment.get("attachments") or {}).items():
        vt = (data or {}).get("virustotal")
        if vt:
            malicious = int(vt.get("malicious", 0))
            if malicious >= 2:
                findings.append(
                    _finding(
                        "Attachment",
                        "Malicious attachment hash (VirusTotal)",
                        f"SHA-256 {sha[:16]}… — {malicious}/{vt.get('total')} engines flag it",
                        40,
                    )
                )
            elif malicious == 1:
                findings.append(
                    _finding(
                        "Attachment",
                        "Suspicious attachment hash (VirusTotal)",
                        f"SHA-256 {sha[:16]}… — 1/{vt.get('total')} engine flags it",
                        15,
                    )
                )

    for ip, data in (enrichment.get("ips") or {}).items():
        abuse = (data or {}).get("abuseipdb")
        if abuse:
            abuse_score = int(abuse.get("abuse_score", 0))
            if abuse_score >= 75:
                findings.append(
                    _finding(
                        "Routing",
                        "Malicious origin IP (AbuseIPDB)",
                        f"{ip} — abuse confidence {abuse_score}%",
                        25,
                    )
                )
            elif abuse_score >= 25:
                findings.append(
                    _finding(
                        "Routing",
                        "Suspicious origin IP (AbuseIPDB)",
                        f"{ip} — abuse confidence {abuse_score}%",
                        10,
                    )
                )

    for domain, data in (enrichment.get("domains") or {}).items():
        whois = (data or {}).get("whois")
        if whois and whois.get("age_days") is not None:
            age = int(whois["age_days"])
            if age < 30:
                findings.append(
                    _finding(
                        "Domain",
                        "Newly registered domain",
                        f"{domain} — registered {age} day(s) ago ({whois.get('created')})",
                        20,
                    )
                )

    return findings


def analyze(parsed, enrichment: dict | None = None, filename: str = "") -> dict:
    """Run all checks on a ParsedEmail and return the full analysis result."""
    sender = header_checks.sender_info(parsed)

    findings: list[dict] = []
    findings += header_checks.check_headers(parsed)
    findings += url_checks.check_urls(parsed, sender_domain=sender["domain"])
    findings += attachment_checks.check_attachments(parsed)
    findings += content_checks.check_content(parsed)
    findings += enrichment_findings(enrichment)

    score = score_findings(findings)
    verdict = verdict_for(score)

    return {
        "file": filename,
        "analyzed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "subject": parsed.subject,
        "from": parsed.sender,
        "reply_to": parsed.reply_to,
        "return_path": parsed.return_path,
        "sender": sender,
        "auth": parsed.auth_results,
        "received_ips": parsed.received_ips,
        "urls": parsed.urls,
        "html_links": parsed.html_links,
        "attachments": parsed.attachments,
        "content": content_checks.summarize_content(parsed),
        "enrichment": enrichment or None,
        "findings": findings,
        "score": score,
        "verdict": verdict,
    }
