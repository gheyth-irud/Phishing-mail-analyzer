"""Reporting: console text, JSON, HTML (Jinja2) and PDF (WeasyPrint)."""

from __future__ import annotations

import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TEMPLATE_DIR = PROJECT_ROOT / "templates"


def render_console(result: dict) -> str:
    lines: list[str] = []
    v = result["verdict"]
    lines.append("=== Phishing Analysis Report ===")
    if result.get("file"):
        lines.append(f"File       : {result['file']}")
    lines.append(f"Subject    : {result.get('subject') or '(no subject)'}")
    lines.append(f"From       : {result.get('from') or '(unknown)'}")
    lines.append(f"Reply-To   : {result.get('reply_to') or '-'}")
    lines.append(f"Return-Path: {result.get('return_path') or '-'}")
    lines.append("")

    # Authentication summary with points from findings
    auth_points: dict[str, int] = {}
    for f in result["findings"]:
        if f["area"] == "Authentication":
            auth_points[f["title"]] = f["points"]
    parts = []
    for label, key in (("SPF", "spf"), ("DKIM", "dkim"), ("DMARC", "dmarc")):
        value = result["auth"].get(key, "none")
        pts = auth_points.get(f"{label} {value}")
        pts_txt = f" (+{pts})" if pts else ""
        parts.append(f"{label}: {value}{pts_txt}")
    lines.append("[Authentication]  " + "  ".join(parts))

    ips = result.get("received_ips") or []
    lines.append(f"[Origin IP]       {', '.join(ips) if ips else 'none found'}")

    enrichment = result.get("enrichment") or {}
    domains = enrichment.get("domains") or {}
    domain_lines = []
    for domain, data in domains.items():
        whois = (data or {}).get("whois")
        if whois and whois.get("age_days") is not None:
            domain_lines.append(f"{domain} (registered {whois['age_days']} day(s) ago)")
    if domain_lines:
        lines.append("[Domain]          " + "; ".join(domain_lines))

    urls = result.get("urls") or []
    lines.append(f"[URLs]            {len(urls)} found")
    for url, data in (enrichment.get("urls") or {}).items():
        vt = (data or {}).get("virustotal")
        us = (data or {}).get("urlscan")
        extra = []
        if vt:
            extra.append(f"VirusTotal: {vt['malicious']}/{vt['total']} malicious")
        if us:
            extra.append(f"URLScan: {us['malicious']} malicious of {us['results']}")
        if extra:
            lines.append(f"                  {url} -> {', '.join(extra)}")

    atts = result.get("attachments") or []
    if atts:
        lines.append("[Attachments]")
        for att in atts:
            lines.append(f"                  {att.get('filename')} ({att.get('content_type')}, {att.get('size')} bytes, sha256 {att.get('sha256')[:16]}…)")
    else:
        lines.append("[Attachments]     none")

    content = result.get("content") or {}
    urgency = content.get("urgency_hits") or []
    creds = content.get("credential_hits") or []
    content_bits = []
    if urgency:
        content_bits.append("urgency keywords: " + ", ".join(f'"{k}"' for k in urgency))
    if creds:
        content_bits.append("credential words: " + ", ".join(f'"{k}"' for k in creds))
    lines.append("[Content]         " + ("; ".join(content_bits) if content_bits else "no keywords found"))
    lines.append("")

    lines.append("Findings:")
    if result["findings"]:
        for f in result["findings"]:
            lines.append(f"  +{f['points']:<3} [{f['area']}] {f['title']}: {f['detail']}")
    else:
        lines.append("  none")
    lines.append("")
    lines.append(f"RISK SCORE: {result['score']} -> {v['icon']} {v['label'].upper()}")
    lines.append(f"Recommended: {v['action']}")
    return "\n".join(lines)


def to_json(result: dict) -> str:
    return json.dumps(result, indent=2, ensure_ascii=False)


def render_html(result: dict) -> str:
    from jinja2 import Environment, FileSystemLoader, select_autoescape

    env = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    template = env.get_template("report.html")
    return template.render(r=result)


def render_pdf(html: str, out_path: str | Path) -> bool:
    """Write a PDF with WeasyPrint. Returns False when WeasyPrint is missing."""
    try:
        from weasyprint import HTML
    except Exception:
        print("PDF skipped: WeasyPrint is not installed. Run: pip install weasyprint")
        return False
    try:
        HTML(string=html, base_url=str(PROJECT_ROOT)).write_pdf(str(out_path))
        return True
    except Exception as exc:
        print(f"PDF skipped: {exc}")
        return False
