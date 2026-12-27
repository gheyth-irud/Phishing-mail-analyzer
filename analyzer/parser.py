"""Parse .eml files into a ParsedEmail object.

Attachments are hashed (SHA-256), never opened or executed.
"""

from __future__ import annotations

import email
import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from html.parser import HTMLParser

URL_REGEX = re.compile(r"https?://[^\s\"'<>()]+", re.IGNORECASE)

HEADER_KEYS = (
    "From",
    "Reply-To",
    "Return-Path",
    "Subject",
    "Date",
    "Message-ID",
    "Authentication-Results",
    "Received-SPF",
    "X-Mailer",
)


@dataclass
class ParsedEmail:
    sender: str
    reply_to: str | None
    return_path: str | None
    subject: str
    auth_results: dict
    received_ips: list[str]
    urls: list[str] = field(default_factory=list)
    html_links: list[dict] = field(default_factory=list)
    attachments: list[dict] = field(default_factory=list)
    body_text: str = ""
    html_body: str = ""
    headers: dict = field(default_factory=dict)


class _LinkExtractor(HTMLParser):
    """Collect <a href="...">text</a> pairs from HTML."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[dict] = []
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            href = dict(attrs).get("href")
            if href:
                self._href = href.strip()
                self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._href is not None:
            text = " ".join("".join(self._text).split())
            self.links.append({"href": self._href, "text": text})
            self._href = None
            self._text = []


def extract_html_links(html: str) -> list[dict]:
    parser = _LinkExtractor()
    try:
        parser.feed(html or "")
    except Exception:
        pass
    return parser.links


def _clean_url(url: str) -> str:
    return url.rstrip(".,;:!?)]}")


def parse_auth_results(header: str | None) -> dict:
    """Extract spf/dkim/dmarc results from Authentication-Results."""
    results = {"spf": "none", "dkim": "none", "dmarc": "none"}
    if not header:
        return results
    for mech in results:
        match = re.search(rf"\b{mech}\s*=\s*(\w+)", header, re.IGNORECASE)
        if match:
            results[mech] = match.group(1).lower()
    return results


def extract_received_ips(msg) -> list[str]:
    ips: list[str] = []
    for hop in msg.get_all("Received", []):
        for ip in re.findall(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]", str(hop)):
            if ip not in ips:
                ips.append(ip)
    return ips


def parse_message(msg) -> ParsedEmail:
    """Build a ParsedEmail from an email.message.Message."""
    body_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[dict] = []

    for part in msg.walk():
        if part.is_multipart():
            continue
        disposition = part.get_content_disposition()
        filename = part.get_filename()
        content_type = part.get_content_type()

        if disposition == "attachment" or (
            filename and content_type not in ("text/plain", "text/html")
        ):
            payload = part.get_payload(decode=True) or b""
            attachments.append(
                {
                    "filename": filename,
                    "content_type": content_type,
                    "sha256": hashlib.sha256(payload).hexdigest(),  # hash only, never execute
                    "size": len(payload),
                }
            )
        elif content_type in ("text/plain", "text/html"):
            try:
                content = part.get_content()
            except Exception:
                payload = part.get_payload(decode=True) or b""
                content = payload.decode("utf-8", errors="replace")
            if not isinstance(content, str):
                content = str(content or "")
            if content_type == "text/plain":
                body_parts.append(content)
            else:
                html_parts.append(content)

    text_body = "\n".join(body_parts)
    html_body = "\n".join(html_parts)
    body = "\n".join(p for p in (text_body, html_body) if p)

    html_links = extract_html_links(html_body)
    urls = {_clean_url(url) for url in URL_REGEX.findall(body)}
    for link in html_links:
        if link["href"].lower().startswith(("http://", "https://")):
            urls.add(_clean_url(link["href"]))

    auth_header = msg.get_all("Authentication-Results", [])
    auth_joined = "; ".join(str(h) for h in auth_header) if auth_header else None

    headers = {}
    for key in HEADER_KEYS:
        value = msg.get(key)
        if value is not None:
            headers[key] = str(value)

    return ParsedEmail(
        sender=msg.get("From", ""),
        reply_to=msg.get("Reply-To"),
        return_path=msg.get("Return-Path"),
        subject=msg.get("Subject", ""),
        auth_results=parse_auth_results(auth_joined),
        received_ips=extract_received_ips(msg),
        urls=sorted(urls),
        html_links=html_links,
        attachments=attachments,
        body_text=body,
        html_body=html_body,
        headers=headers,
    )


def parse_eml(path: str) -> ParsedEmail:
    with open(path, "rb") as f:
        msg = email.message_from_binary_file(f, policy=policy.default)
    return parse_message(msg)
