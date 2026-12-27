"""URL checks: domain extraction, href/text mismatch, lookalike domains."""

from __future__ import annotations

import re
from urllib.parse import urlparse

import tldextract

from .parser import URL_REGEX

# Use the bundled public suffix list so the tool works offline.
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

# brand -> registered domains that belong to the brand
BRANDS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypal.de"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "office365.com"},
    "sparkasse": {"sparkasse.de"},
    "amazon": {"amazon.de", "amazon.com"},
    "apple": {"apple.com", "icloud.com"},
    "google": {"google.com", "googlemail.com"},
    "netflix": {"netflix.com"},
    "dhl": {"dhl.de", "dhl.com"},
    "vodafone": {"vodafone.de"},
    "telekom": {"telekom.de", "t-online.de"},
    "volksbank": {"volksbank.de"},
    "comdirect": {"comdirect.de"},
    "ing": {"ing.de"},
    "deutsche bank": {"deutsche-bank.de"},
    "dropbox": {"dropbox.com"},
    "linkedin": {"linkedin.com"},
    "steam": {"steampowered.com"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "facebook": {"facebook.com"},
    "instagram": {"instagram.com"},
}

DOMAIN_TEXT_RE = re.compile(
    r"(?:https?://)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s\"'<>]*)?", re.IGNORECASE
)
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def hostname_of(url_or_host: str) -> str:
    value = (url_or_host or "").strip().strip("<>")
    if not value:
        return ""
    if "://" not in value:
        value = "http://" + value
    try:
        return (urlparse(value).hostname or "").lower()
    except ValueError:
        return ""


def registered_domain(url_or_host: str) -> str:
    """Return the registrable domain (e.g. paypa1.com) of a URL or host."""
    host = hostname_of(url_or_host)
    if not host or _IPV4_RE.match(host):
        return host
    ext = _EXTRACTOR(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return host


def extract_urls(text: str) -> list[str]:
    return sorted({u.rstrip(".,;:!?)]}") for u in URL_REGEX.findall(text or "")})


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def brand_lookalikes(domain: str) -> list[dict]:
    """Return brands that the domain imitates (e.g. paypa1.com -> paypal)."""
    reg = registered_domain(domain)
    if not reg or _IPV4_RE.match(reg):
        return []
    sld = reg.split(".")[0]
    sld_key = sld.replace("-", "")
    hits: list[dict] = []
    for brand, allowed in BRANDS.items():
        if reg in allowed:
            continue
        target = brand.replace(" ", "")
        is_hit = False
        if len(target) >= 4:
            if target in sld_key:
                is_hit = True
            elif abs(len(sld_key) - len(target)) <= 1 and _levenshtein(sld_key, target) <= 1:
                is_hit = True
        if is_hit:
            hits.append({"brand": brand, "domain": reg, "legit_domains": sorted(allowed)})
    return hits


def find_href_mismatches(links: list[dict]) -> list[dict]:
    """Find links where the visible text domain differs from the href domain."""
    mismatches: list[dict] = []
    for link in links or []:
        href = (link.get("href") or "").strip()
        text = (link.get("text") or "").strip()
        if not href.lower().startswith(("http://", "https://")):
            continue
        match = DOMAIN_TEXT_RE.search(text)
        if not match:
            continue
        text_domain = registered_domain(match.group(0))
        href_domain = registered_domain(href)
        if text_domain and href_domain and text_domain != href_domain:
            mismatches.append(
                {
                    "text": text,
                    "href": href,
                    "text_domain": text_domain,
                    "href_domain": href_domain,
                }
            )
    return mismatches


def check_urls(parsed, sender_domain: str = "") -> list[dict]:
    """Return URL findings: mismatched link text, lookalike domains."""
    findings: list[dict] = []

    for mismatch in find_href_mismatches(parsed.html_links)[:3]:
        findings.append(
            {
                "area": "URLs",
                "title": "Link text does not match link target",
                "detail": (
                    f'Text shows "{mismatch["text_domain"]}" but the link goes to '
                    f'{mismatch["href_domain"]} ({mismatch["href"]})'
                ),
                "points": 15,
            }
        )

    domains: list[str] = []
    if sender_domain:
        domains.append(sender_domain)
    for url in parsed.urls:
        reg = registered_domain(url)
        if reg and reg not in domains:
            domains.append(reg)

    seen: set[str] = set()
    for domain in domains:
        for hit in brand_lookalikes(domain):
            key = hit["domain"]
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                {
                    "area": "Domain",
                    "title": "Lookalike domain",
                    "detail": (
                        f'{hit["domain"]} imitates brand "{hit["brand"]}" '
                        f'(legit: {", ".join(hit["legit_domains"])})'
                    ),
                    "points": 15,
                }
            )
            if len(seen) >= 3:
                return findings
    return findings
