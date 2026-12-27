"""Online enrichment: VirusTotal, AbuseIPDB, URLScan.io, WHOIS.

Every lookup is optional. Without an API key the lookup is skipped.
Results are cached on disk (.cache/enrichment_cache.json) to respect
the free-tier rate limits.
"""

from __future__ import annotations

import base64
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

from .url_checks import registered_domain

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CACHE = PROJECT_ROOT / ".cache" / "enrichment_cache.json"

DEFAULT_CONFIG = {
    "virustotal_api_key": "",
    "abuseipdb_api_key": "",
    "urlscan_api_key": "",
    "cache_ttl_hours": 24,
    "timeout_seconds": 10,
    "enrich_domains_whois": True,
    "max_urls": 10,
    "max_ips": 5,
    "max_domains": 6,
}

ENV_MAP = {
    "VT_API_KEY": "virustotal_api_key",
    "VIRUSTOTAL_API_KEY": "virustotal_api_key",
    "ABUSEIPDB_API_KEY": "abuseipdb_api_key",
    "URLSCAN_API_KEY": "urlscan_api_key",
}


def load_config(path: str | None = None) -> dict:
    """Load config from config.yaml (optional) and environment variables."""
    try:
        from dotenv import load_dotenv

        load_dotenv()
    except ImportError:
        pass

    cfg = dict(DEFAULT_CONFIG)
    cfg_path = Path(path) if path else PROJECT_ROOT / "config.yaml"
    if cfg_path.is_file():
        try:
            import yaml

            data = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
            for key in cfg:
                if key in data:
                    cfg[key] = data[key]
        except Exception:
            pass

    for env_key, cfg_key in ENV_MAP.items():
        value = os.environ.get(env_key)
        if value:
            cfg[cfg_key] = value
    return cfg


def _parse_whois_date(value) -> datetime | None:
    if isinstance(value, list):
        value = value[0] if value else None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str):
        for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                return datetime.strptime(value[:19], fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return None


class Enricher:
    def __init__(self, config: dict | None = None, cache_path: str | Path | None = None):
        cfg = dict(DEFAULT_CONFIG)
        cfg.update(config or {})
        self.config = cfg
        self.vt_key = (cfg.get("virustotal_api_key") or "").strip()
        self.abuse_key = (cfg.get("abuseipdb_api_key") or "").strip()
        self.urlscan_key = (cfg.get("urlscan_api_key") or "").strip()
        self.timeout = int(cfg.get("timeout_seconds") or 10)
        self.ttl = float(cfg.get("cache_ttl_hours") or 24) * 3600
        self.use_whois = bool(cfg.get("enrich_domains_whois", True))
        self.cache_path = Path(cache_path) if cache_path else DEFAULT_CACHE
        self._cache = self._load_cache()
        self._cache_dirty = False

    @property
    def enabled(self) -> bool:
        return bool(self.vt_key or self.abuse_key or self.urlscan_key or self.use_whois)

    # ---------- cache ----------
    def _load_cache(self) -> dict:
        try:
            if self.cache_path.is_file():
                data = json.loads(self.cache_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
        except Exception:
            pass
        return {}

    def save_cache(self) -> None:
        if not self._cache_dirty:
            return
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(json.dumps(self._cache, indent=2), encoding="utf-8")
            self._cache_dirty = False
        except Exception:
            pass

    def _cached(self, key: str, func):
        entry = self._cache.get(key)
        now = time.time()
        if isinstance(entry, dict) and now - entry.get("ts", 0) < self.ttl:
            return entry.get("value")
        value = func()
        if value is not None:
            self._cache[key] = {"ts": now, "value": value}
            self._cache_dirty = True
        return value

    # ---------- HTTP ----------
    def _request_json(self, method: str, url: str, *, headers=None, params=None, data=None):
        try:
            import requests

            resp = requests.request(
                method, url, headers=headers, params=params, data=data, timeout=self.timeout
            )
            if resp.status_code == 200:
                return resp.json()
            if resp.status_code == 404:
                return None
            return None
        except Exception:
            return None

    # ---------- VirusTotal ----------
    def _vt_get(self, path: str):
        if not self.vt_key:
            return None
        payload = self._request_json(
            "GET", f"https://www.virustotal.com/api/v3{path}", headers={"x-apikey": self.vt_key}
        )
        if not payload:
            return None
        attrs = (payload.get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        if not stats:
            return None
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        total = sum(int(stats.get(k, 0)) for k in ("malicious", "suspicious", "harmless", "undetected"))
        return {
            "malicious": malicious,
            "suspicious": suspicious,
            "total": total,
            "type": attrs.get("type_description") or attrs.get("type"),
        }

    def lookup_url_vt(self, url: str):
        if not self.vt_key:
            return None
        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
        return self._cached(f"vt_url:{url_id}", lambda: self._vt_get(f"/urls/{url_id}"))

    def lookup_hash_vt(self, sha256: str):
        if not self.vt_key:
            return None
        return self._cached(f"vt_file:{sha256}", lambda: self._vt_get(f"/files/{sha256}"))

    # ---------- AbuseIPDB ----------
    def lookup_ip(self, ip: str):
        if not self.abuse_key:
            return None

        def fetch():
            payload = self._request_json(
                "GET",
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": self.abuse_key, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90},
            )
            data = (payload or {}).get("data")
            if not data:
                return None
            return {
                "abuse_score": int(data.get("abuseConfidenceScore", 0)),
                "country": data.get("countryCode"),
                "total_reports": int(data.get("totalReports", 0)),
                "is_whitelisted": bool(data.get("isWhitelisted")),
            }

        return self._cached(f"abuseipdb:{ip}", fetch)

    # ---------- URLScan.io ----------
    def lookup_urlscan(self, domain: str):
        if not self.urlscan_key or not domain:
            return None

        def fetch():
            payload = self._request_json(
                "GET",
                "https://urlscan.io/api/v1/search/",
                headers={"API-Key": self.urlscan_key},
                params={"q": f"domain:{domain}", "size": 100},
            )
            if not payload:
                return None
            results = payload.get("results") or []
            malicious = 0
            for item in results:
                verdict = (item.get("verdicts") or {}).get("overall") or {}
                if verdict.get("malicious"):
                    malicious += 1
            return {"results": int(payload.get("total", len(results))), "malicious": malicious}

        return self._cached(f"urlscan:{domain}", fetch)

    # ---------- WHOIS ----------
    def lookup_domain_age(self, domain: str):
        if not self.use_whois or not domain:
            return None

        def fetch():
            try:
                import whois

                record = whois.whois(domain)
            except Exception:
                return None
            created = _parse_whois_date(getattr(record, "creation_date", None))
            if not created:
                return None
            age_days = (datetime.now(timezone.utc) - created).days
            return {
                "created": created.strftime("%Y-%m-%d"),
                "age_days": age_days,
                "registrar": getattr(record, "registrar", None),
            }

        return self._cached(f"whois:{domain}", fetch)

    # ---------- combined ----------
    def enrich(self, parsed, sender_domain: str = "") -> dict:
        cfg = self.config
        result: dict = {
            "enabled": self.enabled,
            "urls": {},
            "attachments": {},
            "ips": {},
            "domains": {},
            "errors": [],
        }

        domains: list[str] = []
        if sender_domain:
            domains.append(sender_domain)

        for url in parsed.urls[: int(cfg.get("max_urls", 10))]:
            domain = registered_domain(url)
            result["urls"][url] = {
                "virustotal": self.lookup_url_vt(url),
                "urlscan": self.lookup_urlscan(domain),
            }
            if domain and domain not in domains:
                domains.append(domain)

        for att in parsed.attachments:
            result["attachments"][att["sha256"]] = {
                "virustotal": self.lookup_hash_vt(att["sha256"]),
            }

        for ip in parsed.received_ips[: int(cfg.get("max_ips", 5))]:
            result["ips"][ip] = {"abuseipdb": self.lookup_ip(ip)}

        for domain in domains[: int(cfg.get("max_domains", 6))]:
            result["domains"][domain] = {"whois": self.lookup_domain_age(domain)}

        self.save_cache()
        return result
