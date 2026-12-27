import json

from analyzer.enrichment import Enricher
from analyzer.parser import parse_eml
from analyzer.report import render_console, render_html, to_json
from analyzer.scoring import analyze, enrichment_findings, verdict_for
from conftest import SAMPLES


def _analyze(name):
    return analyze(parse_eml(str(SAMPLES / name)), filename=name)


def test_phishing_sparkasse_is_malicious():
    result = _analyze("phishing_sparkasse.eml")
    assert result["score"] >= 60
    assert result["verdict"]["level"] == "malicious"
    assert result["verdict"]["label"] == "Malicious"


def test_phishing_paypal_is_malicious():
    result = _analyze("phishing_paypal.eml")
    assert result["score"] >= 60
    assert result["verdict"]["level"] == "malicious"


def test_suspicious_sample():
    result = _analyze("suspicious_dhl.eml")
    assert 30 <= result["score"] <= 59
    assert result["verdict"]["level"] == "suspicious"


def test_legit_sample_is_benign():
    result = _analyze("legit_newsletter.eml")
    assert result["score"] == 0
    assert result["verdict"]["level"] == "benign"


def test_verdict_thresholds():
    assert verdict_for(0)["level"] == "benign"
    assert verdict_for(29)["level"] == "benign"
    assert verdict_for(30)["level"] == "suspicious"
    assert verdict_for(59)["level"] == "suspicious"
    assert verdict_for(60)["level"] == "malicious"


def test_enrichment_findings():
    enrichment = {
        "urls": {"https://paypa1.com/x": {"virustotal": {"malicious": 9, "total": 94}, "urlscan": None}},
        "attachments": {"ab" * 32: {"virustotal": {"malicious": 0, "total": 70}}},
        "ips": {"203.0.113.45": {"abuseipdb": {"abuse_score": 87}}},
        "domains": {"paypa1.com": {"whois": {"age_days": 6, "created": "2026-12-10"}}},
    }
    points = {f["title"]: f["points"] for f in enrichment_findings(enrichment)}
    assert points["Malicious URL (VirusTotal)"] == 40
    assert points["Malicious origin IP (AbuseIPDB)"] == 25
    assert points["Newly registered domain"] == 20
    assert "Malicious attachment hash (VirusTotal)" not in points
    assert enrichment_findings(None) == []


def test_report_renderers():
    result = _analyze("phishing_sparkasse.eml")

    console = render_console(result)
    assert "RISK SCORE:" in console
    assert "MALICIOUS" in console
    assert "SPF: fail (+20)" in console

    html = render_html(result)
    assert "<html" in html
    assert "Phishing Analysis Report" in html
    assert "Sparkasse" in html

    data = json.loads(to_json(result))
    assert data["verdict"]["level"] == "malicious"


def test_enricher_without_keys_is_disabled(monkeypatch):
    for key in ("VT_API_KEY", "VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "URLSCAN_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    enricher = Enricher({"enrich_domains_whois": False}, cache_path="/tmp/phishing-test-cache.json")
    assert enricher.enabled is False
    assert enricher.lookup_url_vt("https://example.org") is None
    assert enricher.lookup_ip("203.0.113.45") is None
    assert enricher.lookup_urlscan("example.org") is None
