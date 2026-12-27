from analyzer.parser import parse_eml
from analyzer.url_checks import (
    brand_lookalikes,
    find_href_mismatches,
    registered_domain,
)
from conftest import SAMPLES


def test_registered_domain():
    assert registered_domain("https://login.paypa1.com/verify?x=1") == "paypa1.com"
    assert registered_domain("noreply@sparkasse-sicherheit-login.com") == "sparkasse-sicherheit-login.com"
    assert registered_domain("203.0.113.45") == "203.0.113.45"


def test_brand_lookalikes_hit_and_no_false_positive():
    hits = brand_lookalikes("paypa1.com")
    assert [h["brand"] for h in hits] == ["paypal"]

    assert [h["brand"] for h in brand_lookalikes("micros0ft.com")] == ["microsoft"]
    assert [h["brand"] for h in brand_lookalikes("sparkasse-sicherheit-login.com")] == ["sparkasse"]
    assert [h["brand"] for h in brand_lookalikes("paypal.xyz")] == ["paypal"]

    assert brand_lookalikes("paypal.com") == []
    assert brand_lookalikes("example.org") == []


def test_find_href_mismatches():
    links = [
        {"href": "https://sparkasse-sicherheit-login.com/verify", "text": "https://www.sparkasse.de"},
        {"href": "https://example.org/blog", "text": "example.org/blog"},
        {"href": "mailto:x@example.org", "text": "x@example.org"},
    ]
    mismatches = find_href_mismatches(links)
    assert len(mismatches) == 1
    assert mismatches[0]["text_domain"] == "sparkasse.de"
    assert mismatches[0]["href_domain"] == "sparkasse-sicherheit-login.com"


def test_phishing_sample_has_mismatch():
    parsed = parse_eml(str(SAMPLES / "phishing_paypal.eml"))
    mismatches = find_href_mismatches(parsed.html_links)
    assert any(m["text_domain"] == "paypal.com" and m["href_domain"] == "paypa1.com" for m in mismatches)
