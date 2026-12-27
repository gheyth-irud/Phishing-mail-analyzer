from conftest import SAMPLES

from analyzer.parser import parse_auth_results, parse_eml


def test_parse_auth_results_all_mechs():
    header = (
        "mx.example.org; spf=fail smtp.mailfrom=x.com; "
        "dkim=none (no signature); dmarc=fail (p=reject) header.from=x.com"
    )
    assert parse_auth_results(header) == {"spf": "fail", "dkim": "none", "dmarc": "fail"}


def test_parse_auth_results_missing_header():
    assert parse_auth_results(None) == {"spf": "none", "dkim": "none", "dmarc": "none"}


def test_parse_phishing_sample():
    parsed = parse_eml(str(SAMPLES / "phishing_sparkasse.eml"))

    assert "gesperrt" in parsed.subject
    assert "sparkasse-sicherheit-login.com" in parsed.sender
    assert parsed.reply_to == "support@mail-verify.xyz"
    assert parsed.return_path == "<bounce@mail-verify.xyz>"
    assert parsed.auth_results == {"spf": "fail", "dkim": "none", "dmarc": "fail"}
    assert "203.0.113.45" in parsed.received_ips
    assert "https://sparkasse-sicherheit-login.com/verify" in parsed.urls

    assert len(parsed.attachments) == 1
    att = parsed.attachments[0]
    assert att["filename"] == "securedata.html"
    assert att["content_type"] == "text/html"
    assert len(att["sha256"]) == 64
    assert att["size"] > 0

    assert any(
        link["href"] == "https://sparkasse-sicherheit-login.com/verify"
        and "sparkasse.de" in link["text"]
        for link in parsed.html_links
    )


def test_parse_legit_sample():
    parsed = parse_eml(str(SAMPLES / "legit_newsletter.eml"))
    assert parsed.auth_results == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    assert parsed.attachments == []
    assert parsed.urls == ["https://example.org/blog", "https://example.org/unsubscribe"]
