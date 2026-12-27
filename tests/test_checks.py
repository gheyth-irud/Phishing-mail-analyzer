from analyzer.attachment_checks import check_attachments
from analyzer.content_checks import check_content, find_hits
from analyzer.header_checks import check_headers, sender_info
from analyzer.parser import parse_eml
from conftest import SAMPLES


def test_header_checks_phishing():
    parsed = parse_eml(str(SAMPLES / "phishing_sparkasse.eml"))
    findings = check_headers(parsed)
    titles = {f["title"]: f["points"] for f in findings}

    assert titles["SPF fail"] == 20
    assert titles["DKIM none"] == 15
    assert titles["DMARC fail"] == 20
    assert titles["Reply-To domain mismatch"] == 15
    assert titles["Return-Path domain mismatch"] == 10
    assert titles["Display name brand spoofing"] == 20


def test_header_checks_legit_clean():
    parsed = parse_eml(str(SAMPLES / "legit_newsletter.eml"))
    assert check_headers(parsed) == []


def test_sender_info():
    parsed = parse_eml(str(SAMPLES / "phishing_paypal.eml"))
    info = sender_info(parsed)
    assert info["display_name"] == "PayPal Support"
    assert info["address"] == "service@paypa1.com"
    assert info["domain"] == "paypa1.com"


def test_attachment_checks():
    phishing = parse_eml(str(SAMPLES / "phishing_sparkasse.eml"))
    findings = check_attachments(phishing)
    assert len(findings) == 1
    assert findings[0]["points"] == 15
    assert "securedata.html" in findings[0]["detail"]

    legit = parse_eml(str(SAMPLES / "legit_newsletter.eml"))
    assert check_attachments(legit) == []


def test_content_checks():
    parsed = parse_eml(str(SAMPLES / "phishing_sparkasse.eml"))
    findings = {f["title"]: f["points"] for f in check_content(parsed)}
    assert findings["Urgency language"] == 10
    assert findings["Credential request"] == 10

    legit = parse_eml(str(SAMPLES / "legit_newsletter.eml"))
    assert check_content(legit) == []


def test_find_hits_whole_words():
    assert find_hits("Ihr Konto ist gesperrt, handeln Sie sofort!", ["gesperrt", "sofort"]) == [
        "gesperrt",
        "sofort",
    ]
    assert find_hits("sofortige Zahlung", ["sofort"]) == []
