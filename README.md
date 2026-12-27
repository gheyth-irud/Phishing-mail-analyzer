# Phishing Email Analyzer

A Python tool that does what a SOC analyst does by hand when a user reports a
suspicious email: it reads an `.eml` file, extracts every indicator (headers,
sender, links, attachments, content), checks them against threat intelligence,
and produces a verdict and an analyst report (console, JSON, HTML, PDF).

## Architecture

```
          ┌──────────────┐
 .eml ───▶│   Parser     │  headers, body, URLs, attachments
          └──────┬───────┘
                 ▼
          ┌──────────────┐
          │  Analyzers   │  header · auth · url · attachment · content
          └──────┬───────┘
                 ▼
          ┌──────────────┐
          │ Enrichment   │  VirusTotal · AbuseIPDB · URLScan · WHOIS
          └──────┬───────┘
                 ▼
          ┌──────────────┐
          │ Scoring      │  weighted risk score → verdict
          └──────┬───────┘
                 ▼
          ┌──────────────┐
          │ Reporting    │  console · JSON · HTML/PDF
          └──────────────┘
```

## Project structure

```
phishing-analyzer/
├── analyzer/
│   ├── parser.py          # .eml parsing (headers, body, links, attachment hashes)
│   ├── header_checks.py   # sender, auth (SPF/DKIM/DMARC), routing, display-name spoofing
│   ├── url_checks.py      # URL extraction, href/text mismatch, lookalike domains
│   ├── attachment_checks.py
│   ├── content_checks.py  # urgency keywords + credential requests (EN + DE)
│   ├── enrichment.py      # VirusTotal, AbuseIPDB, URLScan, WHOIS (+ disk cache)
│   ├── scoring.py         # weighted risk score → verdict
│   └── report.py          # console, JSON, HTML (Jinja2), PDF (WeasyPrint)
├── templates/report.html
├── samples/               # phishing + suspicious + legitimate test emails
├── tests/                 # pytest unit tests
├── config.example.yaml    # API keys (never commit real keys!)
├── requirements.txt
├── main.py                # CLI
├── app.py                 # small Flask web interface (upload .eml)
└── README.md
```

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

WeasyPrint (PDF export) needs system libraries such as Pango. Without them the
tool still works; `--pdf` is skipped with a message.

## Configure API keys

Copy `config.example.yaml` to `config.yaml` and add your keys, or set environment
variables (or a `.env` file):

| Variable             | Service    | Free tier                |
|----------------------|------------|--------------------------|
| `VT_API_KEY`         | VirusTotal | 4 requests/min           |
| `ABUSEIPDB_API_KEY`  | AbuseIPDB  | 1000 checks/day          |
| `URLSCAN_API_KEY`    | URLScan.io | limited free quota       |

WHOIS needs no key. Lookups without a key are skipped. Results are cached in
`.cache/enrichment_cache.json` for 24 hours to stay inside rate limits.
Use `--no-enrich` to run fully offline.

## Usage

```bash
python main.py samples/phishing_sparkasse.eml
python main.py samples/phishing_paypal.eml --html --json
python main.py samples/suspicious_dhl.eml --pdf
python main.py samples/legit_newsletter.eml --no-enrich
```

Reports are written to `reports/` (change with `-o <dir>`).

## Web interface

```bash
python app.py
```

Open http://127.0.0.1:5000 in the browser, choose an `.eml` file and
click **Analyze**. The tool shows the HTML report in the browser.
The upload limit is 5 MB. Online lookups use the same `config.yaml`
or environment variables as the CLI; without keys they are skipped.

Example console output:

```
=== Phishing Analysis Report ===
Subject    : Ihr Konto wurde gesperrt – sofort bestätigen
From       : "Sparkasse Service" <noreply@sparkasse-sicherheit-login.com>
Reply-To   : support@mail-verify.xyz

[Authentication]  SPF: fail (+20)  DKIM: none (+15)  DMARC: fail (+20)
[Origin IP]       203.0.113.45
[URLs]            1 found
[Attachments]     securedata.html (text/html, ...)
[Content]         urgency keywords: "gesperrt", "sofort"; ...

RISK SCORE: 140 -> 🚨 MALICIOUS
Recommended: Block sender/domain, search for other recipients, reset credentials if a user clicked.
```

## Scoring

| Indicator | Points |
|-----------|--------|
| SPF fail / softfail | +20 / +10 |
| DKIM fail / none | +15 |
| DMARC fail | +20 |
| Reply-To ≠ From domain | +15 |
| Return-Path ≠ From domain | +10 |
| Display name contains a brand, domain does not match | +20 |
| Lookalike domain (paypa1.com, micros0ft.com, ...) | +15 |
| Link text domain ≠ href domain | +15 (max 3) |
| URL flagged malicious by ≥ 2 VirusTotal engines (1 engine: +10) | +40 |
| URLScan.io reports the URL as malicious | +15 |
| Attachment hash flagged by ≥ 2 VirusTotal engines (1 engine: +15) | +40 |
| AbuseIPDB confidence ≥ 75% (≥ 25%: +10) | +25 |
| Domain younger than 30 days (WHOIS) | +20 |
| Risky attachment type (.html, .iso, .zip, .docm, .exe, ...) | +15 each |
| Urgency keywords (≥ 2 hits) | +10 |
| Credential request language | +10 |

| Score | Verdict | Recommended action |
|-------|---------|--------------------|
| 0–29 | ✅ Likely benign | Close ticket |
| 30–59 | ⚠️ Suspicious | Manual review |
| 60+ | 🚨 Malicious | Block sender/domain, search for other recipients, reset credentials if clicked |

## Tests

```bash
pytest -q
```

Tests run offline (`--no-enrich` path, mocked enrichment results).

## Safety notes

- Attachments are hashed with SHA-256 and never opened or executed.
- Sample emails contain fake, non-working domains and documentation IPs
  (203.0.113.0/24). Do not add real personal emails without removing personal data.

## MITRE ATT&CK mapping

- T1566.001 — Spearphishing Attachment
- T1566.002 — Spearphishing Link

## Possible next steps

- IOC export (CSV / STIX) for SIEM or MISP
- IMAP mailbox monitoring for a `phishing@` inbox
- Save analyses to a database and build weekly phishing statistics
