#!/usr/bin/env python3
"""Small web interface: upload an .eml file and see the HTML report.

Start it with:
    python app.py
Then open http://127.0.0.1:5000 in the browser.
"""

from __future__ import annotations

import email
from email import policy
from email.utils import parseaddr

from flask import Flask, render_template, request

from analyzer.enrichment import Enricher, load_config
from analyzer.parser import parse_message
from analyzer.report import render_html
from analyzer.scoring import analyze
from analyzer.url_checks import registered_domain

MAX_BYTES = 5 * 1024 * 1024  # 5 MB

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_BYTES


@app.get("/")
def index():
    return render_template("upload.html", error=None)


@app.post("/analyze")
def analyze_upload():
    upload = request.files.get("eml")
    if upload is None or not upload.filename:
        return render_template("upload.html", error="Please choose an .eml file."), 400
    if not upload.filename.lower().endswith(".eml"):
        return render_template("upload.html", error="Only .eml files are accepted."), 400

    raw = upload.read()
    try:
        msg = email.message_from_bytes(raw, policy=policy.default)
        parsed = parse_message(msg)
    except Exception:
        return render_template("upload.html", error="The file could not be read as an email."), 400

    enrichment = None
    enricher = Enricher(load_config())
    if enricher.enabled:
        sender_domain = registered_domain(parseaddr(parsed.sender or "")[1])
        enrichment = enricher.enrich(parsed, sender_domain=sender_domain)

    result = analyze(parsed, enrichment=enrichment, filename=upload.filename)
    return render_html(result)


@app.errorhandler(413)
def too_large(_error):
    return render_template("upload.html", error="The file is larger than 5 MB."), 413


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
