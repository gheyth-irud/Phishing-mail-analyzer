#!/usr/bin/env python3
"""Phishing Email Analyzer — command line entry point.

Usage:
    python main.py samples/mail1.eml
    python main.py samples/mail1.eml --html --json
    python main.py samples/mail1.eml --pdf
    python main.py samples/mail1.eml --no-enrich
"""

from __future__ import annotations

import argparse
import sys
from email.utils import parseaddr
from pathlib import Path

from analyzer import report as report_mod
from analyzer.enrichment import Enricher, load_config
from analyzer.parser import parse_eml
from analyzer.scoring import analyze
from analyzer.url_checks import registered_domain


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Analyze a suspicious .eml file and produce a verdict and analyst report."
    )
    parser.add_argument("eml", help="Path to the .eml file")
    parser.add_argument("--html", action="store_true", help="Write an HTML report")
    parser.add_argument("--json", action="store_true", help="Write a JSON report")
    parser.add_argument("--pdf", action="store_true", help="Write a PDF report (needs WeasyPrint)")
    parser.add_argument(
        "-o",
        "--output-dir",
        default="reports",
        help="Output directory for reports (default: reports)",
    )
    parser.add_argument(
        "--no-enrich",
        action="store_true",
        help="Skip all online lookups (VirusTotal, AbuseIPDB, URLScan, WHOIS)",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Path to config.yaml (default: config.yaml in the project folder)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    path = Path(args.eml)
    if not path.is_file():
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 1

    parsed = parse_eml(str(path))

    enrichment = None
    if not args.no_enrich:
        enricher = Enricher(load_config(args.config))
        if enricher.enabled:
            sender_domain = registered_domain(parseaddr(parsed.sender or "")[1])
            enrichment = enricher.enrich(parsed, sender_domain=sender_domain)

    result = analyze(parsed, enrichment=enrichment, filename=path.name)

    print(report_mod.render_console(result))

    if args.html or args.json or args.pdf:
        outdir = Path(args.output_dir)
        outdir.mkdir(parents=True, exist_ok=True)
        stem = path.stem
        written: list[str] = []
        if args.json:
            json_path = outdir / f"{stem}.json"
            json_path.write_text(report_mod.to_json(result), encoding="utf-8")
            written.append(str(json_path))
        html_text = None
        if args.html or args.pdf:
            html_text = report_mod.render_html(result)
        if args.html and html_text is not None:
            html_path = outdir / f"{stem}.html"
            html_path.write_text(html_text, encoding="utf-8")
            written.append(str(html_path))
        if args.pdf and html_text is not None:
            pdf_path = outdir / f"{stem}.pdf"
            if report_mod.render_pdf(html_text, pdf_path):
                written.append(str(pdf_path))
        for item in written:
            print(f"Report written: {item}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
