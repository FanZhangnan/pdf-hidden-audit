#!/usr/bin/env python3
"""Compatibility wrapper for the original single-file auditor entrypoint."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pdf_hidden_audit.audit import audit_pdf, markdown_report  # noqa: E402


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Audit a PDF for metadata and hidden or visually non-obvious content.",
    )
    parser.add_argument("pdf", type=Path, help="PDF file to audit")
    parser.add_argument("--json", dest="json_path", type=Path, help="Write JSON report to this path")
    parser.add_argument("--markdown", dest="markdown_path", type=Path, help="Write Markdown report to this path")
    parser.add_argument("--no-tools", action="store_true", help="Do not run optional external tools even if installed")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    path = args.pdf.expanduser().resolve()
    if not path.exists():
        print(f"error: file not found: {path}", file=sys.stderr)
        return 2
    if not path.is_file():
        print(f"error: not a file: {path}", file=sys.stderr)
        return 2

    report = audit_pdf(path, run_tools=not args.no_tools)

    if args.json_path:
        args.json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    if args.markdown_path:
        args.markdown_path.write_text(markdown_report(report), encoding="utf-8")

    if not args.json_path and not args.markdown_path:
        print(markdown_report(report))
    else:
        counts = report["summary"]["finding_counts"]
        print(
            "Audit complete: "
            f"high={counts['high']} medium={counts['medium']} low={counts['low']} info={counts['info']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
