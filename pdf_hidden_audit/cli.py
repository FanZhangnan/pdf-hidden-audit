"""Command-line interface for PDF Hidden Audit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .audit import audit_pdf, markdown_report
from .web import run_server


FAIL_LEVELS = ("high", "medium", "low", "any", "never")


def should_fail(report: dict[str, Any], fail_on: str) -> bool:
    if fail_on == "never":
        return False
    counts = report["summary"]["finding_counts"]
    if fail_on == "any":
        return any(counts.get(level, 0) > 0 for level in ("high", "medium", "low", "info"))
    if fail_on == "high":
        return counts.get("high", 0) > 0
    if fail_on == "medium":
        return counts.get("high", 0) > 0 or counts.get("medium", 0) > 0
    if fail_on == "low":
        return any(counts.get(level, 0) > 0 for level in ("high", "medium", "low"))
    return False


def print_summary(report: dict[str, Any]) -> None:
    counts = report["summary"]["finding_counts"]
    print(
        "Audit complete: "
        f"risk={report['overall_risk']} score={report['risk_score']} "
        f"high={counts['high']} medium={counts['medium']} low={counts['low']} info={counts['info']}"
    )


def scan_file(args: argparse.Namespace) -> int:
    path = args.pdf.expanduser().resolve()
    if not path.exists():
        print(f"error: file not found: {path}", file=sys.stderr)
        return 2
    if not path.is_file():
        print(f"error: not a file: {path}", file=sys.stderr)
        return 2
    try:
        report = audit_pdf(
            path,
            run_tools=not args.no_tools,
            redact_evidence=args.redact_evidence,
            ocr=args.ocr,
            ocr_lang=args.ocr_lang,
            ocr_dpi=args.ocr_dpi,
            ocr_max_pages=args.ocr_max_pages,
            ocr_timeout=args.ocr_timeout,
        )
    except Exception as exc:  # noqa: BLE001 - CLI must return a stable failure code
        print(f"error: scan failed: {exc}", file=sys.stderr)
        return 3

    if args.json_path:
        args.json_path.parent.mkdir(parents=True, exist_ok=True)
        args.json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    if args.markdown_path:
        args.markdown_path.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_path.write_text(markdown_report(report), encoding="utf-8")

    if not args.json_path and not args.markdown_path and not args.quiet:
        print(markdown_report(report))
    elif not args.quiet:
        print_summary(report)

    return 1 if should_fail(report, args.fail_on) else 0


def batch_scan(args: argparse.Namespace) -> int:
    root = args.path.expanduser().resolve()
    if not root.exists():
        print(f"error: path not found: {root}", file=sys.stderr)
        return 2
    if not root.is_dir():
        print(f"error: not a directory: {root}", file=sys.stderr)
        return 2

    pdfs = sorted(path for path in root.rglob("*.pdf") if path.is_file())
    if not pdfs:
        print(f"error: no PDF files found under {root}", file=sys.stderr)
        return 2

    if args.json_dir:
        args.json_dir.mkdir(parents=True, exist_ok=True)
    if args.markdown_dir:
        args.markdown_dir.mkdir(parents=True, exist_ok=True)

    reports: list[dict[str, Any]] = []
    had_failure = False
    for pdf in pdfs:
        try:
            report = audit_pdf(
                pdf,
                run_tools=not args.no_tools,
                redact_evidence=args.redact_evidence,
                ocr=args.ocr,
                ocr_lang=args.ocr_lang,
                ocr_dpi=args.ocr_dpi,
                ocr_max_pages=args.ocr_max_pages,
                ocr_timeout=args.ocr_timeout,
            )
        except Exception as exc:  # noqa: BLE001
            had_failure = True
            print(f"error: scan failed for {pdf}: {exc}", file=sys.stderr)
            continue
        reports.append(report)
        rel = pdf.relative_to(root)
        stem = "__".join(rel.with_suffix("").parts)
        if args.json_dir:
            (args.json_dir / f"{stem}.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        if args.markdown_dir:
            (args.markdown_dir / f"{stem}.md").write_text(markdown_report(report), encoding="utf-8")
        if not args.quiet:
            counts = report["summary"]["finding_counts"]
            print(f"{rel}: risk={report['overall_risk']} high={counts['high']} medium={counts['medium']} low={counts['low']}")

    summary = {
        "scanned": len(reports),
        "failed": len(pdfs) - len(reports),
        "risk_counts": {
            "high": sum(1 for report in reports if report["overall_risk"] == "high"),
            "medium": sum(1 for report in reports if report["overall_risk"] == "medium"),
            "low": sum(1 for report in reports if report["overall_risk"] == "low"),
            "none": sum(1 for report in reports if report["overall_risk"] == "none"),
        },
        "files": [
            {
                "path": report["file"]["path"],
                "overall_risk": report["overall_risk"],
                "risk_score": report["risk_score"],
                "finding_counts": report["summary"]["finding_counts"],
            }
            for report in reports
        ],
    }
    if args.json_dir:
        (args.json_dir / "batch_summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    if not args.quiet:
        print(f"Batch complete: scanned={summary['scanned']} failed={summary['failed']} risk_counts={summary['risk_counts']}")

    threshold_hit = any(should_fail(report, args.fail_on) for report in reports)
    if had_failure:
        return 3
    return 1 if threshold_hit else 0


def web_command(args: argparse.Namespace) -> int:
    run_server(host=args.host, port=args.port)
    return 0


def add_common_scan_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--no-tools", action="store_true", help="Do not run optional external tools even if installed")
    parser.add_argument("--redact-evidence", action="store_true", help="Hide evidence snippets in JSON and Markdown output")
    parser.add_argument("--ocr", action="store_true", help="Render pages and OCR image text before AI prompt-injection scanning")
    parser.add_argument("--ocr-lang", default="eng", help="Tesseract language code for --ocr; default: eng")
    parser.add_argument("--ocr-dpi", type=int, default=200, help="Render DPI for --ocr; default: 200")
    parser.add_argument("--ocr-max-pages", type=int, default=25, help="Maximum pages to OCR; default: 25")
    parser.add_argument("--ocr-timeout", type=int, default=120, help="Timeout in seconds for OCR rendering and each OCR call; default: 120")
    parser.add_argument("--fail-on", choices=FAIL_LEVELS, default="never", help="Return exit code 1 when findings meet this threshold")
    parser.add_argument("--quiet", action="store_true", help="Suppress normal stdout output")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Audit PDFs for metadata and hidden or visually non-obvious content.")
    subparsers = parser.add_subparsers(dest="command")

    scan = subparsers.add_parser("scan", help="Audit one PDF")
    scan.add_argument("pdf", type=Path, help="PDF file to audit")
    scan.add_argument("--json", dest="json_path", type=Path, help="Write JSON report to this path")
    scan.add_argument("--markdown", dest="markdown_path", type=Path, help="Write Markdown report to this path")
    add_common_scan_flags(scan)
    scan.set_defaults(func=scan_file)

    batch = subparsers.add_parser("batch", help="Audit all PDFs under a directory")
    batch.add_argument("path", type=Path, help="Directory to scan recursively")
    batch.add_argument("--json-dir", type=Path, help="Write one JSON report per PDF plus batch_summary.json")
    batch.add_argument("--markdown-dir", type=Path, help="Write one Markdown report per PDF")
    add_common_scan_flags(batch)
    batch.set_defaults(func=batch_scan)

    web = subparsers.add_parser("web", help="Start the local drag-and-drop Web UI")
    web.add_argument("--host", default="127.0.0.1", help="Host to bind; default: 127.0.0.1")
    web.add_argument("--port", type=int, default=8765, help="Port to bind; use 0 for an ephemeral port")
    web.set_defaults(func=web_command)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
