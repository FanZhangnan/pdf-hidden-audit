# PDF Hidden Audit Project Review Notes

Use these notes when reviewing or improving the `pdf-hidden-audit` skill/repository itself, not when auditing a user PDF.

## Verified smoke-test workflow

From the skill/repository directory:

```bash
python3 scripts/audit_pdf_hidden_content.py --help
python3 -m py_compile scripts/audit_pdf_hidden_content.py
python3 scripts/audit_pdf_hidden_content.py /tmp/pdf-hidden-audit-smoke.pdf --json /tmp/pdf-hidden-audit-smoke.json --markdown /tmp/pdf-hidden-audit-smoke.md --no-tools
```

A minimal smoke fixture can include:

- `/OpenAction << /S /JavaScript /JS (...) >>` to verify JavaScript/action detection.
- An annotation with `/F 34` to verify hidden/no-view annotation flag detection.
- A content stream containing `BT 3 Tr (...) Tj ET` to verify invisible text rendering detection.

Expected smoke result: non-zero high findings, including JavaScript/OpenAction, hidden/no-view annotation, and invisible text rendering mode.

## High-value improvement backlog

Prioritize these when asked how to improve the project:

1. Keep install/run paths environment-neutral in SKILL.md and README. Show repo-relative, Hermes, and Codex paths instead of assuming only `~/.codex/...`.
2. Add `tests/` with generated minimal PDF fixtures for clean PDF, JavaScript/OpenAction, invisible text, hidden annotation, incremental update, metadata/XMP, JSON/Markdown outputs, and `--no-tools`.
3. Add GitHub Actions for py_compile, tests, and CLI smoke test.
4. Add automation-friendly exit thresholds such as `--fail-on high|medium|any`.
5. Add privacy controls for sensitive reports: `--redact-evidence`, `--max-evidence-chars`, and `--no-string-samples`.
6. Add redaction/keyword review mode: repeated `--search TERM` and/or `--redaction-terms terms.txt`, searching raw bytes, decoded streams, literal/hex strings, XMP, and optional tool output.
7. Improve Markdown with an executive summary: overall risk, main concerns, and recommended next steps.
8. Support or classify more stream filters: implement ASCII85Decode and RunLengthDecode; explicitly classify LZW/DCT/JPX/CCITT rather than generic unsupported filter messages.
9. For object streams and xref streams, report that raw scanning may be incomplete and prefer a qpdf-normalized secondary scan using `qpdf --qdf --object-streams=disable` when available.
10. Parse page boxes (`MediaBox`, `CropBox`, etc.) before making off-page coordinate claims.
11. Extract higher-value details: URI targets, form values, attachment filenames/descriptions, document IDs, permissions/signature dictionaries, and annotation contents.
12. Consider `pyproject.toml` and a console script (`pdf-hidden-audit`) if the project is meant to be installed outside the skill runtime.

## Review posture

Frame findings as static-audit signals, not proof. Use "not detected" instead of "absent" unless a full parser plus render/OCR comparison was performed.
