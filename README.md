# PDF Hidden Audit

[中文说明](README.zh-CN.md) | English

Codex skill for auditing PDF files for metadata, hidden content, attachments,
actions, forms, annotations, optional-content layers, incremental-update
remnants, and other visually non-obvious signals.

## What It Does

The bundled auditor checks for:

- Document information dictionary fields and XMP metadata.
- Embedded files, file specifications, associated files, and portfolio markers.
- JavaScript, open actions, additional actions, launch actions, submit forms,
  rich media, 3D, movie, sound, and rendition actions.
- AcroForm, XFA, widget annotations, and common form markers.
- Hidden/no-view annotation flags.
- Optional content groups and OFF layer configuration.
- Incremental updates, multiple EOF markers, object streams, encryption markers,
  suspicious raw strings, invisible text rendering mode, zero opacity, white
  drawing colors, clipping, masks, and off-page coordinate heuristics.

## Quick Start

```bash
python3 scripts/audit_pdf_hidden_content.py input.pdf
```

Generate JSON and Markdown reports:

```bash
python3 scripts/audit_pdf_hidden_content.py input.pdf --json audit.json --markdown audit.md
```

## Implementation Notes

The core scanner is a self-contained Python standard-library script. It does not
depend on third-party Python PDF libraries.

It uses best-effort raw object scanning, stream decoding, and risk heuristics.
When available, it can also call mature external tools for cross-checking:

- `exiftool` for richer metadata.
- `qpdf` for structural validation.
- `pdfinfo` from Poppler for page boxes and document metadata.
- `mutool` from MuPDF for low-level PDF inspection.

## Limitations

This is a best-effort static audit, not proof that a PDF contains no hidden
content. For sensitive files, combine this report with full parser tools,
rendered-page review, OCR/text comparison, and manual redaction inspection.
