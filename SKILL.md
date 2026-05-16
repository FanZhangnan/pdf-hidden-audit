---
name: pdf-hidden-audit
description: Inspect PDF files for metadata, embedded files, JavaScript/actions, form data, annotations, optional content layers, incremental-update remnants, and hidden or visually non-obvious content. Use when a user asks whether a PDF contains metadata, invisible text, hidden objects, redaction leftovers, tracking content, attachments, comments, layers, or anything not apparent by looking at the rendered pages.
---

# PDF Hidden Audit

## Quick Start

Run the bundled auditor first. Prefer the path for the environment you are in:

```bash
# From the skill/repository directory
python3 scripts/audit_pdf_hidden_content.py input.pdf

# Hermes skill installation
python3 ~/.hermes/skills/codex-custom/pdf-hidden-audit/scripts/audit_pdf_hidden_content.py input.pdf

# Codex skill installation
python3 ~/.codex/skills/pdf-hidden-audit/scripts/audit_pdf_hidden_content.py input.pdf
```

For deliverables, generate both machine-readable and human-readable output:

```bash
python3 scripts/audit_pdf_hidden_content.py input.pdf --json audit.json --markdown audit.md
```

Use the installed `pdf` skill for visual rendering when the user also needs page-level review. Hidden-content auditing and visual layout review are complementary; do both for sensitive files.

## Workflow

1. Identify the PDF path and run `audit_pdf_hidden_content.py`.
2. Read the summary counts and findings by severity.
3. If the report flags encrypted files, object streams, incremental updates, JavaScript/actions, embedded files, XMP metadata, hidden annotations, optional content groups, invisible text rendering, transparency, or off-page coordinates, explain the risk in plain language.
4. If external tools are available, run the suggested enhancement commands from the report or install them locally:
   - `exiftool` for richer metadata.
   - `qpdf` for structural validation and object inspection.
   - `pdfinfo` from Poppler for page boxes and document metadata.
   - `mutool` for low-level object/page inspection.
5. For high-stakes review, render pages to images and compare with extracted text/OCR. A static scan can find strong signals, but it cannot prove that no hidden content exists in every possible PDF encoding.

## What The Script Checks

- Document information dictionary fields such as Title, Author, Subject, Keywords, Creator, Producer, CreationDate, and ModDate.
- XMP metadata streams, including compressed XML streams when FlateDecode is used.
- Embedded files, file specifications, associated files, portfolios, and collection markers.
- JavaScript, OpenAction, AA additional actions, Launch, SubmitForm, RichMedia, 3D, movie, sound, and rendition actions.
- AcroForm, XFA, widget annotations, and common field names.
- Annotations and flags indicating Invisible, Hidden, or NoView.
- Optional content groups/layers and OFF layer configuration.
- Incremental updates and multiple EOF markers that can leave previous revisions in the file bytes.
- Object streams, compressed streams, encryption markers, suspicious raw strings, content stream text operators, invisible text rendering mode (`3 Tr`), zero opacity graphics states, white drawing colors, clipping, masks, and off-page coordinate heuristics.

## Reporting Guidance

- Treat `high` findings as active hidden or executable content risks.
- Treat `medium` findings as content that may be hidden, non-obvious, privacy-sensitive, or viewer-dependent.
- Treat `low` findings as metadata or structural signals worth reviewing.
- Say "not detected" instead of "absent" unless a trusted full parser and render/OCR review were also used.
- For redaction checks, warn that black boxes or visual obscuring are not enough; search extracted strings and inspect prior revisions/incremental updates.

See `references/pdf-hidden-content-notes.md` for common PDF hiding mechanisms and limitations.

When asked to review or improve this skill/repository itself, see `references/project-review-notes.md` for the smoke-test workflow and prioritized improvement backlog.
