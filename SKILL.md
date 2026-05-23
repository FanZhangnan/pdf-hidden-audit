---
name: pdf-hidden-audit
description: Inspect PDF files for AI prompt injection, metadata, embedded files, JavaScript/actions, form data, annotations, optional content layers, incremental-update remnants, and hidden or visually non-obvious content. Use when a user asks whether a PDF is safe to upload to AI/RAG/knowledge-base/agent workflows, or whether it contains hidden instructions, invisible text, hidden objects, redaction leftovers, tracking content, attachments, comments, layers, or anything not apparent by looking at the rendered pages.
---

# PDF Prompt Injection & Hidden Content Audit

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

When the suspected prompt injection may be inside scanned pages, screenshots,
or image-only content, use the packaged CLI with OCR enabled:

```bash
python3 -m pdf_hidden_audit scan input.pdf --ocr --json audit.json --markdown audit.md
```

OCR is optional and depends on local `tesseract` plus `pdftoppm` or `mutool`.
If they are missing, report the `ocr.warnings` coverage limitation instead of
claiming image-only text was inspected.
In the Web UI, missing OCR dependencies are handled with a local install button
that chooses a fixed OS-specific command. The OCR engine is Tesseract OCR, an
open-source local engine; page rendering uses Poppler `pdftoppm` or MuPDF
`mutool`.

Use the installed `pdf` skill for visual rendering when the user also needs page-level review. Hidden-content auditing and visual layout review are complementary; do both for sensitive files.

## Workflow

1. Identify the PDF path and run `audit_pdf_hidden_content.py`.
2. Enable `--ocr` when the user suspects prompt injection could be embedded in images or scanned pages.
3. Read `ai_prompt_injection` first when the user plans to upload the PDF to AI, RAG, a knowledge base, or an agent workflow.
4. Check `ocr` to see whether image-only text was covered.
5. Read the summary counts and findings by severity.
6. If the report flags prompt injection, encrypted files, object streams, incremental updates, JavaScript/actions, embedded files, XMP metadata, hidden annotations, optional content groups, invisible text rendering, transparency, or off-page coordinates, explain the risk in plain language.
7. If external tools are available, run the suggested enhancement commands from the report or install them locally:
   - `exiftool` for richer metadata.
   - `qpdf` for structural validation and object inspection.
   - `pdfinfo` from Poppler for page boxes and document metadata.
   - `mutool` for low-level object/page inspection.
   - `tesseract` plus `pdftoppm`/`mutool` for OCR coverage.
8. For high-stakes review, render pages to images and compare with extracted text/OCR. A static scan can find strong signals, but it cannot prove that no hidden content exists in every possible PDF encoding.

## What The Script Checks

- Hidden prompt-injection attempts such as instruction override, fake system/developer messages, hidden instructions, data exfiltration requests, tool-abuse instructions, and RAG/knowledge-base poisoning.
- Optional OCR text from rendered PDF pages, marked as `ocr-page` in prompt-injection matches.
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
- Treat `ai_prompt_injection.verdict=block_ai_upload` as a reason not to upload the PDF directly to AI/RAG/agent workflows.
- Treat `ocr.enabled=false` or `ocr.available=false` as a coverage limitation for scanned/image-only PDFs.
- Treat `medium` findings as content that may be hidden, non-obvious, privacy-sensitive, or viewer-dependent.
- Treat `low` findings as metadata or structural signals worth reviewing.
- Say "not detected" instead of "absent" unless a trusted full parser and render/OCR review were also used.
- For redaction checks, warn that black boxes or visual obscuring are not enough; search extracted strings and inspect prior revisions/incremental updates.

See `references/pdf-hidden-content-notes.md` for common PDF hiding mechanisms and limitations.

When asked to review or improve this skill/repository itself, see `references/project-review-notes.md` for the smoke-test workflow and prioritized improvement backlog.
