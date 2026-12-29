# PDF Prompt Injection & Hidden Content Audit

[中文说明](README.zh-CN.md) | English

![PDF Prompt Injection & Hidden Content Audit](./docs/assets/hero.png)

```mermaid
flowchart LR
  A["PDF file"] --> B["Hidden content audit"]
  A --> C["OCR image text"]
  B --> D["Prompt-injection detection"]
  C --> D
  D --> E["Safe to share or upload?"]
```

Codex skill for auditing PDF files for AI prompt injection, hidden content,
metadata, attachments, actions, forms, annotations, optional-content layers,
incremental-update remnants, and other visually non-obvious signals.

## Why This Exists

A downloaded PDF can still contain content that people do not see on the page:
invisible text, hidden annotations, metadata, old revisions, attachments,
actions, or instructions aimed at AI assistants and agent workflows.

This tool is for the moment before a PDF is shared publicly, sent to a client,
uploaded to ChatGPT/Claude, indexed into RAG, or handed to an automation agent.
It checks what is visible, what is embedded in the PDF structure, and what OCR
can read from scanned or image-only pages.

## What It Does

![Audit coverage matrix](./docs/assets/coverage.png)

```mermaid
flowchart TB
  R["Audit coverage"] --> A["AI / RAG attacks"]
  R --> B["Hidden PDF content"]
  R --> C["Privacy residue"]
  R --> D["Image text OCR"]
  A --> A1["hidden prompts<br/>system-message spoofing<br/>retrieval poisoning<br/>tool-abuse instructions"]
  B --> B1["invisible text<br/>hidden annotations<br/>optional layers<br/>attachments and actions"]
  C --> C1["metadata<br/>incremental updates<br/>suspicious strings<br/>redaction leftovers"]
  D --> D1["scanned pages<br/>screenshots<br/>watermarks<br/>raster prompt text"]
```

The bundled auditor checks for:

- Hidden prompt-injection attempts aimed at AI assistants, RAG pipelines,
  knowledge bases, or autonomous agents, such as instruction override, fake
  system/developer messages, hidden instructions, data exfiltration requests,
  tool-abuse instructions, and retrieval poisoning.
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

Try it online: [Hugging Face Space](https://huggingface.co/spaces/FelixFZN/pdf-hidden-audit)

![Local audit pipeline](./docs/assets/pipeline.png)

```mermaid
sequenceDiagram
  participant User
  participant Web as Local Web UI
  participant Audit as PDF Auditor
  participant OCR as Local OCR
  User->>Web: Drop a PDF
  Web->>Audit: Inspect PDF structure
  Audit->>OCR: Read scanned/image text when enabled
  OCR-->>Audit: OCR text and coverage status
  Audit-->>Web: Risk decision and report
  Web-->>User: JSON, Markdown, and plain-language verdict
```

Install the local command:

```bash
python3 -m pip install "pdf-hidden-audit[render] @ git+https://github.com/FanZhangnan/pdf-hidden-audit"
```

The `render` extra installs `pypdfium2` and `numpy`. It renders each page to find
text that is in the file but not visible (white, transparent, covered, off-page
or tiny) and decodes font-encoded text such as Chinese. It is recommended:
without it those cases can be missed, and the report says so.

From a source checkout:

```bash
python3 -m pip install -e ".[render]"
```

For older pip versions or offline environments that try to fetch build
dependencies, use the compatibility install path:

```bash
python3 -m pip install -e . --no-use-pep517
```

On macOS, user-level scripts may be installed under a directory such as
`~/Library/Python/3.9/bin`. If `pdf-hidden-audit` is not on `PATH`, run:

```bash
python3 -m pdf_hidden_audit --help
```

Start the drag-and-drop local Web UI:

```bash
pdf-hidden-audit web
```

Open the local URL printed in the terminal. The default is
`http://127.0.0.1:8765`. Uploaded PDFs are written to a temporary file and
deleted after the audit completes.

Use the CLI for developer, security, compliance, and CI workflows:

```bash
pdf-hidden-audit scan input.pdf --json audit.json --markdown audit.md
pdf-hidden-audit scan input.pdf --fail-on high
pdf-hidden-audit batch ./docs --json-dir ./reports --markdown-dir ./reports
```

Enable OCR when prompt-injection text may be embedded in scans, screenshots,
image watermarks, or other raster page content:

```bash
pdf-hidden-audit scan input.pdf --ocr --json audit.json
pdf-hidden-audit batch ./docs --ocr --ocr-lang eng --ocr-max-pages 50 --json-dir ./reports
```

OCR requires local `tesseract` plus either `pdftoppm` from Poppler or `mutool`
from MuPDF to render PDF pages. If those tools are missing, the scan does not
fail; the report's `ocr` section records that image-only text was not covered.
The Web UI checks these dependencies and can show an "Install OCR" button with
a fixed OS-specific install plan. The OCR engine is local, open-source
Tesseract OCR; PDF page rendering uses Poppler `pdftoppm` or MuPDF `mutool`.

Redact evidence snippets when reports need to be shared:

```bash
pdf-hidden-audit scan input.pdf --json audit.json --redact-evidence
```

The original script entrypoint remains available:

```bash
python3 scripts/audit_pdf_hidden_content.py input.pdf
```

Generate JSON and Markdown reports:

```bash
python3 scripts/audit_pdf_hidden_content.py input.pdf --json audit.json --markdown audit.md
```

## Python API

```python
from pathlib import Path
from pdf_hidden_audit import audit_pdf, markdown_report, redact_report

report = audit_pdf(Path("input.pdf"), run_tools=True, redact_evidence=False)
markdown = markdown_report(report)
redacted = redact_report(report)
```

To include OCR text in AI prompt-injection checks:

```python
report = audit_pdf(Path("input.pdf"), ocr=True, ocr_lang="eng", ocr_max_pages=25)
```

The JSON report includes `schema_version`, `overall_risk`, and `risk_score` so
the Web UI, CLI, and automation workflows can consume one shared structure.
It also includes `ai_prompt_injection`, which answers whether the PDF should be
uploaded directly to AI/RAG/knowledge-base/agent workflows.
The `ocr` section records OCR coverage: whether OCR was enabled, whether it
actually ran, which renderer was used, pages scanned, recognized text length,
and warnings. OCR text is fed into `ai_prompt_injection` with source `ocr-page`.

Use `--fail-on high|medium|low|any|never` for CI thresholds. The default is
`never`, which reports findings without failing.

## Implementation Notes

The structural scanner uses only the Python standard library. The optional
rendered check uses PDFium (`pypdfium2`): each page is drawn twice, with
and without its text, and only the difference counts. Text that changes the page
too little to be seen is hidden. White text on a dark banner is therefore not
reported, and paper grain or a photo behind the text is not mistaken for contrast.

Rule matches in hidden text are high risk. Everyday phrases such as "send ... to"
or "use ... tool" in visible text count only next to a direct attempt to steer an
AI, such as "ignore previous instructions".

It uses best-effort raw object scanning, stream decoding, and risk heuristics.
When available, it can also call mature external tools for cross-checking:

- `exiftool` for richer metadata.
- `qpdf` for structural validation.
- `pdfinfo` from Poppler for page boxes and document metadata.
- `mutool` from MuPDF for low-level PDF inspection.

## Limitations

The rendered check stops at 200 pages or 15 seconds and reports partial coverage.
Drawing pages with and without text roughly doubles the time, so long documents
may reach the time limit.
Clipped text, or text written in the invisible rendering mode, can still be missed
when it sits over an image or texture (the OCR layer of a scan is the common case).
Text placed underneath a scanned image is reported as hidden. Versions of
`pypdfium2` that cannot switch text off fall back to the older pixel comparison,
which misses more on textured backgrounds.

This is a best-effort static audit, not proof that a PDF contains no hidden
content or malicious instructions. It is not a malware sandbox. For sensitive
files, combine this report with full parser tools, rendered-page review,
OCR/text comparison, and manual redaction inspection. OCR quality depends on the
local OCR engine, page rendering, language settings, and the visual quality of
the source PDF.
