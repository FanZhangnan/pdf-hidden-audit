"""Find text that exists in a PDF but cannot be seen on the rendered page.

Pages are rendered with PDFium (optional ``pypdfium2`` + ``numpy`` packages) and
each page is drawn twice, with and without its text. The difference is what the
text itself adds to the page, so paper grain or a photo behind it is not mistaken
for contrast. A character that adds nothing visible is hidden, whatever the
technique: white on white, transparent, covered by a shape, clipped, or placed
outside the page. White text on a dark banner stays visible and is not reported.
"""

from __future__ import annotations

import ctypes
import time
from pathlib import Path
from typing import Any

RENDER_SCALE = 2.0
MIN_CONTRAST = 25  # 0-255, strongest colour channel
MIN_PATTERN_CONTRAST = 35  # flat text over a bold pattern is readable even if its average colour matches
MIN_GLYPH_COVERAGE = 1.0  # rendered pixels needed to judge a character from its own shape
MIN_FONT_HEIGHT = 2.0  # points; smaller text is not readable by people
MIN_SEGMENT_WEIGHT = 10  # Latin letters count 1, Chinese/Japanese/Korean characters 2
MAX_SEGMENTS = 100
MAX_RENDER_PIXELS = 12_000_000
MAX_FORM_DEPTH = 200  # figures can nest dozens of forms; text missed here would look hidden


def unavailable_report(reason: str) -> dict[str, Any]:
    return {
        "available": False,
        "reason": reason,
        "page_count": 0,
        "pages_scanned": 0,
        "truncated": False,
        "hidden_segments": [],
        "page_texts": [],
    }


def inspect_text_layer(path: Path, max_pages: int = 200, time_budget: float = 15.0) -> dict[str, Any]:
    """Return decoded page text and the segments a reader cannot see."""
    try:
        import numpy  # noqa: F401
        import pypdfium2 as pdfium
    except ImportError:
        return unavailable_report("pypdfium2 and numpy are not installed")

    try:
        document = pdfium.PdfDocument(str(path))
    except Exception as exc:  # noqa: BLE001 - damaged and encrypted files are expected input
        return unavailable_report(f"PDFium could not open the file: {exc}")

    started = time.monotonic()
    report = unavailable_report("")
    report["available"] = True
    try:
        report["page_count"] = len(document)
        for index in range(len(document)):
            if index >= max_pages or time.monotonic() - started > time_budget:
                break
            try:
                text, segments = _inspect_page(document, index)
            except Exception as exc:  # noqa: BLE001 - one bad page must not stop the audit
                report.setdefault("page_errors", []).append({"page_number": index + 1, "error": str(exc)})
                continue
            report["pages_scanned"] += 1
            report["page_texts"].append({"page_number": index + 1, "text": text})
            report["hidden_segments"].extend(segments)
    finally:
        document.close()
    report["truncated"] = report["pages_scanned"] < report["page_count"]
    report["hidden_segment_count"] = len(report["hidden_segments"])
    return report


def _inspect_page(document: Any, index: int) -> tuple[str, list[dict[str, Any]]]:
    import pypdfium2.raw as raw

    page = document[index]
    textpage = page.get_textpage()
    try:
        width, height = page.get_size()
        scale = min(RENDER_SCALE, (MAX_RENDER_PIXELS / max(width * height, 1)) ** 0.5)
        pixels = page.render(scale=scale).to_numpy()
        rows, columns = pixels.shape[:2]
        count = textpage.count_chars()
        # Text boxes and font sizes are read from ``textpage``, which is built before
        # the page objects are switched off, so the order of these lines matters.
        layers = _text_layers(page, scale, pixels) if count else None

        left, right, bottom, top = (ctypes.c_double() for _ in range(4))
        x1, y1, x2, y2 = (ctypes.c_int() for _ in range(4))
        chars: list[tuple[str, str | None]] = []
        for i in range(count):
            code = raw.FPDFText_GetUnicode(textpage, i)
            char = chr(code) if 0 < code < 0x110000 and not 0xD800 <= code <= 0xDFFF else ""
            if not char:
                continue
            if char.isspace() or raw.FPDFText_IsGenerated(textpage, i) == 1:
                chars.append((char, "space"))
                continue
            if not raw.FPDFText_GetCharBox(textpage, i, left, right, bottom, top):
                chars.append((char, None))
                continue
            raw.FPDF_PageToDevice(page, 0, 0, columns, rows, 0, left.value, top.value, x1, y1)
            raw.FPDF_PageToDevice(page, 0, 0, columns, rows, 0, right.value, bottom.value, x2, y2)
            x_low, x_high = sorted((x1.value, x2.value))
            y_low, y_high = sorted((y1.value, y2.value))
            if right.value - left.value <= 0 and top.value - bottom.value <= 0:
                chars.append((char, None))
                continue
            if x_high < 0 or y_high < 0 or x_low >= columns or y_low >= rows:
                chars.append((char, "outside_page"))
                continue
            window = (slice(max(0, y_low), y_high + 1), slice(max(0, x_low), x_high + 1))
            contrast = _char_contrast(pixels, layers, window)
            if contrast < MIN_CONTRAST:
                chars.append((char, "no_contrast"))
            elif _rendered_font_height(raw, textpage, i) < MIN_FONT_HEIGHT:
                chars.append((char, "tiny"))
            else:
                chars.append((char, None))
        text = "".join(char for char, _ in chars)
        return text, _group_segments(chars, index + 1)
    finally:
        textpage.close()
        page.close()


def _text_layers(page: Any, scale: float, pixels: Any) -> tuple[Any, Any] | None:
    """Return (what the text changes on the page, how much of each pixel its glyphs cover).

    ``None`` means PDFium cannot switch objects off (old versions) or a drawing
    failed; callers then fall back to the plain pixel range.
    """
    import numpy as np
    import pypdfium2.raw as raw

    if not hasattr(raw, "FPDFPageObj_SetIsActive"):
        return None
    try:
        objects = list(page.get_objects(max_depth=MAX_FORM_DEPTH))
        texts = [item for item in objects if item.type == raw.FPDF_PAGEOBJ_TEXT]
        forms = [item for item in objects if item.type == raw.FPDF_PAGEOBJ_FORM]
        others = [item for item in objects if item.type not in (raw.FPDF_PAGEOBJ_TEXT, raw.FPDF_PAGEOBJ_FORM)]
        for item in texts:
            if not raw.FPDFPageObj_SetIsActive(item.raw, False):
                return None
        without_text = page.render(scale=scale).to_numpy()
        for item in others:
            raw.FPDFPageObj_SetIsActive(item.raw, False)
        for item in texts:
            raw.FPDFPageObj_SetIsActive(item.raw, True)
        for item in texts + forms:  # browsers put opacity on the surrounding group
            raw.FPDFPageObj_SetFillColor(item.raw, 0, 0, 0, 255)
            raw.FPDFPageObj_SetStrokeColor(item.raw, 0, 0, 0, 255)
        glyphs = page.render(scale=scale).to_numpy()
    except Exception:  # noqa: BLE001 - the plain check still works without these layers
        return None
    if without_text.shape != pixels.shape or glyphs.shape[:2] != pixels.shape[:2]:
        return None
    change = pixels.astype(np.int16) - without_text
    glyphs = glyphs if glyphs.ndim == 3 else glyphs[..., None]
    coverage = 1.0 - glyphs[..., :3].max(axis=2) / 255.0
    return change if change.ndim == 3 else change[..., None], coverage


def _char_contrast(pixels: Any, layers: tuple[Any, Any] | None, window: tuple[slice, slice]) -> int:
    """How strongly a character stands out, 0-255 on the strongest colour channel."""
    if layers is not None:
        change, coverage = layers[0][window], layers[1][window]
        if coverage.size and float(coverage.sum()) >= MIN_GLYPH_COVERAGE:
            # Least squares over the glyph: the colour step between text and
            # background, independent of anti-aliasing and of noise around zero.
            weight = coverage[..., None]
            step = float(abs((change * weight).sum(axis=(0, 1)) / (coverage**2).sum()).max())
            pattern = float(((change.astype(float) ** 2 * weight).sum(axis=(0, 1)) / coverage.sum()).max() ** 0.5)
            # Faint masks can still thin out the glyph drawing and inflate the step,
            # but text never stands out more than the largest change it makes.
            return int(min(255, float(abs(change).max()), pattern if pattern >= MIN_PATTERN_CONTRAST else step))
    region = pixels[window]
    region = region.reshape(-1, region.shape[-1]) if region.ndim == 3 else region.reshape(-1, 1)
    return int((region.max(axis=0).astype(int) - region.min(axis=0)).max()) if region.size else 0


def _rendered_font_height(raw: Any, textpage: Any, index: int) -> float:
    box = raw.FS_RECTF()
    if raw.FPDFText_GetLooseCharBox(textpage, index, box):
        return max(abs(box.top - box.bottom), abs(box.right - box.left))
    return MIN_FONT_HEIGHT


def _group_segments(chars: list[tuple[str, str | None]], page_number: int) -> list[dict[str, Any]]:
    segments: list[dict[str, Any]] = []
    buffer: list[str] = []
    reasons: dict[str, int] = {}

    def flush() -> None:
        text = " ".join("".join(buffer).split())
        weight = sum(2 if ord(char) >= 0x2E80 else 1 for char in text if char.isalnum())
        if weight >= MIN_SEGMENT_WEIGHT and len(segments) < MAX_SEGMENTS:
            segments.append(
                {"page_number": page_number, "text": text, "reason": max(reasons, key=lambda key: reasons[key])}
            )
        buffer.clear()
        reasons.clear()

    for char, state in chars:
        if state is None:
            flush()
        elif state == "space":
            if buffer:
                buffer.append(char)
        else:
            buffer.append(char)
            reasons[state] = reasons.get(state, 0) + 1
    flush()
    return segments
