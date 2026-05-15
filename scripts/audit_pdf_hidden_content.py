#!/usr/bin/env python3
"""Audit PDFs for metadata and visually non-obvious content.

The script intentionally works without third-party Python packages. It combines
raw object scanning with best-effort stream decoding and optional external tool
discovery. It reports evidence and limitations rather than claiming proof of
absence.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable


PDF_NAME_RE = re.compile(rb"/[A-Za-z0-9_.#+-]+")
OBJ_RE = re.compile(rb"(?m)(\d+)\s+(\d+)\s+obj\b(.*?)\bendobj\b", re.DOTALL)
STREAM_RE = re.compile(rb"\bstream\r?\n(.*?)\r?\nendstream\b", re.DOTALL)
LITERAL_RE = re.compile(rb"\((?:\\.|[^\\()]){0,2000}\)", re.DOTALL)
HEX_STRING_RE = re.compile(rb"<([0-9A-Fa-f\s]{2,4000})>")

INFO_KEYS = [
    "Title",
    "Author",
    "Subject",
    "Keywords",
    "Creator",
    "Producer",
    "CreationDate",
    "ModDate",
    "Trapped",
]

ACTION_TOKENS = {
    "JavaScript": "JavaScript action or script payload",
    "JS": "JavaScript script entry",
    "OpenAction": "document open action",
    "AA": "additional action trigger",
    "Launch": "launch external file/application action",
    "SubmitForm": "form submission action",
    "ImportData": "form import action",
    "RichMedia": "rich media annotation/content",
    "Movie": "movie annotation/content",
    "Sound": "sound annotation/content",
    "Rendition": "rendition action/content",
    "3D": "3D annotation/content",
    "GoToE": "embedded-file navigation action",
    "URI": "external URI action",
}

EMBEDDED_TOKENS = {
    "EmbeddedFile": "embedded file stream",
    "Filespec": "file specification dictionary",
    "EmbeddedFiles": "embedded files name tree",
    "AFRelationship": "associated file relationship",
    "Collection": "PDF portfolio/collection marker",
}

FORM_TOKENS = {
    "AcroForm": "AcroForm form tree",
    "XFA": "XFA form packet",
    "Widget": "widget annotation",
    "NeedAppearances": "form appearance regeneration flag",
}

LAYER_TOKENS = {
    "OCProperties": "optional-content properties",
    "OCG": "optional-content group/layer",
    "OCGs": "optional-content group list",
    "OCMD": "optional-content membership dictionary",
    "OFF": "optional-content OFF list",
}

STRUCTURE_TOKENS = {
    "Encrypt": "encryption dictionary marker",
    "ObjStm": "object stream marker",
    "XRef": "cross-reference stream marker",
    "Metadata": "metadata stream marker",
    "PieceInfo": "application private data marker",
    "StructTreeRoot": "tagged PDF structure tree",
    "Names": "name tree",
    "Outlines": "outline/bookmark tree",
}

ANNOT_FLAG_BITS = [
    (1, "Invisible"),
    (2, "Hidden"),
    (4, "Print"),
    (8, "NoZoom"),
    (16, "NoRotate"),
    (32, "NoView"),
    (64, "ReadOnly"),
    (128, "Locked"),
    (256, "ToggleNoView"),
    (512, "LockedContents"),
]


@dataclass
class PDFObject:
    number: int
    generation: int
    body: bytes
    offset: int
    stream: bytes | None = None
    decoded_stream: bytes | None = None
    decode_error: str | None = None

    @property
    def ref(self) -> str:
        return f"{self.number} {self.generation} obj"


@dataclass
class Finding:
    severity: str
    category: str
    title: str
    evidence: str
    object_ref: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "severity": self.severity,
            "category": self.category,
            "title": self.title,
            "evidence": self.evidence,
        }
        if self.object_ref:
            data["object_ref"] = self.object_ref
        if self.details:
            data["details"] = self.details
        return data


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


def ascii_preview(data: bytes, limit: int = 160) -> str:
    text = data[:limit].decode("utf-8", "replace")
    text = re.sub(r"\s+", " ", text).strip()
    if len(data) > limit:
        text += "..."
    return text


def decode_pdf_literal(raw: bytes) -> str:
    if raw.startswith(b"(") and raw.endswith(b")"):
        raw = raw[1:-1]
    out = bytearray()
    i = 0
    while i < len(raw):
        b = raw[i]
        if b == 0x5C and i + 1 < len(raw):
            nxt = raw[i + 1]
            maps = {
                ord("n"): 0x0A,
                ord("r"): 0x0D,
                ord("t"): 0x09,
                ord("b"): 0x08,
                ord("f"): 0x0C,
                ord("("): ord("("),
                ord(")"): ord(")"),
                ord("\\"): ord("\\"),
            }
            if nxt in maps:
                out.append(maps[nxt])
                i += 2
                continue
            if 48 <= nxt <= 55:
                octal = bytes([nxt])
                j = i + 2
                while j < min(i + 4, len(raw)) and 48 <= raw[j] <= 55:
                    octal += bytes([raw[j]])
                    j += 1
                try:
                    out.append(int(octal, 8) & 0xFF)
                except ValueError:
                    pass
                i = j
                continue
            if nxt in (0x0A, 0x0D):
                i += 2
                if nxt == 0x0D and i < len(raw) and raw[i] == 0x0A:
                    i += 1
                continue
            out.append(nxt)
            i += 2
        else:
            out.append(b)
            i += 1
    return bytes(out).decode("utf-8", "replace")


def decode_pdf_hex(raw: bytes) -> str:
    cleaned = re.sub(rb"\s+", b"", raw)
    if len(cleaned) % 2:
        cleaned += b"0"
    try:
        data = bytes.fromhex(cleaned.decode("ascii"))
    except ValueError:
        return ""
    for enc in ("utf-16-be", "utf-16-le", "utf-8", "latin-1"):
        try:
            text = data.decode(enc)
            if text:
                return text.replace("\x00", "")
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1", "replace")


def clean_text(value: str, limit: int = 500) -> str:
    value = value.replace("\x00", "")
    value = re.sub(r"[\x01-\x08\x0b\x0c\x0e-\x1f]+", " ", value)
    value = re.sub(r"\s+", " ", value).strip()
    if len(value) > limit:
        return value[:limit] + "..."
    return value


def parse_objects(data: bytes) -> list[PDFObject]:
    objects: list[PDFObject] = []
    for match in OBJ_RE.finditer(data):
        body = match.group(3)
        stream_match = STREAM_RE.search(body)
        stream = stream_match.group(1) if stream_match else None
        obj = PDFObject(
            number=int(match.group(1)),
            generation=int(match.group(2)),
            body=body,
            offset=match.start(),
            stream=stream,
        )
        if stream is not None:
            obj.decoded_stream, obj.decode_error = decode_stream(obj.body, stream)
        objects.append(obj)
    return objects


def extract_filter_names(obj_body: bytes) -> list[str]:
    head = obj_body.split(b"stream", 1)[0]
    filters: list[str] = []
    single = re.search(rb"/Filter\s*/([A-Za-z0-9_.#+-]+)", head)
    if single:
        filters.append(single.group(1).decode("latin-1", "replace"))
    array = re.search(rb"/Filter\s*\[(.*?)\]", head, re.DOTALL)
    if array:
        filters.extend(
            name[1:].decode("latin-1", "replace")
            for name in PDF_NAME_RE.findall(array.group(1))
        )
    return filters


def ascii_hex_decode(data: bytes) -> bytes:
    data = data.split(b">", 1)[0]
    cleaned = re.sub(rb"[^0-9A-Fa-f]", b"", data)
    if len(cleaned) % 2:
        cleaned += b"0"
    return bytes.fromhex(cleaned.decode("ascii"))


def decode_stream(obj_body: bytes, stream: bytes) -> tuple[bytes | None, str | None]:
    filters = extract_filter_names(obj_body)
    if not filters:
        return stream, None
    decoded = stream
    errors: list[str] = []
    for filt in filters:
        try:
            if filt in {"FlateDecode", "Fl"}:
                decoded = zlib.decompress(decoded)
            elif filt in {"ASCIIHexDecode", "AHx"}:
                decoded = ascii_hex_decode(decoded)
            else:
                errors.append(f"unsupported filter {filt}")
                break
        except Exception as exc:  # noqa: BLE001 - report exact decoder failure
            errors.append(f"{filt}: {exc}")
            break
    if errors:
        return None, "; ".join(errors)
    return decoded, None


def name_present(data: bytes, name: str) -> bool:
    return re.search(rb"/" + re.escape(name.encode("ascii")) + rb"\b", data) is not None


def find_name_value(body: bytes, key: str) -> str | None:
    pattern = re.compile(
        rb"/" + re.escape(key.encode("ascii")) + rb"\s*(\((?:\\.|[^\\()]){0,2000}\)|<([0-9A-Fa-f\s]{2,4000})>|/[^\s<>\[\]()/]+)",
        re.DOTALL,
    )
    match = pattern.search(body)
    if not match:
        return None
    token = match.group(1)
    if token.startswith(b"("):
        return clean_text(decode_pdf_literal(token))
    if token.startswith(b"<") and token.endswith(b">") and not token.startswith(b"<<"):
        return clean_text(decode_pdf_hex(token[1:-1]))
    return clean_text(token.decode("latin-1", "replace"))


def object_snippet(body: bytes, needle: str, limit: int = 180) -> str:
    raw = b"/" + needle.encode("ascii")
    idx = body.find(raw)
    if idx < 0:
        idx = 0
    start = max(0, idx - 60)
    end = min(len(body), idx + limit)
    return ascii_preview(body[start:end], limit=limit)


def add_token_findings(
    objects: Iterable[PDFObject],
    token_map: dict[str, str],
    severity: str,
    category: str,
    findings: list[Finding],
) -> None:
    seen: set[tuple[str, str]] = set()
    for obj in objects:
        for token, description in token_map.items():
            if name_present(obj.body, token):
                key = (obj.ref, token)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        severity=severity,
                        category=category,
                        title=f"{description} detected",
                        evidence=object_snippet(obj.body, token),
                        object_ref=obj.ref,
                        details={"pdf_name": "/" + token},
                    )
                )


def extract_metadata(objects: Iterable[PDFObject], findings: list[Finding]) -> dict[str, Any]:
    info_entries: list[dict[str, str]] = []
    xmp_entries: list[dict[str, str]] = []
    for obj in objects:
        values = {key: find_name_value(obj.body, key) for key in INFO_KEYS}
        values = {k: v for k, v in values.items() if v}
        if values:
            info_entries.append({"object_ref": obj.ref, **values})

        if name_present(obj.body, "Metadata") or name_present(obj.body, "XML") or b"xpacket" in obj.body:
            stream = obj.decoded_stream if obj.decoded_stream is not None else obj.stream
            if stream and (b"xpacket" in stream or b"<x:xmpmeta" in stream or b"<?xpacket" in stream):
                xmp_entries.append(
                    {
                        "object_ref": obj.ref,
                        "preview": clean_text(stream.decode("utf-8", "replace"), 1200),
                    }
                )
            elif name_present(obj.body, "Metadata") or name_present(obj.body, "XML"):
                findings.append(
                    Finding(
                        severity="low",
                        category="metadata",
                        title="Metadata object marker detected",
                        evidence=object_snippet(obj.body, "Metadata" if name_present(obj.body, "Metadata") else "XML"),
                        object_ref=obj.ref,
                    )
                )

    for entry in info_entries:
        findings.append(
            Finding(
                severity="low",
                category="metadata",
                title="Document information dictionary fields detected",
                evidence=", ".join(f"{k}={v}" for k, v in entry.items() if k != "object_ref")[:800],
                object_ref=entry["object_ref"],
            )
        )
    for entry in xmp_entries:
        findings.append(
            Finding(
                severity="low",
                category="metadata",
                title="XMP metadata stream detected",
                evidence=entry["preview"],
                object_ref=entry["object_ref"],
            )
        )
    return {"info": info_entries, "xmp": xmp_entries}


def annotation_flags(objects: Iterable[PDFObject], findings: list[Finding]) -> None:
    for obj in objects:
        if not (name_present(obj.body, "Annot") or name_present(obj.body, "Widget")):
            continue
        match = re.search(rb"/F\s+(-?\d+)\b", obj.body)
        if not match:
            continue
        flags = int(match.group(1))
        names = [name for bit, name in ANNOT_FLAG_BITS if flags & bit]
        hidden_names = [name for name in names if name in {"Invisible", "Hidden", "NoView", "ToggleNoView"}]
        if hidden_names:
            findings.append(
                Finding(
                    severity="high",
                    category="annotations",
                    title="Annotation has hidden or no-view flags",
                    evidence=f"/F {flags} -> {', '.join(names)}",
                    object_ref=obj.ref,
                    details={"flags": flags, "flag_names": names},
                )
            )
        elif names:
            findings.append(
                Finding(
                    severity="low",
                    category="annotations",
                    title="Annotation flags detected",
                    evidence=f"/F {flags} -> {', '.join(names)}",
                    object_ref=obj.ref,
                    details={"flags": flags, "flag_names": names},
                )
            )


def extract_literal_strings(data: bytes, max_items: int = 40) -> list[str]:
    values: list[str] = []
    for match in LITERAL_RE.finditer(data):
        text = clean_text(decode_pdf_literal(match.group(0)), 220)
        if len(text) >= 4 and not text.startswith("http://www.w3.org/"):
            values.append(text)
        if len(values) >= max_items:
            break
    return values


def scan_extgstate(objects: Iterable[PDFObject], findings: list[Finding]) -> dict[str, dict[str, float]]:
    states: dict[str, dict[str, float]] = {}
    for obj in objects:
        if not name_present(obj.body, "ExtGState"):
            continue
        for name, inner in re.findall(rb"/([A-Za-z0-9_.#+-]+)\s*<<(.*?)>>", obj.body, flags=re.DOTALL):
            vals: dict[str, float] = {}
            for key in (b"ca", b"CA"):
                match = re.search(rb"/" + key + rb"\s+(-?(?:\d+(?:\.\d*)?|\.\d+))", inner)
                if match:
                    vals[key.decode("ascii")] = float(match.group(1))
            if vals:
                states[name.decode("latin-1", "replace")] = vals
                if any(v <= 0.01 for v in vals.values()):
                    findings.append(
                        Finding(
                            severity="high",
                            category="visibility",
                            title="Graphics state defines near-zero opacity",
                            evidence=f"/{name.decode('latin-1', 'replace')} {vals}",
                            object_ref=obj.ref,
                            details={"graphics_state": name.decode("latin-1", "replace"), "opacity": vals},
                        )
                    )
    return states


def numeric_tokens_before_operator(content: bytes, operator: bytes, count: int) -> list[tuple[float, ...]]:
    pattern = re.compile(
        rb"((?:-?(?:\d+(?:\.\d*)?|\.\d+)\s+){" + str(count).encode("ascii") + rb"})" + re.escape(operator) + rb"\b"
    )
    out: list[tuple[float, ...]] = []
    for match in pattern.finditer(content):
        vals = tuple(float(x) for x in match.group(1).split())
        out.append(vals)
    return out


def scan_content_streams(objects: Iterable[PDFObject], findings: list[Finding]) -> dict[str, Any]:
    content_summary: dict[str, Any] = {
        "decoded_streams": 0,
        "undecoded_streams": 0,
        "literal_string_samples": [],
    }
    gs_usage_re = re.compile(rb"/([A-Za-z0-9_.#+-]+)\s+gs\b")
    for obj in objects:
        if obj.stream is None:
            continue
        content = obj.decoded_stream
        if content is None:
            content_summary["undecoded_streams"] += 1
            if obj.decode_error:
                findings.append(
                    Finding(
                        severity="medium",
                        category="streams",
                        title="Stream could not be decoded by the built-in auditor",
                        evidence=obj.decode_error,
                        object_ref=obj.ref,
                    )
                )
            continue
        content_summary["decoded_streams"] += 1

        string_samples = extract_literal_strings(content, max_items=8)
        if string_samples and len(content_summary["literal_string_samples"]) < 25:
            content_summary["literal_string_samples"].append(
                {"object_ref": obj.ref, "samples": string_samples[:5]}
            )

        if re.search(rb"(?<![0-9.])-?3\s+Tr\b", content) or re.search(rb"\b3\s+Tr\b", content):
            findings.append(
                Finding(
                    severity="high",
                    category="visibility",
                    title="Invisible text rendering mode detected",
                    evidence="Content stream contains `3 Tr`, the PDF text rendering mode for invisible text.",
                    object_ref=obj.ref,
                )
            )

        white_patterns = [
            (rb"\b1(?:\.0+)?\s+g\b", "white gray fill/stroke color"),
            (rb"\b1(?:\.0+)?\s+1(?:\.0+)?\s+1(?:\.0+)?\s+rg\b", "white RGB fill color"),
            (rb"\b1(?:\.0+)?\s+1(?:\.0+)?\s+1(?:\.0+)?\s+RG\b", "white RGB stroke color"),
            (rb"\b0(?:\.0+)?\s+0(?:\.0+)?\s+0(?:\.0+)?\s+0(?:\.0+)?\s+k\b", "white CMYK fill color"),
            (rb"\b0(?:\.0+)?\s+0(?:\.0+)?\s+0(?:\.0+)?\s+0(?:\.0+)?\s+K\b", "white CMYK stroke color"),
        ]
        for pattern, description in white_patterns:
            if re.search(pattern, content):
                findings.append(
                    Finding(
                        severity="medium",
                        category="visibility",
                        title=f"{description} used in content stream",
                        evidence="White drawing can be invisible on white backgrounds; verify by rendering.",
                        object_ref=obj.ref,
                    )
                )
                break

        if re.search(rb"\bW\*?\s+n?\b", content):
            findings.append(
                Finding(
                    severity="medium",
                    category="visibility",
                    title="Clipping path operator detected",
                    evidence="Content stream uses W/W* clipping, which can hide later drawing operations.",
                    object_ref=obj.ref,
                )
            )

        if b"/SMask" in obj.body or b"/Mask" in obj.body or b"/ImageMask" in obj.body:
            findings.append(
                Finding(
                    severity="medium",
                    category="visibility",
                    title="Mask or soft-mask marker detected",
                    evidence=ascii_preview(obj.body[:300]),
                    object_ref=obj.ref,
                )
            )

        gs_names = [m.group(1).decode("latin-1", "replace") for m in gs_usage_re.finditer(content)]
        if gs_names:
            findings.append(
                Finding(
                    severity="low",
                    category="visibility",
                    title="Graphics state applied in content stream",
                    evidence=", ".join("/" + name for name in sorted(set(gs_names))[:12]),
                    object_ref=obj.ref,
                    details={"graphics_states": sorted(set(gs_names))[:50]},
                )
            )

        coords: list[float] = []
        for op, count in [(b"Td", 2), (b"TD", 2), (b"Tm", 6), (b"cm", 6), (b"m", 2), (b"l", 2), (b"re", 4)]:
            for vals in numeric_tokens_before_operator(content, op, count):
                coords.extend(vals)
        extreme = [v for v in coords if abs(v) > 10000]
        negative_large = [v for v in coords if v < -1000]
        if extreme or negative_large:
            findings.append(
                Finding(
                    severity="medium",
                    category="visibility",
                    title="Extreme or off-page coordinate heuristic triggered",
                    evidence=f"examples={list(dict.fromkeys((extreme + negative_large)[:10]))}",
                    object_ref=obj.ref,
                    details={"coordinate_examples": list(dict.fromkeys((extreme + negative_large)[:20]))},
                )
            )
    return content_summary


def scan_raw_strings(data: bytes, findings: list[Finding], max_items: int = 80) -> dict[str, Any]:
    suspicious_terms = [
        "password",
        "secret",
        "token",
        "confidential",
        "redact",
        "redacted",
        "hidden",
        "private",
        "internal",
        "draft",
    ]
    ascii_strings = re.findall(rb"[\x20-\x7e]{8,}", data)
    hits: list[str] = []
    for raw in ascii_strings:
        text = raw.decode("latin-1", "replace")
        lower = text.lower()
        if any(term in lower for term in suspicious_terms):
            hits.append(clean_text(text, 240))
        if len(hits) >= max_items:
            break
    if hits:
        findings.append(
            Finding(
                severity="medium",
                category="raw-strings",
                title="Suspicious raw strings detected in PDF bytes",
                evidence="; ".join(hits[:8]),
                details={"sample_count": len(hits), "samples": hits[:20]},
            )
        )
    return {"suspicious_samples": hits[:20], "ascii_string_count": len(ascii_strings)}


def scan_incremental_updates(data: bytes, findings: list[Finding]) -> dict[str, Any]:
    eof_count = data.count(b"%%EOF")
    startxref_count = data.count(b"startxref")
    prev_count = len(re.findall(rb"/Prev\s+\d+", data))
    if eof_count > 1 or startxref_count > 1 or prev_count:
        findings.append(
            Finding(
                severity="medium",
                category="structure",
                title="Incremental update markers detected",
                evidence=f"%%EOF={eof_count}, startxref={startxref_count}, /Prev={prev_count}",
                details={"eof_count": eof_count, "startxref_count": startxref_count, "prev_count": prev_count},
            )
        )
    return {"eof_count": eof_count, "startxref_count": startxref_count, "prev_count": prev_count}


def external_tool_status() -> dict[str, Any]:
    tools = {}
    for name in ("exiftool", "qpdf", "pdfinfo", "mutool"):
        path = shutil.which(name)
        tools[name] = {"available": bool(path), "path": path}
    return tools


def run_optional_tool(tool: str, args: list[str], timeout: int = 20) -> dict[str, Any]:
    if not shutil.which(tool):
        return {"available": False}
    try:
        proc = subprocess.run(
            [tool, *args],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
    except Exception as exc:  # noqa: BLE001
        return {"available": True, "error": str(exc)}
    return {
        "available": True,
        "returncode": proc.returncode,
        "stdout_preview": proc.stdout[:4000],
        "stderr_preview": proc.stderr[:2000],
    }


def summarize_findings(findings: list[Finding]) -> dict[str, int]:
    order = ["high", "medium", "low", "info"]
    return {sev: sum(1 for f in findings if f.severity == sev) for sev in order}


def audit_pdf(path: Path, run_tools: bool = True) -> dict[str, Any]:
    data = path.read_bytes()
    findings: list[Finding] = []
    if not data.startswith(b"%PDF-"):
        findings.append(
            Finding(
                severity="high",
                category="file",
                title="File does not start with a PDF header",
                evidence=ascii_preview(data[:80]),
            )
        )

    objects = parse_objects(data)
    if not objects:
        findings.append(
            Finding(
                severity="high",
                category="structure",
                title="No classic PDF objects found by raw scanner",
                evidence="The file may be malformed, encrypted, linearized in an unusual way, or use structures this script cannot parse.",
            )
        )

    metadata = extract_metadata(objects, findings)
    add_token_findings(objects, ACTION_TOKENS, "high", "actions", findings)
    add_token_findings(objects, EMBEDDED_TOKENS, "high", "embedded-files", findings)
    add_token_findings(objects, FORM_TOKENS, "medium", "forms", findings)
    add_token_findings(objects, LAYER_TOKENS, "medium", "layers", findings)
    add_token_findings(objects, STRUCTURE_TOKENS, "low", "structure", findings)
    annotation_flags(objects, findings)
    scan_extgstate(objects, findings)
    stream_summary = scan_content_streams(objects, findings)
    raw_strings = scan_raw_strings(data, findings)
    incremental = scan_incremental_updates(data, findings)

    encrypted = b"/Encrypt" in data
    if encrypted:
        findings.append(
            Finding(
                severity="medium",
                category="structure",
                title="Encryption marker detected",
                evidence="/Encrypt appears in the PDF bytes; hidden-content checks may be incomplete without the password.",
            )
        )

    tools = external_tool_status()
    optional_outputs: dict[str, Any] = {}
    if run_tools:
        optional_outputs["pdfinfo"] = run_optional_tool("pdfinfo", [str(path)])
        optional_outputs["exiftool"] = run_optional_tool("exiftool", ["-a", "-G1", "-s", str(path)])
        optional_outputs["qpdf_check"] = run_optional_tool("qpdf", ["--check", str(path)])

    report = {
        "audited_at": now_iso(),
        "file": {
            "path": str(path),
            "name": path.name,
            "size_bytes": len(data),
            "sha256": sha256_file(path),
            "pdf_header": data[:16].decode("latin-1", "replace"),
        },
        "summary": {
            "object_count": len(objects),
            "stream_count": sum(1 for obj in objects if obj.stream is not None),
            "decoded_stream_count": stream_summary["decoded_streams"],
            "undecoded_stream_count": stream_summary["undecoded_streams"],
            "encrypted_marker": encrypted,
            "finding_counts": summarize_findings(findings),
        },
        "metadata": metadata,
        "incremental_updates": incremental,
        "raw_strings": raw_strings,
        "content_streams": stream_summary,
        "external_tools": tools,
        "optional_tool_outputs": optional_outputs,
        "findings": [f.to_dict() for f in sorted(findings, key=finding_sort_key)],
        "limitations": [
            "This is a best-effort static audit, not a proof that no hidden content exists.",
            "Unsupported stream filters, encryption, malformed files, object streams, and viewer-specific behavior can hide content from this script.",
            "For sensitive PDFs, combine this report with qpdf/exiftool/pdfinfo, rendered-page review, OCR comparison, and manual inspection of redactions.",
        ],
    }
    return report


def finding_sort_key(finding: Finding) -> tuple[int, str, str]:
    sev_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    return (sev_order.get(finding.severity, 9), finding.category, finding.title)


def markdown_report(report: dict[str, Any]) -> str:
    counts = report["summary"]["finding_counts"]
    lines = [
        "# PDF Hidden Content Audit",
        "",
        f"- File: `{report['file']['path']}`",
        f"- Size: {report['file']['size_bytes']} bytes",
        f"- SHA-256: `{report['file']['sha256']}`",
        f"- Audited at: {report['audited_at']}",
        f"- Objects: {report['summary']['object_count']}",
        f"- Streams: {report['summary']['stream_count']} ({report['summary']['decoded_stream_count']} decoded, {report['summary']['undecoded_stream_count']} undecoded)",
        f"- Findings: high={counts['high']}, medium={counts['medium']}, low={counts['low']}, info={counts['info']}",
        "",
        "## Findings",
        "",
    ]
    if not report["findings"]:
        lines.extend(
            [
                "No metadata or hidden-content signals were detected by the built-in static checks.",
                "",
                "This does not prove absence. Use full parser tools and render/OCR review for sensitive files.",
                "",
            ]
        )
    else:
        for idx, finding in enumerate(report["findings"], 1):
            obj = f" ({finding.get('object_ref')})" if finding.get("object_ref") else ""
            lines.append(f"{idx}. **{finding['severity'].upper()} - {finding['category']} - {finding['title']}**{obj}")
            lines.append(f"   Evidence: {finding['evidence']}")
            if finding.get("details"):
                lines.append(f"   Details: `{json.dumps(finding['details'], ensure_ascii=False)}`")
            lines.append("")

    tools = report["external_tools"]
    lines.extend(["## External Tool Availability", ""])
    for name, info in tools.items():
        status = info.get("path") or "not found"
        lines.append(f"- {name}: {status}")
    lines.append("")

    samples = report["content_streams"].get("literal_string_samples") or []
    if samples:
        lines.extend(["## Decoded Stream Text Samples", ""])
        for item in samples[:10]:
            lines.append(f"- {item['object_ref']}: " + "; ".join(f"`{s}`" for s in item["samples"][:5]))
        lines.append("")

    lines.extend(["## Limitations", ""])
    for item in report["limitations"]:
        lines.append(f"- {item}")
    lines.append("")
    return "\n".join(lines)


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
