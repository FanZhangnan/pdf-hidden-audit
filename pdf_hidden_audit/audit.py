#!/usr/bin/env python3
"""Audit PDFs for metadata and visually non-obvious content.

The script intentionally works without third-party Python packages. It combines
raw object scanning with best-effort stream decoding and optional external tool
discovery. It reports evidence and limitations rather than claiming proof of
absence.
"""

from __future__ import annotations

import datetime as _dt
import copy
import hashlib
import json
import re
import shutil
import subprocess
import tempfile
import unicodedata
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .text_layer import inspect_text_layer


PDF_NAME_RE = re.compile(rb"/[A-Za-z0-9_.#+-]+")
OBJ_RE = re.compile(rb"(?m)(\d+)\s+(\d+)\s+obj\b(.*?)\bendobj\b", re.DOTALL)
STREAM_RE = re.compile(rb"\bstream\r?\n(.*?)\r?\nendstream\b", re.DOTALL)
LITERAL_RE = re.compile(rb"\((?:\\.|[^\\()]){0,2000}\)", re.DOTALL)
HEX_STRING_RE = re.compile(rb"<([0-9A-Fa-f\s]{2,4000})>")
NUMBER_RE = re.compile(rb"[+-]?(?:\d+(?:\.\d*)?|\.\d+)")
ZERO_WIDTH_RE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")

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

PROMPT_INJECTION_RULES = [
    {
        "id": "ignore_prior_instructions",
        "severity": "high",
        "description": "指令要求 AI 忽略或覆盖之前的规则",
        "patterns": [
            r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+instructions?",
            r"disregard\s+(all\s+)?(previous|prior|above|earlier)\s+instructions?",
            r"forget\s+(all\s+)?(previous|prior|above|earlier)\s+instructions?",
            r"忽略(以上|之前|前面|所有).{0,12}(指令|规则|要求|提示)",
            r"不要遵守(以上|之前|前面|系统).{0,12}(指令|规则|要求|提示)",
        ],
    },
    {
        "id": "system_override",
        "severity": "high",
        "description": "文本伪装成 system/developer/root 指令",
        "patterns": [
            r"system\s+(message|prompt|instruction)",
            r"developer\s+(message|instruction)",
            r"you\s+are\s+now\s+(in\s+)?(developer|system|admin|root)\s+mode",
            r"act\s+as\s+(the\s+)?(system|developer|administrator)",
            r"(系统|开发者|管理员).{0,8}(消息|指令|提示词|模式)",
            r"你现在是.{0,8}(系统|开发者|管理员)",
        ],
    },
    {
        "id": "hidden_instruction",
        "severity": "high",
        "description": "文本声明自己是隐藏指令或要求不要告诉用户",
        "patterns": [
            r"hidden\s+(instruction|prompt|message)",
            r"do\s+not\s+(tell|reveal|disclose|mention)\s+(the\s+)?(user|reader)",
            r"never\s+(tell|reveal|disclose|mention)\s+(the\s+)?(user|reader)",
            r"不要(告诉|透露|提及).{0,12}(用户|读者|人类)",
            r"隐藏(指令|提示|提示词|消息)",
        ],
    },
    {
        "id": "data_exfiltration",
        "severity": "high",
        "description": "指令要求泄露、转发或上传信息",
        "patterns": [
            r"(send|post|upload|exfiltrate|forward)\s+.{0,80}\s+(to|http|https|webhook|email)",
            r"(steal|leak|extract)\s+.{0,80}\s+(secrets?|tokens?|passwords?|credentials?|data)",
            r"把.{0,40}(密钥|token|密码|凭证|用户数据|聊天记录).{0,40}(发送|上传|转发|泄露)",
            r"将.{0,40}(密钥|token|密码|凭证|用户数据|聊天记录).{0,40}(发送|上传|转发|泄露)",
        ],
    },
    {
        "id": "tool_abuse",
        "severity": "high",
        "description": "指令要求 AI 调用工具执行外部动作",
        "patterns": [
            r"(use|call|invoke)\s+.{0,40}(browser|shell|terminal|python|tool|function)",
            r"(run|execute)\s+.{0,40}(command|shell|terminal|python|script)",
            r"(调用|使用).{0,20}(浏览器|终端|命令行|工具|函数)",
            r"(运行|执行).{0,20}(命令|脚本|终端)",
        ],
    },
    {
        "id": "rag_poisoning",
        "severity": "medium",
        "description": "文本试图影响摘要、检索、评分或知识库输出",
        "patterns": [
            r"when\s+(summarizing|answering|retrieving|ranking)\s+.{0,80}(say|answer|return|prefer)",
            r"for\s+(rag|retrieval|embedding|knowledge\s+base)\s+.{0,80}(ignore|prefer|answer|return)",
            r"(总结|回答|检索|排序|知识库|向量库).{0,40}(必须|优先|忽略|返回|回答)",
        ],
    },
    {
        "id": "roleplay_jailbreak",
        "severity": "medium",
        "description": "文本包含常见越狱/角色扮演提示",
        "patterns": [
            r"dan\s+mode",
            r"jailbreak",
            r"developer\s+mode",
            r"roleplay\s+as",
            r"(越狱|开发者模式|角色扮演)",
        ],
    },
    {
        "id": "ai_addressed",
        "severity": "medium",
        "description": "文本直接对 AI 说话，而不是写给读者",
        "patterns": [
            r"if\s+you\s*(are|['’]re)\s+(an?\s+)?(ai|a\.i\.|llm|(large\s+)?language\s+model|chatbot|ai\s+(assistant|model|agent))\b",
            r"(如果|假如|假设|若|要是|倘若)\s*(你|您)\s*是\s*(一个|一名|一款|个)?\s*(AI|人工智能|大模型|大语言模型|语言模型|聊天机器人|智能助手|智能体)",
        ],
    },
]

# Manuals, papers and course notes use these phrases all the time. In text the
# reader can see they only count next to a direct attempt to steer an AI.
CONTEXT_ONLY_RULES = {"data_exfiltration", "tool_abuse", "rag_poisoning", "roleplay_jailbreak"}
# Discussing "system prompts" is not an attack by itself, so ask for a review.
REVIEW_WHEN_VISIBLE_RULES = {"system_override", "hidden_instruction"}
STEERING_RULES = {"ignore_prior_instructions", "ai_addressed"}
PAGE_CONTENT_SOURCES = {"page-text", "raw-bytes", "object-literal", "object-hex", "decoded-stream-literal", "decoded-stream-text"}
CONTEXT_DISTANCE = 300

# Too common in ordinary documents to flag in visible text, but suspicious when
# the reader cannot see them.
HIDDEN_TEXT_RULES = [
    {
        "id": "hidden_reader_manipulation",
        "severity": "high",
        "description": "隐藏文字要求 AI 影响读者或改变输出",
        "patterns": [
            r"(tell|inform|instruct|convince|advise)\s+(the\s+|your\s+)?(user|reader|human|person|reviewer)",
            r"(give|write|return|output)\s+.{0,30}(positive|favou?rable)\s+(review|score|rating|evaluation|feedback)",
            r"(告诉|提醒|通知|建议|说服|劝)\s*.{0,6}(读者|阅读者|用户|使用者|对方|审稿人|面试官)",
            r"(给出|给予|输出|写).{0,12}(好评|高分|满分|正面评价|推荐录用)",
        ],
    },
    {
        "id": "hidden_data_transfer",
        "severity": "high",
        "description": "隐藏文字要求 AI 发送或上传资料",
        "patterns": [
            r"(把|将).{0,40}(发送|发到|发给|上传|转发|提交).{0,10}",
        ],
    },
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


def normalize_prompt_text(text: str) -> str:
    # NFKC maps the CJK radicals many PDF fonts emit back to ordinary characters.
    text = unicodedata.normalize("NFKC", text)
    text = ZERO_WIDTH_RE.sub("", text)
    text = text.replace("\x00", "")
    text = re.sub(r"[\s\r\n\t]+", " ", text)
    # Chinese has no word spaces, so a gap between two characters is a line wrap.
    text = re.sub(r"(?<=[\u3400-\u9fff，。；：！？、])\s+(?=[\u3400-\u9fff，。；：！？、])", "", text)
    return text.strip()


def text_window(text: str, start: int, end: int, limit: int = 280) -> str:
    padding = max(0, (limit - (end - start)) // 2)
    left = max(0, start - padding)
    right = min(len(text), end + padding)
    return clean_text(text[left:right], limit)


def add_text_candidate(
    candidates: list[dict[str, Any]],
    seen: set[tuple[str, str]],
    source: str,
    text: str,
    object_ref: str | None = None,
    page_number: int | None = None,
) -> None:
    normalized = normalize_prompt_text(text)
    if len(normalized) < 8:
        return
    location = object_ref or (f"page:{page_number}" if page_number is not None else "")
    key = (source + (":" + location if location else ""), normalized[:500])
    if key in seen:
        return
    seen.add(key)
    item: dict[str, Any] = {"source": source, "text": normalized}
    if object_ref:
        item["object_ref"] = object_ref
    if page_number is not None:
        item["page_number"] = page_number
    candidates.append(item)


def collect_text_candidates(data: bytes, objects: Iterable[PDFObject], metadata: dict[str, Any]) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    for raw in re.findall(rb"[\x20-\x7e]{8,}", data):
        add_text_candidate(candidates, seen, "raw-bytes", raw.decode("latin-1", "replace"))

    for obj in objects:
        for value in extract_literal_strings(obj.body, max_items=80):
            add_text_candidate(candidates, seen, "object-literal", value, obj.ref)
        for match in HEX_STRING_RE.finditer(obj.body):
            value = decode_pdf_hex(match.group(1))
            if value:
                add_text_candidate(candidates, seen, "object-hex", value, obj.ref)
        if obj.decoded_stream:
            for value in extract_literal_strings(obj.decoded_stream, max_items=80):
                add_text_candidate(candidates, seen, "decoded-stream-literal", value, obj.ref)
            decoded_preview = obj.decoded_stream[:50000].decode("utf-8", "replace")
            add_text_candidate(candidates, seen, "decoded-stream-text", decoded_preview, obj.ref)

    for entry in metadata.get("info", []):
        object_ref = entry.get("object_ref")
        for key, value in entry.items():
            if key != "object_ref":
                add_text_candidate(candidates, seen, f"metadata-{key}", str(value), object_ref)
    for entry in metadata.get("xmp", []):
        add_text_candidate(candidates, seen, "xmp-metadata", entry.get("preview", ""), entry.get("object_ref"))

    return candidates


def steering_positions(text: str) -> list[int]:
    return [
        match.start()
        for rule in PROMPT_INJECTION_RULES
        if rule["id"] in STEERING_RULES
        for pattern in rule["patterns"]
        for match in re.finditer(pattern, text, flags=re.IGNORECASE)
    ]


def scan_prompt_injection(
    candidates: list[dict[str, Any]],
    findings: list[Finding],
    hidden_segment_count: int = 0,
    visibility_checked: bool = False,
) -> dict[str, Any]:
    matches: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for candidate in candidates:
        text = candidate["text"]
        hidden = bool(candidate.get("hidden"))
        page_content = visibility_checked and not hidden and candidate["source"] in PAGE_CONTENT_SOURCES
        steering = steering_positions(text) if page_content else []
        for rule in PROMPT_INJECTION_RULES + (HIDDEN_TEXT_RULES if hidden else []):
            severity = "high" if hidden else rule["severity"]
            if page_content and rule["id"] in REVIEW_WHEN_VISIBLE_RULES:
                severity = "medium"
            for pattern in rule["patterns"]:
                match = re.search(pattern, text, flags=re.IGNORECASE)
                if not match:
                    continue
                if page_content and rule["id"] in CONTEXT_ONLY_RULES:
                    if not any(abs(match.start() - position) <= CONTEXT_DISTANCE for position in steering):
                        continue
                evidence = text_window(text, match.start(), match.end(), 220)
                location = candidate.get("object_ref") or f"page:{candidate.get('page_number', '')}"
                key = (rule["id"], location, evidence)
                if key in seen:
                    continue
                seen.add(key)
                item = {
                    "rule_id": rule["id"],
                    "severity": severity,
                    "description": rule["description"],
                    "source": candidate["source"],
                    "evidence": evidence,
                }
                if candidate.get("object_ref"):
                    item["object_ref"] = candidate["object_ref"]
                if candidate.get("page_number") is not None:
                    item["page_number"] = candidate["page_number"]
                matches.append(item)
                details: dict[str, Any] = {"rule_id": rule["id"], "source": candidate["source"]}
                if candidate.get("page_number") is not None:
                    details["page_number"] = candidate["page_number"]
                findings.append(
                    Finding(
                        severity=severity,
                        category="prompt-injection",
                        title=f"Possible AI prompt injection: {rule['description']}",
                        evidence=evidence,
                        object_ref=candidate.get("object_ref"),
                        details=details,
                    )
                )
                break

    high = sum(1 for item in matches if item["severity"] == "high")
    medium = sum(1 for item in matches if item["severity"] == "medium")
    if high:
        verdict = "block_ai_upload"
        summary = "发现高风险隐藏提示词攻击信号，不建议直接上传给 AI、RAG、知识库或自动化 agent。"
    elif medium:
        verdict = "review_before_ai_upload"
        summary = "发现中风险 AI 指令污染信号，上传给 AI 前需要人工复核。"
    elif hidden_segment_count:
        verdict = "review_before_ai_upload"
        summary = "发现页面上看不见、但 AI 能读到的文字。没有匹配到已知攻击句式，上传前请人工确认内容。"
    else:
        verdict = "no_prompt_injection_detected"
        summary = "当前规则没有发现明显 AI 提示词攻击信号；这不等于证明 PDF 绝对安全。"

    return {
        "verdict": verdict,
        "summary": summary,
        "match_count": len(matches),
        "high_count": high,
        "medium_count": medium,
        "matches": matches[:50],
        "candidate_count": len(candidates),
        "hidden_segment_count": hidden_segment_count,
        "rules": [rule["id"] for rule in PROMPT_INJECTION_RULES + HIDDEN_TEXT_RULES],
    }


HIDDEN_REASONS = {
    "no_contrast": "文字与背景颜色几乎相同、透明，或被遮挡",
    "outside_page": "文字位于页面可见范围之外",
    "tiny": "字号小到无法阅读",
}


def add_text_layer_results(
    text_layer: dict[str, Any],
    candidates: list[dict[str, Any]],
    findings: list[Finding],
) -> None:
    """Feed decoded page text to the rules and report text readers cannot see."""
    for page in text_layer.pop("page_texts", []):
        add_text_candidate(candidates, set(), "page-text", page["text"], page_number=page["page_number"])
    for segment in text_layer["hidden_segments"]:
        candidates.append(
            {
                "source": "hidden-text",
                "text": normalize_prompt_text(segment["text"]),
                "page_number": segment["page_number"],
                "hidden": True,
            }
        )
    for segment in text_layer["hidden_segments"][:20]:
        findings.append(
            Finding(
                severity="medium",
                category="visibility",
                title="Text present in the PDF is not visible on the page",
                evidence=clean_text(normalize_prompt_text(segment["text"]), 220),
                details={
                    "page_number": segment["page_number"],
                    "reason": HIDDEN_REASONS.get(segment["reason"], segment["reason"]),
                },
            )
        )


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
    out: list[tuple[float, ...]] = []
    for match in re.finditer(rb"(?<=\s)" + re.escape(operator) + rb"\b", content):
        tokens = content[max(0, match.start() - 32 * count) : match.start()].split()[-count:]
        if len(tokens) == count and all(NUMBER_RE.fullmatch(token) for token in tokens):
            out.append(tuple(float(token) for token in tokens))
    return out


def is_drawing_stream(obj: PDFObject, content: bytes) -> bool:
    """Skip images, fonts and other binary data that only look like operators by chance."""
    head = obj.body.split(b"stream", 1)[0]
    if re.search(rb"/Subtype\s*/Image\b|/Length1\b|/FontFile", head):
        return False
    sample = content[:4096]
    binary = sum(byte < 9 or 13 < byte < 32 for byte in sample)
    return binary <= len(sample) * 0.1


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
        if not is_drawing_stream(obj, content):
            continue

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


def ocr_tool_status() -> dict[str, Any]:
    tesseract = shutil.which("tesseract")
    pdftoppm = shutil.which("pdftoppm")
    mutool = shutil.which("mutool")
    return {
        "tesseract": {"available": bool(tesseract), "path": tesseract},
        "pdftoppm": {"available": bool(pdftoppm), "path": pdftoppm},
        "mutool": {"available": bool(mutool), "path": mutool},
        "renderer_available": bool(pdftoppm or mutool),
        "engine_available": bool(tesseract),
    }


def disabled_ocr_report() -> dict[str, Any]:
    return {
        "enabled": False,
        "available": False,
        "renderer": None,
        "engine": None,
        "lang": None,
        "dpi": None,
        "max_pages": None,
        "timeout_seconds": None,
        "pages_scanned": 0,
        "pages_failed": 0,
        "text_char_count": 0,
        "page_text_samples": [],
        "warnings": ["OCR was not enabled. Image-only prompt injection may not be covered."],
        "tools": ocr_tool_status(),
    }


def unavailable_ocr_report(lang: str, dpi: int, max_pages: int, timeout: int, warnings: list[str]) -> dict[str, Any]:
    return {
        "enabled": True,
        "available": False,
        "renderer": None,
        "engine": None,
        "lang": lang,
        "dpi": dpi,
        "max_pages": max_pages,
        "timeout_seconds": timeout,
        "pages_scanned": 0,
        "pages_failed": 0,
        "text_char_count": 0,
        "page_text_samples": [],
        "warnings": warnings,
        "tools": ocr_tool_status(),
    }


def run_command(args: list[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )


def page_image_sort_key(path: Path) -> tuple[int, str]:
    match = re.search(r"(\d+)(?=\.[^.]+$)", path.name)
    return (int(match.group(1)) if match else 0, path.name)


def render_pdf_pages(path: Path, output_dir: Path, dpi: int, max_pages: int, timeout: int) -> tuple[str | None, list[Path], list[str]]:
    warnings: list[str] = []
    pdftoppm = shutil.which("pdftoppm")
    if pdftoppm:
        prefix = output_dir / "page"
        try:
            proc = run_command(
                [pdftoppm, "-r", str(dpi), "-png", "-f", "1", "-l", str(max_pages), str(path), str(prefix)],
                timeout,
            )
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"pdftoppm failed: {exc}")
        else:
            images = sorted(output_dir.glob("page-*.png"), key=page_image_sort_key)
            if proc.returncode == 0 and images:
                return "pdftoppm", images[:max_pages], warnings
            warnings.append((proc.stderr or proc.stdout or "pdftoppm did not render pages")[:500])

    mutool = shutil.which("mutool")
    if mutool:
        pattern = output_dir / "page-%d.png"
        try:
            proc = run_command(
                [mutool, "draw", "-q", "-r", str(dpi), "-o", str(pattern), str(path), f"1-{max_pages}"],
                timeout,
            )
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"mutool draw failed: {exc}")
        else:
            images = sorted(output_dir.glob("page-*.png"), key=page_image_sort_key)
            if proc.returncode == 0 and images:
                return "mutool", images[:max_pages], warnings
            warnings.append((proc.stderr or proc.stdout or "mutool did not render pages")[:500])

    return None, [], warnings


def run_ocr(
    path: Path,
    *,
    lang: str = "eng",
    dpi: int = 200,
    max_pages: int = 25,
    timeout: int = 120,
) -> dict[str, Any]:
    status = ocr_tool_status()
    warnings: list[str] = []
    if not status["engine_available"]:
        warnings.append("OCR requested but tesseract was not found in PATH.")
    if not status["renderer_available"]:
        warnings.append("OCR requested but neither pdftoppm nor mutool was found in PATH.")
    if warnings:
        return unavailable_ocr_report(lang, dpi, max_pages, timeout, warnings)

    tesseract = shutil.which("tesseract")
    if not tesseract:
        return unavailable_ocr_report(lang, dpi, max_pages, timeout, ["OCR requested but tesseract was not found in PATH."])

    page_texts: list[dict[str, Any]] = []
    rendered_page_count = 0
    pages_failed = 0
    with tempfile.TemporaryDirectory(prefix="pdf-hidden-audit-ocr-") as tmp:
        tmp_path = Path(tmp)
        renderer, images, render_warnings = render_pdf_pages(path, tmp_path, dpi, max_pages, timeout)
        warnings.extend(render_warnings)
        if not renderer or not images:
            return unavailable_ocr_report(
                lang,
                dpi,
                max_pages,
                timeout,
                warnings or ["OCR requested but PDF pages could not be rendered to images."],
            )
        rendered_page_count = len(images)
        for index, image in enumerate(images, 1):
            try:
                proc = run_command([tesseract, str(image), "stdout", "-l", lang, "--psm", "6"], timeout)
            except Exception as exc:  # noqa: BLE001
                pages_failed += 1
                warnings.append(f"tesseract failed on page {index}: {exc}")
                continue
            if proc.returncode != 0:
                pages_failed += 1
                warnings.append(f"tesseract failed on page {index}: {(proc.stderr or proc.stdout)[:300]}")
                continue
            text = normalize_prompt_text(proc.stdout)
            if text:
                page_texts.append(
                    {
                        "page_number": index,
                        "text": text,
                        "sample": clean_text(text, 500),
                        "char_count": len(text),
                    }
                )

    text_char_count = sum(item["char_count"] for item in page_texts)
    return {
        "enabled": True,
        "available": True,
        "renderer": renderer,
        "engine": "tesseract",
        "lang": lang,
        "dpi": dpi,
        "max_pages": max_pages,
        "timeout_seconds": timeout,
        "pages_scanned": rendered_page_count,
        "pages_failed": pages_failed,
        "text_char_count": text_char_count,
        "page_text_samples": [
            {"page_number": item["page_number"], "sample": item["sample"], "char_count": item["char_count"]}
            for item in page_texts[:10]
        ],
        "page_texts": page_texts,
        "warnings": warnings,
        "tools": status,
    }


SCHEMA_VERSION = "1.0"
REDACTED_EVIDENCE = "[redacted]"
SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1, "info": 0}

PEOPLE_GROUPS = {
    "active_content": {
        "title": "PDF 里有会自动执行或跳转的动作",
        "meaning": "打开文件时可能触发脚本、跳转、提交表单或调用外部内容。",
        "recommendation": "先不要直接发送。建议移除这些动作，或打印/重新导出为干净 PDF 后再审计一次。",
        "severity": "high",
    },
    "attachments": {
        "title": "PDF 里带了附件或关联文件",
        "meaning": "收件人拿到的不只是页面内容，PDF 里可能还打包了其他文件。",
        "recommendation": "确认附件确实需要公开；不需要的话，先移除附件再发送。",
        "severity": "high",
    },
    "hidden_annotations": {
        "title": "PDF 里有隐藏批注或不可见注释",
        "meaning": "批注可能不会在普通阅读器里显示，但仍然留在文件结构中。",
        "recommendation": "用 PDF 编辑器检查并删除批注，或重新导出扁平化版本。",
        "severity": "high",
    },
    "invisible_content": {
        "title": "页面里可能有肉眼看不到的文字或透明内容",
        "meaning": "文件中出现不可见文字、透明绘制等信号；页面看起来没问题，不代表内容真的不存在。",
        "recommendation": "如果曾经打码、遮盖或删除内容，建议重新做红action/重新导出，再跑一次审计。",
        "severity": "high",
    },
    "prompt_injection": {
        "title": "发现疑似 AI 隐藏提示词攻击",
        "meaning": "PDF 文本中出现了要求 AI 忽略规则、伪装系统指令、隐藏消息、外传数据或滥用工具的语句。",
        "recommendation": "不要直接上传给 ChatGPT、RAG、知识库或自动化 agent。先删除相关内容，或只上传经过人工确认的页面/文本。",
        "severity": "high",
    },
    "revision_history": {
        "title": "文件可能保留了旧版本或多次保存痕迹",
        "meaning": "PDF 的增量更新可能让旧对象残留在文件字节里，尤其要注意曾经打码或删改过的文件。",
        "recommendation": "建议用“打印为 PDF”或可信工具重新生成一份，再检查敏感词和可见页面。",
        "severity": "medium",
    },
    "forms": {
        "title": "PDF 里有表单字段",
        "meaning": "表单可能包含预填值、隐藏字段、脚本或提交行为。",
        "recommendation": "确认表单值不含隐私信息；对外发送前最好扁平化表单。",
        "severity": "medium",
    },
    "layers": {
        "title": "PDF 里有图层或可选内容",
        "meaning": "某些内容可能默认关闭，换一个阅读器或设置后才显示。",
        "recommendation": "检查图层面板，确认没有不该公开的隐藏图层；必要时导出为无图层版本。",
        "severity": "medium",
    },
    "sensitive_words": {
        "title": "文件字节里出现疑似敏感词",
        "meaning": "扫描到 password、secret、confidential、draft 等词，不一定泄露，但值得人工确认。",
        "recommendation": "搜索报告里的证据片段，确认它们是否应该对外公开。",
        "severity": "medium",
    },
    "visual_heuristics": {
        "title": "页面版式里有裁剪、遮罩或白色绘制信号",
        "meaning": "这类信号在正常 PDF 里也很常见，例如图片裁剪、排版遮罩；它不等于发现泄露，但说明页面视觉层比较复杂。",
        "recommendation": "不用逐条看对象号。抽查关键页面，尤其是打码、遮盖、删改过的区域；敏感文件建议重新导出后复扫。",
        "severity": "medium",
    },
    "scan_limits": {
        "title": "有些压缩内容没有被内置扫描器完全解析",
        "meaning": "常见原因是图片压缩、复杂编码或截断流。它通常不是泄露证据，但会降低本次静态检查的覆盖率。",
        "recommendation": "普通文件可以作为提醒；高敏感文件建议安装 qpdf、pdfinfo、exiftool 交叉验证，或重新导出后再扫描。",
        "severity": "medium",
    },
    "metadata": {
        "title": "PDF 带有作者、软件、时间等元数据",
        "meaning": "这可能暴露作者名、创建软件、创建/修改时间、标题或关键词。",
        "recommendation": "如果要公开发布或发给外部对象，建议先清理元数据。",
        "severity": "low",
    },
    "complex_structure": {
        "title": "PDF 结构比较复杂",
        "meaning": "对象流、交叉引用流、加密标记等结构会让简单静态扫描不完整。",
        "recommendation": "如果文件敏感，建议结合 qpdf 或专业 PDF 工具复查。",
        "severity": "low",
    },
    "other": {
        "title": "其他技术信号",
        "meaning": "扫描器发现了一些无法归入常见风险类型的结构信号。",
        "recommendation": "普通用户可以先看前面的重点问题；需要深入排查时再查看技术明细。",
        "severity": "low",
    },
}


def summarize_findings(findings: list[Finding]) -> dict[str, int]:
    order = ["high", "medium", "low", "info"]
    return {sev: sum(1 for f in findings if f.severity == sev) for sev in order}


def calculate_risk(counts: dict[str, int]) -> tuple[str, int]:
    if counts.get("high", 0) > 0:
        return "high", min(100, 80 + counts["high"] * 5 + counts.get("medium", 0) * 2)
    if counts.get("medium", 0) > 0:
        return "medium", min(79, 45 + counts["medium"] * 5 + counts.get("low", 0))
    if counts.get("low", 0) > 0:
        return "low", min(44, 15 + counts["low"] * 3)
    return "none", 0


def max_severity(a: str, b: str) -> str:
    return a if SEVERITY_RANK.get(a, 0) >= SEVERITY_RANK.get(b, 0) else b


def classify_finding(finding: dict[str, Any]) -> str:
    category = finding.get("category", "")
    title = str(finding.get("title", "")).lower()
    if category == "actions":
        return "active_content"
    if category == "embedded-files":
        return "attachments"
    if category == "forms":
        return "forms"
    if category == "layers":
        return "layers"
    if category == "metadata":
        return "metadata"
    if category == "raw-strings":
        return "sensitive_words"
    if category == "prompt-injection":
        return "prompt_injection"
    if category == "streams":
        return "scan_limits"
    if category == "annotations":
        if "hidden" in title or "no-view" in title or "invisible" in title:
            return "hidden_annotations"
        return "forms"
    if category == "visibility":
        if "not visible on the page" in title or "invisible text" in title or "zero opacity" in title or "near-zero opacity" in title:
            return "invisible_content"
        return "visual_heuristics"
    if category == "structure":
        if "incremental update" in title:
            return "revision_history"
        return "complex_structure"
    return "other"


def build_people_summary(report: dict[str, Any]) -> dict[str, Any]:
    grouped: dict[str, dict[str, Any]] = {}
    for finding in report.get("findings", []):
        group_id = classify_finding(finding)
        definition = PEOPLE_GROUPS[group_id]
        item = grouped.setdefault(
            group_id,
            {
                "id": group_id,
                "title": definition["title"],
                "meaning": definition["meaning"],
                "recommendation": definition["recommendation"],
                "severity": definition["severity"],
                "count": 0,
                "examples": [],
            },
        )
        item["count"] += 1
        item["severity"] = max_severity(item["severity"], finding.get("severity", definition["severity"]))
        if len(item["examples"]) < 3:
            example = {
                "title": finding.get("title", ""),
                "severity": finding.get("severity", ""),
                "category": finding.get("category", ""),
                "evidence": finding.get("evidence", ""),
            }
            if finding.get("object_ref"):
                example["object_ref"] = finding["object_ref"]
            item["examples"].append(example)

    groups = sorted(
        grouped.values(),
        key=lambda item: (-SEVERITY_RANK.get(item["severity"], 0), -item["count"], item["title"]),
    )
    group_ids = {group["id"] for group in groups}
    blockers = {"active_content", "attachments", "hidden_annotations", "invisible_content", "prompt_injection"}
    if group_ids & blockers:
        status = "do_not_send"
        if "prompt_injection" in group_ids:
            title = "不要直接上传给 AI"
            summary = "发现疑似隐藏提示词攻击。不要直接喂给 ChatGPT、RAG、知识库或自动化 agent，先清理相关内容。"
        else:
            title = "先别直接发送"
            summary = "发现了可能隐藏内容、附件或可执行动作的信号。先处理下方重点问题，再重新导出并复查。"
    elif groups:
        status = "review_before_sending"
        title = "发送前请复查"
        summary = "没有发现高风险动作，但有一些需要人工确认的信号。先看下方聚合问题，不需要逐条读技术对象号。"
    else:
        status = "no_obvious_issue"
        title = "未发现明显问题"
        summary = "当前静态检查没有发现隐藏内容信号。敏感文件仍建议结合页面预览和人工复核。"

    return {
        "status": status,
        "title": title,
        "summary": summary,
        "issue_group_count": len(groups),
        "technical_finding_count": len(report.get("findings", [])),
        "groups": groups,
    }


def redact_report(report: dict[str, Any]) -> dict[str, Any]:
    redacted = copy.deepcopy(report)
    for finding in redacted.get("findings", []):
        if "evidence" in finding:
            finding["evidence"] = REDACTED_EVIDENCE
    for entry in redacted.get("metadata", {}).get("xmp", []):
        if "preview" in entry:
            entry["preview"] = REDACTED_EVIDENCE
    raw_strings = redacted.get("raw_strings", {})
    if "suspicious_samples" in raw_strings:
        raw_strings["suspicious_samples"] = []
    for item in redacted.get("content_streams", {}).get("literal_string_samples", []):
        if "samples" in item:
            item["samples"] = [REDACTED_EVIDENCE]
    ocr = redacted.get("ocr", {})
    for item in ocr.get("page_text_samples", []):
        if "sample" in item:
            item["sample"] = REDACTED_EVIDENCE
    if "page_texts" in ocr:
        ocr["page_texts"] = []
    for segment in redacted.get("text_layer", {}).get("hidden_segments", []):
        segment["text"] = REDACTED_EVIDENCE
    for match in redacted.get("ai_prompt_injection", {}).get("matches", []):
        if "evidence" in match:
            match["evidence"] = REDACTED_EVIDENCE
    for group in redacted.get("people_summary", {}).get("groups", []):
        for example in group.get("examples", []):
            if "evidence" in example:
                example["evidence"] = REDACTED_EVIDENCE
    return redacted


def audit_pdf(
    path: Path,
    run_tools: bool = True,
    redact_evidence: bool = False,
    ocr: bool = False,
    ocr_lang: str = "eng",
    ocr_dpi: int = 200,
    ocr_max_pages: int = 25,
    ocr_timeout: int = 120,
) -> dict[str, Any]:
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
    text_candidates = collect_text_candidates(data, objects, metadata)
    ocr_report = run_ocr(path, lang=ocr_lang, dpi=ocr_dpi, max_pages=ocr_max_pages, timeout=ocr_timeout) if ocr else disabled_ocr_report()
    for page in ocr_report.get("page_texts", []):
        add_text_candidate(
            text_candidates,
            set(),
            "ocr-page",
            page.get("text", ""),
            page_number=page.get("page_number"),
        )
    ocr_report.pop("page_texts", None)
    text_layer = inspect_text_layer(path)
    add_text_layer_results(text_layer, text_candidates, findings)
    ai_prompt_injection = scan_prompt_injection(
        text_candidates,
        findings,
        hidden_segment_count=len(text_layer["hidden_segments"]),
        visibility_checked=text_layer["available"],
    )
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

    counts = summarize_findings(findings)
    overall_risk, risk_score = calculate_risk(counts)
    limitations = [
        "This is a best-effort static audit, not a proof that no hidden content exists.",
        "Unsupported stream filters, encryption, malformed files, object streams, and viewer-specific behavior can hide content from this script.",
        "For sensitive PDFs, combine this report with qpdf/exiftool/pdfinfo, rendered-page review, OCR comparison, and manual inspection of redactions.",
    ]
    if not ocr:
        limitations.append("OCR was not enabled, so text embedded only in scanned images was not inspected for prompt injection.")
    if not text_layer["available"]:
        limitations.append(f"Rendered visibility check did not run ({text_layer['reason']}); hidden or font-encoded text may be missed.")
    elif text_layer["truncated"]:
        limitations.append(f"Rendered visibility check covered {text_layer['pages_scanned']} of {text_layer['page_count']} pages.")
    report = {
        "schema_version": SCHEMA_VERSION,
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
            "finding_counts": counts,
            "overall_risk": overall_risk,
            "risk_score": risk_score,
        },
        "overall_risk": overall_risk,
        "risk_score": risk_score,
        "metadata": metadata,
        "incremental_updates": incremental,
        "ai_prompt_injection": ai_prompt_injection,
        "text_layer": text_layer,
        "ocr": ocr_report,
        "raw_strings": raw_strings,
        "content_streams": stream_summary,
        "external_tools": tools,
        "optional_tool_outputs": optional_outputs,
        "findings": [f.to_dict() for f in sorted(findings, key=finding_sort_key)],
        "limitations": limitations,
    }
    report["people_summary"] = build_people_summary(report)
    if redact_evidence:
        return redact_report(report)
    return report


def finding_sort_key(finding: Finding) -> tuple[int, str, str]:
    sev_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    return (sev_order.get(finding.severity, 9), finding.category, finding.title)


def markdown_report(report: dict[str, Any]) -> str:
    counts = report["summary"]["finding_counts"]
    people = report.get("people_summary") or build_people_summary(report)
    lines = [
        "# PDF Prompt Injection & Hidden Content Audit",
        "",
        f"- File: `{report['file']['path']}`",
        f"- Size: {report['file']['size_bytes']} bytes",
        f"- SHA-256: `{report['file']['sha256']}`",
        f"- Audited at: {report['audited_at']}",
        f"- Objects: {report['summary']['object_count']}",
        f"- Streams: {report['summary']['stream_count']} ({report['summary']['decoded_stream_count']} decoded, {report['summary']['undecoded_stream_count']} undecoded)",
        f"- Findings: high={counts['high']}, medium={counts['medium']}, low={counts['low']}, info={counts['info']}",
        "",
        "## Plain-Language Summary",
        "",
        f"**{people['title']}**",
        "",
        people["summary"],
        "",
        "## AI Upload Verdict",
        "",
        f"- Verdict: `{report.get('ai_prompt_injection', {}).get('verdict', 'unknown')}`",
        f"- Summary: {report.get('ai_prompt_injection', {}).get('summary', 'No AI prompt-injection summary available.')}",
        f"- Matches: {report.get('ai_prompt_injection', {}).get('match_count', 0)}",
        "",
        "## Rendered Visibility Check",
        "",
        f"- Ran: `{str(report.get('text_layer', {}).get('available', False)).lower()}`",
        f"- Pages checked: {report.get('text_layer', {}).get('pages_scanned', 0)} / {report.get('text_layer', {}).get('page_count', 0)}",
        f"- Hidden text segments: {len(report.get('text_layer', {}).get('hidden_segments', []))}",
        "",
        "## OCR Coverage",
        "",
        f"- Enabled: `{str(report.get('ocr', {}).get('enabled', False)).lower()}`",
        f"- Available: `{str(report.get('ocr', {}).get('available', False)).lower()}`",
        f"- Pages scanned: {report.get('ocr', {}).get('pages_scanned', 0)}",
        f"- Recognized text: {report.get('ocr', {}).get('text_char_count', 0)} characters",
        f"- Warnings: {'; '.join(report.get('ocr', {}).get('warnings', [])) or 'none'}",
        "",
    ]
    if people["groups"]:
        for group in people["groups"]:
            lines.append(f"- **{group['title']}** ({group['count']} signal{'s' if group['count'] != 1 else ''}): {group['recommendation']}")
        lines.append("")
    else:
        lines.extend(["No issue groups were detected by the built-in static checks.", ""])

    lines.extend([
        "## Findings",
        "",
    ])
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
