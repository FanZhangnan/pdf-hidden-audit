"""PDF Hidden Audit — Gradio demo for Hugging Face Spaces.

Wraps pdf_hidden_audit.audit_pdf in a drag-and-drop web UI.
Deliberately does NOT use web.py (its install endpoint runs subprocess/sudo
and must never be exposed publicly). External tools and OCR are disabled
and hidden text is found by rendering pages with PDFium.
"""

from __future__ import annotations

import json
from pathlib import Path

import gradio as gr
import spaces

from pdf_hidden_audit.audit import audit_pdf, markdown_report

MAX_BYTES = 25 * 1024 * 1024  # 25 MB upload cap

VERDICT_LABELS = {
    "block_ai_upload": "🔴 不要直接上传给 AI / Do NOT feed this PDF to AI",
    "review_before_ai_upload": "🟡 上传前请先人工检查 / Review before uploading to AI",
    "no_prompt_injection_detected": "🟢 未发现提示词注入信号 / No prompt-injection signals found",
}


@spaces.GPU(duration=30)
def run_audit(pdf_file) -> tuple[str, str, str]:
    if pdf_file is None:
        return "请先上传一个 PDF / Please upload a PDF first.", "", ""
    try:
        path = Path(pdf_file)
        if path.stat().st_size > MAX_BYTES:
            return "文件超过 25 MB 限制 / File exceeds the 25 MB limit.", "", ""
        with path.open("rb") as uploaded:
            if b"%PDF-" not in uploaded.read(1024):
                return "文件缺少 PDF 文件头 / This file has no PDF header.", "", ""
        report = audit_pdf(
            path,
            run_tools=False,   # no external binaries on Spaces
            ocr=False,         # OCR disabled in the hosted demo
            redact_evidence=False,
        )
    except Exception as exc:  # malformed PDFs shouldn't crash the demo
        return f"解析失败 / Failed to parse this file: {exc}", "", ""

    inj = report.get("ai_prompt_injection", {})
    verdict_key = inj.get("verdict") or report.get("overall_risk", "")
    headline = VERDICT_LABELS.get(verdict_key, f"判定 / Verdict: {verdict_key}")
    if inj.get("summary"):
        headline += f"\n\n{inj['summary']}"
    text_layer = report["text_layer"]
    if text_layer["hidden_segments"]:
        headline += "\n\n**页面上看不见、但 AI 能读到的文字 / Text people cannot see but AI can read:**\n"
        for segment in text_layer["hidden_segments"][:8]:
            excerpt = segment["text"][:160].replace("`", "'")
            headline += f"\n- 第 {segment['page_number']} 页 / Page {segment['page_number']}: `{excerpt}`"
    if not text_layer["available"] or text_layer["truncated"]:
        headline += (
            f"\n\n⚠️ 隐藏文字检查未覆盖全部页面 / Hidden-text check is incomplete: "
            f"{text_layer['pages_scanned']}/{text_layer['page_count']}"
        )
    counts = report["summary"]["finding_counts"]
    headline += (
        f"\n\n文件结构分（图层、脚本、裁剪等技术信号，和上面的结论分开算）/ Structural score, separate from the verdict above: {report.get('risk_score', 'n/a')} · "
        f"high={counts['high']} medium={counts['medium']} "
        f"low={counts['low']} info={counts['info']}"
    )
    md = markdown_report(report)
    raw = json.dumps(report, ensure_ascii=False, indent=2, default=str)
    return headline, md, raw


with gr.Blocks(title="PDF Hidden Audit", delete_cache=(300, 300)) as demo:
    gr.Markdown(
        "# 🕵️ PDF Hidden Audit\n"
        "检测 PDF 里藏给 AI 的提示词注入与隐藏内容（隐形文字、白字、隐藏图层、"
        "元数据、JS 动作、旧版本残留等）。\n\n"
        "Detects prompt injection and hidden content aimed at AI assistants, "
        "RAG pipelines and agents — before you upload a PDF to them.\n\n"
        "托管版关闭 OCR，不检查纯扫描图片中的文字。未检出信号不等于安全。\n\n"
        "隐私提示：文件在服务器上解析，临时上传缓存会定期清理；报告可能包含原文片段。"
        "敏感文件请使用[本地版本](https://github.com/FanZhangnan/pdf-hidden-audit)。\n"
        "OCR is disabled; image-only text is outside the hosted scan coverage. "
        "Uploads are parsed server-side and temporary files are periodically cleaned; "
        "for sensitive documents [run the tool locally](https://github.com/FanZhangnan/pdf-hidden-audit)."
    )
    gr.Markdown(
        "**先登录再用：** [登录或免费注册 Hugging Face](https://huggingface.co/login)，每天可用额度更多。"
        "提示 quota exceeded 就是当天额度用完了，可以换成下面的本地版。\n\n"
        "**Sign in first:** a [free Hugging Face account](https://huggingface.co/login) gets a larger daily quota."
    )
    with gr.Accordion("免费下载到自己电脑，不限次数，文件不上传 / Free local version, no quota, no upload", open=False):
        gr.Markdown(
            "需要 Python 3.9 或更高版本。在终端依次运行 / Requires Python 3.9+. Run in a terminal:\n\n"
            "```bash\n"
            "python3 -m pip install \"pdf-hidden-audit[render] @ "
            "https://github.com/FanZhangnan/pdf-hidden-audit/archive/refs/heads/main.zip\"\n"
            "python3 -m pdf_hidden_audit web\n"
            "```\n\n"
            "然后在浏览器打开 / Then open http://127.0.0.1:8765\n\n"
            "[查看源码 / Source code](https://github.com/FanZhangnan/pdf-hidden-audit)"
        )
    pdf_in = gr.File(label="拖入 PDF / Drop a PDF here", file_types=[".pdf"], type="filepath")
    btn = gr.Button("开始检测 / Audit", variant="primary")
    verdict_out = gr.Markdown(label="结论 / Verdict")
    with gr.Accordion("完整报告 / Full report (Markdown)", open=False):
        report_out = gr.Markdown()
    with gr.Accordion("原始 JSON / Raw JSON", open=False):
        json_out = gr.Code(language="json")
    btn.click(run_audit, inputs=pdf_in, outputs=[verdict_out, report_out, json_out], api_name="audit_pdf")

demo.queue(max_size=16, default_concurrency_limit=1)

if __name__ == "__main__":
    demo.launch(ssr_mode=False, max_file_size="25mb")
