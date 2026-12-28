"""Zero-dependency local Web UI for PDF Hidden Audit."""

from __future__ import annotations

import html
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .audit import audit_pdf, markdown_report, ocr_tool_status


MAX_UPLOAD_BYTES = 100 * 1024 * 1024
INSTALL_TIMEOUT_SECONDS = 1800
INSTALL_TOKEN = secrets.token_urlsafe(24)


OCR_INSTALL_COMMANDS = [
    "macOS/Homebrew: brew install tesseract poppler",
    "Ubuntu/Debian: sudo apt-get update; sudo apt-get install tesseract-ocr poppler-utils",
    "Windows/winget: winget install UB-Mannheim.TesseractOCR; winget install oschwartz10612.Poppler",
]


def display_command(step: list[str]) -> str:
    return " ".join(step)


def sudo_prefix() -> list[str]:
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return []
    return ["sudo", "-n"] if shutil.which("sudo") else []


def ocr_install_plan() -> dict[str, Any]:
    platform_id = sys.platform
    if platform_id == "darwin":
        if not shutil.which("brew"):
            return {
                "supported": False,
                "platform": "macos",
                "manager": None,
                "message": "没有检测到 Homebrew。请先安装 Homebrew，或取消 OCR 后继续普通扫描。",
                "commands": ["Install Homebrew from https://brew.sh", "brew install tesseract poppler"],
            }
        steps = [["brew", "install", "tesseract", "poppler"]]
        return {
            "supported": True,
            "platform": "macos",
            "manager": "homebrew",
            "message": "将使用 Homebrew 安装 Tesseract OCR 和 Poppler。",
            "steps": steps,
            "commands": [display_command(step) for step in steps],
        }

    if platform_id.startswith("linux"):
        prefix = sudo_prefix()
        if shutil.which("apt-get"):
            steps = [prefix + ["apt-get", "update"], prefix + ["apt-get", "install", "-y", "tesseract-ocr", "poppler-utils"]]
            return {
                "supported": True,
                "platform": "linux",
                "manager": "apt-get",
                "message": "将使用 apt-get 安装 Tesseract OCR 和 Poppler。",
                "steps": steps,
                "commands": [display_command(step) for step in steps],
            }
        if shutil.which("dnf"):
            steps = [prefix + ["dnf", "install", "-y", "tesseract", "poppler-utils"]]
            return {
                "supported": True,
                "platform": "linux",
                "manager": "dnf",
                "message": "将使用 dnf 安装 Tesseract OCR 和 Poppler。",
                "steps": steps,
                "commands": [display_command(step) for step in steps],
            }
        if shutil.which("yum"):
            steps = [prefix + ["yum", "install", "-y", "tesseract", "poppler-utils"]]
            return {
                "supported": True,
                "platform": "linux",
                "manager": "yum",
                "message": "将使用 yum 安装 Tesseract OCR 和 Poppler。",
                "steps": steps,
                "commands": [display_command(step) for step in steps],
            }
        if shutil.which("pacman"):
            steps = [prefix + ["pacman", "-Sy", "--noconfirm", "tesseract", "poppler"]]
            return {
                "supported": True,
                "platform": "linux",
                "manager": "pacman",
                "message": "将使用 pacman 安装 Tesseract OCR 和 Poppler。",
                "steps": steps,
                "commands": [display_command(step) for step in steps],
            }
        if shutil.which("apk"):
            steps = [prefix + ["apk", "add", "tesseract-ocr", "poppler-utils"]]
            return {
                "supported": True,
                "platform": "linux",
                "manager": "apk",
                "message": "将使用 apk 安装 Tesseract OCR 和 Poppler。",
                "steps": steps,
                "commands": [display_command(step) for step in steps],
            }
        return {
            "supported": False,
            "platform": "linux",
            "manager": None,
            "message": "没有检测到支持的 Linux 包管理器。",
            "commands": OCR_INSTALL_COMMANDS,
        }

    if platform_id.startswith("win"):
        if not shutil.which("winget"):
            return {
                "supported": False,
                "platform": "windows",
                "manager": None,
                "message": "没有检测到 winget。请安装 Tesseract OCR 和 Poppler，并把它们加入 PATH。",
                "commands": OCR_INSTALL_COMMANDS,
            }
        steps = [
            ["winget", "install", "--id", "UB-Mannheim.TesseractOCR", "-e", "--accept-package-agreements", "--accept-source-agreements"],
            ["winget", "install", "--id", "oschwartz10612.Poppler", "-e", "--accept-package-agreements", "--accept-source-agreements"],
        ]
        return {
            "supported": True,
            "platform": "windows",
            "manager": "winget",
            "message": "将使用 winget 安装 Tesseract OCR 和 Poppler；安装后可能需要重启终端或重新打开本工具。",
            "steps": steps,
            "commands": [display_command(step) for step in steps],
        }

    return {
        "supported": False,
        "platform": platform_id,
        "manager": None,
        "message": "当前系统暂不支持一键安装。请手动安装 tesseract 和 pdftoppm/mutool。",
        "commands": OCR_INSTALL_COMMANDS,
    }


def ocr_status_payload() -> dict[str, Any]:
    status = ocr_tool_status()
    missing: list[str] = []
    if not status.get("engine_available"):
        missing.append("tesseract")
    if not status.get("renderer_available"):
        missing.append("pdftoppm 或 mutool")
    available = not missing
    if available:
        message = "OCR 深度扫描可用。"
    else:
        message = "OCR 深度扫描不可用：当前电脑缺少 " + "、".join(missing) + "。请先安装依赖，或取消 OCR 后继续普通扫描。"
    return {
        "available": available,
        "missing": missing,
        "message": message,
        "install_commands": OCR_INSTALL_COMMANDS,
        "install_plan": ocr_install_plan(),
        "tools": status,
    }


def run_ocr_install() -> dict[str, Any]:
    before = ocr_status_payload()
    if before["available"]:
        return {"success": True, "message": "OCR 依赖已经可用。", "ocr_status": before, "install_log": []}

    plan = before["install_plan"]
    if not plan.get("supported"):
        return {"success": False, "message": plan.get("message", "当前系统不支持一键安装。"), "ocr_status": before, "install_log": []}

    logs: list[dict[str, Any]] = []
    for step in plan.get("steps", []):
        started = display_command(step)
        try:
            proc = subprocess.run(
                step,
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=INSTALL_TIMEOUT_SECONDS,
            )
        except Exception as exc:  # noqa: BLE001
            logs.append({"command": started, "returncode": None, "output_preview": str(exc)[:2000]})
            return {"success": False, "message": "OCR 自动安装失败。", "ocr_status": ocr_status_payload(), "install_log": logs}

        logs.append({"command": started, "returncode": proc.returncode, "output_preview": proc.stdout[-4000:]})
        if proc.returncode != 0:
            return {"success": False, "message": "OCR 自动安装失败。", "ocr_status": ocr_status_payload(), "install_log": logs}

    after = ocr_status_payload()
    return {
        "success": after["available"],
        "message": "OCR 安装完成。" if after["available"] else "安装命令已完成，但当前进程还没有检测到 OCR。请重启本工具后再试。",
        "ocr_status": after,
        "install_log": logs,
    }


INDEX_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>PDF Prompt Injection & Hidden Content Audit</title>
  <style>
    :root { color-scheme: light; --ink:#151a23; --muted:#647084; --line:#d9e0ea; --panel:#f6f8fb; --paper:#fff; --red:#b42318; --orange:#b85c00; --green:#087443; --blue:#155eef; --purple:#6d3fd1; }
    * { box-sizing:border-box; }
    body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; color:var(--ink); background:#f4f6f9; }
    main { max-width:1240px; margin:0 auto; padding:28px 20px 44px; }
    header { display:flex; justify-content:space-between; gap:24px; align-items:flex-end; margin-bottom:22px; }
    h1 { margin:0; font-size:30px; line-height:1.15; letter-spacing:0; }
    h2,h3,h4,p { letter-spacing:0; }
    p { color:var(--muted); line-height:1.55; }
    .kicker { margin:0 0 8px; color:var(--blue); font-weight:700; font-size:13px; text-transform:uppercase; }
    .privacy { color:var(--muted); font-size:14px; text-align:right; }
    .workspace { display:grid; grid-template-columns:minmax(320px,390px) 1fr; gap:18px; align-items:start; }
    .side, .result, .empty { background:var(--paper); border:1px solid var(--line); border-radius:8px; }
    .side { padding:18px; position:sticky; top:18px; }
    .drop { border:2px dashed #a9b6c7; background:#f8fafc; border-radius:8px; padding:34px 18px; text-align:center; transition:.15s ease; min-height:220px; display:flex; flex-direction:column; justify-content:center; }
    .drop.drag { border-color:var(--blue); background:#eef4ff; }
    .drop strong { display:block; font-size:22px; margin-bottom:8px; }
    .drop span { color:var(--muted); }
    .row { display:flex; flex-wrap:wrap; gap:10px; align-items:center; justify-content:center; margin-top:18px; }
    button, .file-label { border:1px solid var(--blue); background:var(--blue); color:#fff; border-radius:6px; padding:10px 14px; font-weight:700; cursor:pointer; min-height:40px; }
    button.secondary { background:#fff; color:var(--blue); }
    input[type=file] { display:none; }
    label.toggle { color:var(--ink); display:flex; gap:8px; align-items:center; font-size:14px; }
    .status { margin-top:14px; min-height:22px; color:var(--muted); }
    .error { margin-top:14px; color:var(--red); font-weight:700; }
    .hint { display:none; margin-top:14px; padding:12px; border:1px solid #ffd1a3; background:#fff7ed; border-radius:8px; color:#5f3300; text-align:left; font-size:14px; line-height:1.55; }
    .hint b { display:block; margin-bottom:6px; color:#7a3d00; }
    .hint code { display:block; margin-top:4px; color:#26374a; }
    .hint-actions { display:flex; flex-wrap:wrap; gap:8px; margin-top:10px; }
    .hint button { min-height:36px; padding:8px 11px; }
    .hint small { display:block; margin-top:8px; color:#7a4c16; }
    .progress { margin-top:14px; display:grid; gap:8px; text-align:left; }
    .step { border:1px solid var(--line); border-radius:8px; background:#fff; padding:10px 12px; display:flex; justify-content:space-between; gap:12px; align-items:center; color:var(--muted); }
    .step b { color:var(--ink); }
    .step.active { border-color:#8fb6ff; background:#f2f7ff; color:#174ea6; }
    .step.done { border-color:#a7d9bc; background:#f1fbf5; color:var(--green); }
    .step.warn { border-color:#ffd1a3; background:#fff7ed; color:#7a3d00; }
    .step.skip { color:#8a94a6; background:#fafbfc; }
    .checks { margin-top:16px; display:grid; gap:8px; }
    .check { display:flex; gap:9px; align-items:flex-start; padding:10px; border:1px solid var(--line); border-radius:8px; background:#fff; color:#344054; font-size:14px; }
    .dot { width:10px; height:10px; border-radius:999px; background:var(--blue); margin-top:5px; flex:0 0 auto; }
    .dot.purple { background:var(--purple); }
    .dot.orange { background:var(--orange); }
    .empty { min-height:520px; padding:42px; display:flex; flex-direction:column; justify-content:center; align-items:center; text-align:center; }
    .empty h2 { margin:0; font-size:24px; }
    .empty-grid { margin-top:22px; display:grid; grid-template-columns:repeat(3,minmax(120px,1fr)); gap:10px; width:100%; max-width:620px; }
    .empty-card { border:1px solid var(--line); border-radius:8px; background:#fbfcfe; padding:14px; text-align:left; }
    .empty-card b { display:block; margin-bottom:4px; }
    .summary { display:none; border-radius:8px; overflow:hidden; }
    .summary.high .hero { background:#fff2f0; border-color:#f4b8b0; }
    .summary.medium .hero { background:#fff7ed; border-color:#ffc078; }
    .summary.low .hero { background:#f2fbf5; border-color:#b8d9c6; }
    .summary.none .hero { background:#f7fbff; border-color:#c8dcff; }
    .hero { border:1px solid var(--line); border-radius:8px; padding:20px; background:#fff; }
    .done-banner { display:inline-flex; align-items:center; gap:8px; border:1px solid #a7d9bc; background:#f1fbf5; color:var(--green); border-radius:999px; padding:6px 10px; font-weight:800; margin-bottom:14px; }
    .verdict { display:grid; grid-template-columns:1fr 190px; gap:16px; align-items:start; }
    .verdict h2 { margin:0; font-size:26px; }
    .ai-line { color:#25344d; font-weight:700; margin:10px 0 0; }
    .ocr-line { color:var(--muted); margin:6px 0 0; }
    .score { border:1px solid var(--line); background:#fff; border-radius:8px; padding:14px; }
    .score b { display:block; font-size:30px; line-height:1; }
    .score span { color:var(--muted); font-size:13px; }
    .counts { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:10px; margin-top:16px; }
    .count { border:1px solid var(--line); background:#fff; border-radius:8px; padding:12px; }
    .count b { display:block; font-size:22px; }
    .coverage { display:grid; grid-template-columns:repeat(3,minmax(0,1fr)); gap:10px; margin-top:16px; }
    .coverage-card { border:1px solid var(--line); background:#fff; border-radius:8px; padding:12px; }
    .coverage-card b { display:block; color:var(--ink); margin-bottom:5px; }
    .coverage-card span { color:var(--muted); line-height:1.45; }
    .actions { display:flex; gap:10px; flex-wrap:wrap; margin-top:16px; }
    .issues { margin-top:16px; display:grid; gap:12px; }
    .issue { border:1px solid var(--line); border-radius:8px; padding:16px; background:#fff; }
    .issue h3 { margin:0 0 8px; font-size:17px; }
    .issue p { margin:8px 0 0; }
    .recommendation { border-left:4px solid var(--blue); background:#f7faff; padding:10px 12px; color:var(--ink); }
    .muted { color:var(--muted); font-weight:500; }
    .tech { margin-top:16px; }
    details { border:1px solid var(--line); border-radius:8px; background:#fff; padding:12px 14px; }
    summary { cursor:pointer; font-weight:700; }
    .finding { border-top:1px solid var(--line); padding:12px 0; }
    .finding h4 { margin:0 0 6px; font-size:14px; }
    .badge { display:inline-block; min-width:42px; text-align:center; border-radius:999px; padding:3px 8px; color:#fff; font-size:12px; margin-right:8px; }
    .badge.high { background:var(--red); }
    .badge.medium { background:var(--orange); }
    .badge.low { background:var(--green); }
    .badge.info { background:#526070; }
    code { white-space:pre-wrap; overflow-wrap:anywhere; color:#26374a; }
    @media (max-width:860px) { main { padding:20px 14px 32px; } header,.workspace,.verdict { display:block; } .privacy { text-align:left; } .side { position:static; margin-bottom:14px; } .empty { min-height:340px; padding:24px; } .empty-grid,.counts,.coverage { grid-template-columns:repeat(2,minmax(0,1fr)); } }
  </style>
</head>
<body>
<main>
  <header>
    <div>
      <p class="kicker">Local PDF Security Check</p>
      <h1>PDF Prompt Injection & Hidden Content Audit</h1>
      <p>先判断能不能上传给 AI，再检查 PDF 里的隐藏内容、元数据和可执行动作。</p>
    </div>
    <p class="privacy">本地处理 · 不保存文件 · 默认上限 100MB</p>
  </header>
  <div class="workspace">
    <aside class="side">
      <section id="drop" class="drop">
        <strong>把 PDF 拖到这里</strong>
        <span>或选择文件开始审计</span>
        <div class="row">
          <label class="file-label" for="file">选择 PDF</label>
          <input id="file" type="file" accept="application/pdf,.pdf">
        </div>
        <div class="row">
          <label class="toggle"><input id="redact" type="checkbox"> 隐藏证据片段</label>
          <label class="toggle"><input id="ocr" type="checkbox" checked> 完整扫描图片文字</label>
        </div>
        <div id="ocrHint" class="hint"></div>
        <div id="progress" class="progress" aria-live="polite">
          <div id="stepUpload" class="step"><b>1. 读取 PDF</b><span>等待文件</span></div>
          <div id="stepStructure" class="step"><b>2. 检查隐藏结构</b><span>未开始</span></div>
          <div id="stepOcr" class="step"><b>3. 识别图片文字</b><span>检测中</span></div>
          <div id="stepAi" class="step"><b>4. 判断 AI 上传风险</b><span>未开始</span></div>
        </div>
        <div id="status" class="status"></div>
        <div id="error" class="error"></div>
      </section>
      <div class="checks">
        <div class="check"><span class="dot purple"></span><span><b>AI 上传风险</b><br>隐藏提示词、系统指令伪装、RAG 投毒、工具滥用。</span></div>
        <div class="check"><span class="dot orange"></span><span><b>PDF 隐藏内容</b><br>附件、动作、表单、图层、隐藏注释、不可见文字。</span></div>
        <div class="check"><span class="dot"></span><span><b>图片文字识别</b><br>扫描件、截图、水印里的提示词会通过本地 Tesseract OCR 检查。</span></div>
        <div class="check"><span class="dot"></span><span><b>隐私与发布检查</b><br>元数据、增量更新、可疑字符串、扫描覆盖限制。</span></div>
      </div>
    </aside>
    <section id="empty" class="empty">
      <h2>等待 PDF</h2>
      <p>上传后这里会给出两个结论：是否适合上传给 AI，以及是否适合直接发给别人。</p>
      <div class="empty-grid">
        <div class="empty-card"><b>AI / RAG</b><span>隐藏指令与提示词污染</span></div>
        <div class="empty-card"><b>图片文字</b><span>本地 OCR 可用时自动覆盖</span></div>
        <div class="empty-card"><b>发给别人</b><span>附件、动作、元数据泄露</span></div>
        <div class="empty-card"><b>技术明细</b><span>默认折叠，便于取证</span></div>
      </div>
    </section>
    <section id="summary" class="summary">
      <div class="hero">
        <div id="doneBanner" class="done-banner">扫描完成</div>
        <div class="verdict">
          <div>
            <h2 id="verdict"></h2>
            <p id="aiVerdict" class="ai-line"></p>
            <p id="ocrStatus" class="ocr-line"></p>
            <p id="verdictText"></p>
          </div>
          <div class="score"><b id="score"></b><span id="scoreText"></span></div>
        </div>
        <div class="counts">
          <div class="count"><b id="high">0</b>高风险</div>
          <div class="count"><b id="medium">0</b>中风险</div>
          <div class="count"><b id="low">0</b>低风险</div>
          <div class="count"><b id="info">0</b>信息</div>
        </div>
        <div class="coverage">
          <div class="coverage-card"><b>PDF 结构文字</b><span id="structureCoverage">已检查对象、流、元数据、批注和隐藏文字。</span></div>
          <div class="coverage-card"><b>图片文字 OCR</b><span id="ocrCoverage">检测中</span></div>
          <div class="coverage-card"><b>AI 攻击判断</b><span id="aiCoverage">已合并结构文字和 OCR 结果。</span></div>
        </div>
        <div class="actions">
          <button id="downloadJson" type="button">下载 JSON</button>
          <button id="downloadMarkdown" class="secondary" type="button">下载 Markdown</button>
        </div>
      </div>
      <div id="issues" class="issues"></div>
      <div class="tech">
        <details>
          <summary id="techSummary">技术明细</summary>
          <div id="findings"></div>
        </details>
      </div>
    </section>
  </div>
</main>
<script>
const drop = document.getElementById('drop');
const fileInput = document.getElementById('file');
const redactInput = document.getElementById('redact');
const ocrInput = document.getElementById('ocr');
const ocrHint = document.getElementById('ocrHint');
const statusEl = document.getElementById('status');
const errorEl = document.getElementById('error');
const emptyEl = document.getElementById('empty');
const summaryEl = document.getElementById('summary');
const issuesEl = document.getElementById('issues');
const findingsEl = document.getElementById('findings');
const stepEls = {
  upload: document.getElementById('stepUpload'),
  structure: document.getElementById('stepStructure'),
  ocr: document.getElementById('stepOcr'),
  ai: document.getElementById('stepAi')
};
let currentFile = null;
let currentReport = null;
let currentMarkdown = null;
let ocrStatusCache = __OCR_STATUS_JSON__;
const installToken = '__INSTALL_TOKEN__';

function setStatus(text) { statusEl.textContent = text; errorEl.textContent = ''; }
function setError(text) {
  errorEl.textContent = text;
  statusEl.textContent = '';
  emptyEl.style.display = 'flex';
  summaryEl.style.display = 'none';
}
function setStep(name, state, text) {
  const el = stepEls[name];
  if (!el) return;
  el.className = `step ${state || ''}`.trim();
  el.querySelector('span').textContent = text;
}
function resetProgress() {
  setStep('upload', '', '等待文件');
  setStep('structure', '', '未开始');
  syncOcrStep();
  setStep('ai', '', '未开始');
}
function syncOcrStep() {
  if (!ocrInput.checked) {
    setStep('ocr', 'skip', '已关闭');
    return;
  }
  if (!ocrStatusCache) {
    setStep('ocr', 'active', '正在检测依赖');
    return;
  }
  setStep('ocr', ocrStatusCache.available ? 'done' : 'warn', ocrStatusCache.available ? '已就绪' : '需要安装');
}
function completeProgress(report) {
  setStep('upload', 'done', '已读取');
  setStep('structure', 'done', '已完成');
  if (!report.ocr || !report.ocr.enabled) {
    setStep('ocr', 'skip', '未启用');
  } else if (report.ocr.available) {
    setStep('ocr', 'done', `已扫描 ${report.ocr.pages_scanned || 0} 页`);
  } else {
    setStep('ocr', 'warn', '未覆盖图片文字');
  }
  setStep('ai', 'done', '已完成');
}
function renderOcrHint(payload) {
  if (!payload) {
    ocrHint.style.display = 'none';
    ocrHint.innerHTML = '';
    return;
  }
  if (payload.available) {
    ocrHint.innerHTML = `<b>图片文字识别已就绪</b>
      <div>完整扫描会自动检查扫描件、截图和水印里的文字。</div>
      <small>使用 Tesseract OCR 本地识别；页面渲染使用 Poppler pdftoppm 或 MuPDF mutool。</small>`;
    ocrHint.style.display = 'block';
    syncOcrStep();
    return;
  }
  const plan = payload.install_plan || {};
  const commands = (plan.commands || payload.install_commands || []).map(item => `<code>${escapeHtml(item)}</code>`).join('');
  const installButton = plan.supported ? '<button id="installOcr" type="button">自动安装 OCR</button>' : '';
  ocrHint.innerHTML = `<b>OCR 不能用，需要先安装本机依赖</b>
    <div>${escapeHtml(payload.message || '当前电脑缺少 OCR 依赖。')}</div>
    <small>使用的 OCR 是 Tesseract OCR：开源、本地运行；PDF 页面渲染使用 Poppler 的 pdftoppm 或 MuPDF 的 mutool。</small>
    <div class="hint-actions">${installButton}<button id="disableOcr" type="button" class="secondary">不用 OCR，继续普通扫描</button></div>
    ${commands ? `<details style="margin-top:8px;"><summary>查看将执行的安装命令</summary>${commands}</details>` : ''}
    <div style="margin-top:8px;">不想安装的话，请取消“启用 OCR 深度扫描”，仍可做普通 PDF 隐藏内容检查。</div>`;
  ocrHint.style.display = 'block';
  syncOcrStep();
  const install = document.getElementById('installOcr');
  if (install) install.addEventListener('click', installOcr);
  const disable = document.getElementById('disableOcr');
  if (disable) disable.addEventListener('click', () => {
    ocrInput.checked = false;
    renderOcrHint(null);
    syncOcrStep();
    setStatus('已关闭 OCR，可继续普通扫描。');
  });
}
async function ensureOcrReady() {
  if (!ocrInput.checked) {
    renderOcrHint(null);
    syncOcrStep();
    return { canContinue:true, useOcr:false };
  }
  if (!ocrStatusCache) {
    setStatus('正在检查 OCR 依赖...');
    const response = await fetch('/ocr/status');
    ocrStatusCache = await response.json().catch(() => ({ available:false, message:'无法检查 OCR 依赖。' }));
  }
  renderOcrHint(ocrStatusCache);
  if (!ocrStatusCache.available) {
    setStatus('OCR 暂不可用，将先完成普通 PDF 隐藏内容检查。');
    return { canContinue:true, useOcr:false };
  }
  return { canContinue:true, useOcr:true };
}
async function refreshOcrStatus() {
  if (!ocrInput.checked) {
    renderOcrHint(null);
    syncOcrStep();
    return;
  }
  if (!ocrStatusCache) {
    syncOcrStep();
    const response = await fetch('/ocr/status');
    ocrStatusCache = await response.json().catch(() => ({ available:false, message:'无法检查 OCR 依赖。' }));
  }
  renderOcrHint(ocrStatusCache);
  syncOcrStep();
}
async function installOcr() {
  setStatus('正在安装 OCR 依赖，请稍候...');
  errorEl.textContent = '';
  const response = await fetch('/ocr/install', { method:'POST', headers:{ 'X-PDF-Audit-Install-Token': installToken } });
  const payload = await response.json().catch(() => ({ success:false, message:'OCR 安装失败。' }));
  ocrStatusCache = payload.ocr_status || null;
  renderOcrHint(ocrStatusCache);
  syncOcrStep();
  if (!response.ok || !payload.success) {
    setError(payload.message || 'OCR 安装失败。请查看安装命令后手动安装。');
    return;
  }
  setStatus('OCR 安装完成，可以重新选择 PDF 开始深度扫描。');
}
function render(report) {
  currentReport = report;
  const counts = report.summary.finding_counts;
  const risk = report.overall_risk;
  const people = report.people_summary || {
    title: '发送前请复查',
    summary: '请查看下方问题分组。',
    groups: [],
    technical_finding_count: report.findings.length
  };
  summaryEl.className = 'summary ' + risk;
  summaryEl.style.display = 'block';
  emptyEl.style.display = 'none';
  document.getElementById('verdict').textContent = people.title;
  document.getElementById('aiVerdict').textContent = aiVerdictText(report.ai_prompt_injection);
  document.getElementById('ocrStatus').textContent = ocrStatusText(report.ocr);
  document.getElementById('verdictText').textContent = people.summary;
  document.getElementById('score').textContent = report.risk_score + '/100';
  document.getElementById('scoreText').textContent = '技术风险分，不是人工判决';
  for (const key of ['high','medium','low','info']) document.getElementById(key).textContent = counts[key] || 0;
  document.getElementById('ocrCoverage').textContent = ocrCoverageText(report.ocr);
  document.getElementById('aiCoverage').textContent = aiCoverageText(report.ai_prompt_injection, report.ocr);
  completeProgress(report);
  renderIssues(people.groups || []);
  renderTechnicalFindings(report.findings || [], people.technical_finding_count || 0);
}
function aiVerdictText(ai) {
  if (!ai) return 'AI 上传判断：未生成。';
  if (ai.verdict === 'block_ai_upload') return `AI 上传判断：不要直接上传，发现 ${ai.match_count} 条疑似提示词攻击。`;
  if (ai.verdict === 'review_before_ai_upload') return `AI 上传判断：上传前复查，发现 ${ai.match_count} 条可疑 AI 指令污染信号。`;
  return 'AI 上传判断：未发现明显提示词攻击信号。';
}
function ocrStatusText(ocr) {
  if (!ocr || !ocr.enabled) return 'OCR：未启用，图片里的提示词不在本次覆盖范围。';
  if (!ocr.available) return 'OCR：未运行。请安装 tesseract 和 pdftoppm/mutool 后重新扫描，或取消 OCR 做普通检查。';
  return `OCR：已扫描 ${ocr.pages_scanned || 0} 页，识别 ${ocr.text_char_count || 0} 个字符。`;
}
function ocrCoverageText(ocr) {
  if (!ocr || !ocr.enabled) return '未启用；本次只检查 PDF 结构里的文字。';
  if (!ocr.available) return '未完成；缺少本地 OCR 依赖，图片/扫描页里的文字未覆盖。';
  return `已完成；扫描 ${ocr.pages_scanned || 0} 页，识别 ${ocr.text_char_count || 0} 个字符。`;
}
function aiCoverageText(ai, ocr) {
  const matches = ai ? ai.match_count || 0 : 0;
  const ocrPart = ocr && ocr.available ? '已合并 OCR 图片文字' : '已检查 PDF 结构文字';
  return `${ocrPart}；发现 ${matches} 条疑似 AI 指令信号。`;
}
function renderIssues(groups) {
  issuesEl.innerHTML = '';
  if (!groups.length) {
    issuesEl.innerHTML = '<article class="issue"><h3>没有发现需要优先处理的问题</h3><p>当前静态检查没有发现明显隐藏内容信号。敏感文件仍建议人工预览关键页面。</p></article>';
    return;
  }
  for (const group of groups) {
    const item = document.createElement('article');
    item.className = 'issue';
    item.innerHTML = `<h3><span class="badge ${group.severity}">${severityLabel(group.severity)}</span>${escapeHtml(group.title)} <span class="muted">(${group.count} 条信号)</span></h3>
      <p>${escapeHtml(group.meaning)}</p>
      <p class="recommendation"><strong>建议：</strong>${escapeHtml(group.recommendation)}</p>`;
    issuesEl.appendChild(item);
  }
}
function renderTechnicalFindings(findings, total) {
  findingsEl.innerHTML = '';
  document.getElementById('techSummary').textContent = `技术明细（${total || findings.length} 条，给开发者/法务取证用）`;
  const shown = findings.slice(0, 30);
  if (!shown.length) {
    findingsEl.innerHTML = '<p>没有技术明细。</p>';
    return;
  }
  for (const finding of shown) {
    const item = document.createElement('article');
    item.className = 'finding';
    item.innerHTML = `<h4><span class="badge ${finding.severity}">${severityLabel(finding.severity)}</span>${escapeHtml(finding.title)}</h4>
      <p>${escapeHtml(finding.category)}${finding.object_ref ? ' · ' + escapeHtml(finding.object_ref) : ''}</p>
      <code>${escapeHtml(finding.evidence || '')}</code>`;
    findingsEl.appendChild(item);
  }
  if (findings.length > shown.length) {
    const more = document.createElement('p');
    more.textContent = `还有 ${findings.length - shown.length} 条技术明细，请下载 JSON 查看。`;
    findingsEl.appendChild(more);
  }
}
function severityLabel(severity) {
  return ({ high:'高', medium:'中', low:'低', info:'信息' })[severity] || severity;
}
function escapeHtml(text) {
  return String(text).replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#039;'}[ch]));
}
async function upload(file) {
  if (!file) return;
  if (file.size === 0) { setError('文件为空，无法审计。'); return; }
  if (file.size > 100 * 1024 * 1024) { setError('文件超过 100MB 上限。'); return; }
  currentFile = file;
  currentMarkdown = null;
  summaryEl.style.display = 'none';
  emptyEl.style.display = 'flex';
  resetProgress();
  setStep('upload', 'active', '正在读取');
  const ocrReady = await ensureOcrReady();
  if (!ocrReady.canContinue) return;
  setStep('upload', 'done', '已读取');
  setStep('structure', 'active', '正在检查');
  setStep(
    'ocr',
    ocrReady.useOcr ? 'active' : (ocrInput.checked ? 'warn' : 'skip'),
    ocrReady.useOcr ? '正在识别' : (ocrInput.checked ? '依赖缺失，先跳过' : '已关闭')
  );
  setStep('ai', 'active', '等待结果');
  setStatus('正在上传并审计...');
  const data = new FormData();
  data.append('pdf', file, file.name);
  if (redactInput.checked) data.append('redact_evidence', '1');
  if (ocrReady.useOcr) data.append('ocr', '1');
  const response = await fetch('/audit', { method:'POST', body:data });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) { setError(payload.error || '审计失败。'); return; }
  setStatus('审计完成。');
  render(payload);
}
async function loadMarkdown() {
  if (!currentFile) return '';
  const data = new FormData();
  data.append('pdf', currentFile, currentFile.name);
  if (redactInput.checked) data.append('redact_evidence', '1');
  if (currentReport && currentReport.ocr && currentReport.ocr.enabled && currentReport.ocr.available) data.append('ocr', '1');
  const response = await fetch('/audit/markdown', { method:'POST', body:data });
  if (!response.ok) return '# Markdown report failed';
  return response.text();
}
function download(name, mime, text) {
  const blob = new Blob([text], { type:mime });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  URL.revokeObjectURL(a.href);
}
drop.addEventListener('dragover', event => { event.preventDefault(); drop.classList.add('drag'); });
drop.addEventListener('dragleave', () => drop.classList.remove('drag'));
drop.addEventListener('drop', event => { event.preventDefault(); drop.classList.remove('drag'); upload(event.dataTransfer.files[0]); });
fileInput.addEventListener('change', () => upload(fileInput.files[0]));
document.getElementById('downloadJson').addEventListener('click', () => {
  if (currentReport) download('pdf-hidden-audit.json', 'application/json', JSON.stringify(currentReport, null, 2));
});
document.getElementById('downloadMarkdown').addEventListener('click', async () => {
  if (!currentMarkdown) currentMarkdown = await loadMarkdown();
  download('pdf-hidden-audit.md', 'text/markdown', currentMarkdown);
});
ocrInput.addEventListener('change', async () => {
  if (!ocrInput.checked) {
    renderOcrHint(null);
    setStatus('');
    resetProgress();
    return;
  }
  syncOcrStep();
  await ensureOcrReady();
  syncOcrStep();
});
resetProgress();
refreshOcrStatus();
</script>
</body>
</html>
"""


class WebError(Exception):
    def __init__(self, message: str, status: HTTPStatus = HTTPStatus.BAD_REQUEST, payload: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.status = status
        self.payload = payload or {}


def _truthy(value: Any) -> bool:
    return str(value).lower() in {"1", "true", "yes", "on"}


def parse_upload(handler: BaseHTTPRequestHandler) -> tuple[Path, bool, bool]:
    length = int(handler.headers.get("Content-Length") or "0")
    if length <= 0:
        raise WebError("没有收到上传内容。")
    if length > MAX_UPLOAD_BYTES:
        raise WebError("文件超过 100MB 上限。", HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
    content_type = handler.headers.get("Content-Type") or ""
    if not content_type.startswith("multipart/form-data"):
        raise WebError("请使用 multipart/form-data 上传 PDF。")
    form = _parse_multipart(handler.rfile.read(length), content_type)
    upload_name, content = form.get("pdf", ("", b""))
    if not upload_name:
        raise WebError("请选择一个 PDF 文件。")
    filename = Path(upload_name).name
    if not filename.lower().endswith(".pdf"):
        raise WebError("只支持 PDF 文件。")
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".pdf")
    try:
        with tmp:
            tmp.write(content)
        if not content:
            raise WebError("文件为空，无法审计。")
        redact = _truthy(form.get("redact_evidence", ("", b"0"))[1].decode("utf-8", "replace"))
        ocr = _truthy(form.get("ocr", ("", b"0"))[1].decode("utf-8", "replace"))
        return Path(tmp.name), redact, ocr
    except Exception:
        Path(tmp.name).unlink(missing_ok=True)
        raise


def _parse_multipart(body: bytes, content_type: str) -> dict[str, tuple[str, bytes]]:
    """Return {field: (filename, content)}; replaces the cgi module removed in Python 3.13."""
    boundary = re.search(r'boundary=(?:"([^"]+)"|([^;\s]+))', content_type)
    if not boundary:
        raise WebError("上传请求缺少 boundary。")
    delimiter = b"\r\n--" + (boundary.group(1) or boundary.group(2)).encode("latin-1")
    fields: dict[str, tuple[str, bytes]] = {}
    for part in (b"\r\n" + body).split(delimiter)[1:]:
        if part.startswith(b"--"):
            break
        headers, separator, content = part.partition(b"\r\n\r\n")
        header_text = headers.decode("utf-8", "replace")
        name = re.search(r'[;\s]name="([^"]*)"', header_text)
        filename = re.search(r'filename="([^"]*)"', header_text)
        if separator and name and name.group(1) not in fields:
            fields[name.group(1)] = (filename.group(1) if filename else "", content)
    return fields


class AuditHandler(BaseHTTPRequestHandler):
    server_version = "PDFHiddenAudit/1.0"

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/ocr/status":
            self._send_json(ocr_status_payload())
            return
        if self.path == "/ocr/install-plan":
            self._send_json(ocr_install_plan())
            return
        if self.path != "/":
            self.send_error(HTTPStatus.NOT_FOUND, "Not found")
            return
        body = (
            INDEX_HTML
            .replace("__INSTALL_TOKEN__", INSTALL_TOKEN)
            .replace("__OCR_STATUS_JSON__", json.dumps(ocr_status_payload(), ensure_ascii=False))
        )
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body.encode("utf-8"))))
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def do_POST(self) -> None:  # noqa: N802
        if self.path == "/ocr/install":
            if self.headers.get("X-PDF-Audit-Install-Token") != INSTALL_TOKEN:
                self._send_json({"error": "OCR 安装请求未通过本地页面校验，请刷新页面后重试。"}, status=HTTPStatus.FORBIDDEN)
                return
            payload = run_ocr_install()
            self._send_json(payload, status=HTTPStatus.OK if payload.get("success") else HTTPStatus.CONFLICT)
            return
        if self.path not in {"/audit", "/audit/markdown"}:
            self.send_error(HTTPStatus.NOT_FOUND, "Not found")
            return
        path: Path | None = None
        try:
            path, redact, ocr = parse_upload(self)
            if ocr:
                status = ocr_status_payload()
                if not status["available"]:
                    raise WebError(status["message"], HTTPStatus.CONFLICT, payload={"ocr": status})
            report = audit_pdf(path, run_tools=True, redact_evidence=redact, ocr=ocr)
            if self.path == "/audit/markdown":
                self._send_text(markdown_report(report), "text/markdown; charset=utf-8")
            else:
                self._send_json(report)
        except WebError as exc:
            self._send_json({"error": exc.message, **exc.payload}, status=exc.status)
        except Exception as exc:  # noqa: BLE001
            self._send_json({"error": f"审计失败：{html.escape(str(exc))}"}, status=HTTPStatus.INTERNAL_SERVER_ERROR)
        finally:
            if path is not None:
                path.unlink(missing_ok=True)

    def _send_json(self, payload: dict[str, Any], status: HTTPStatus = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, text: str, content_type: str) -> None:
        body = text.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        print(f"{self.address_string()} - {format % args}")


def make_server(host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), AuditHandler)


def run_server(host: str = "127.0.0.1", port: int = 8765) -> None:
    server = make_server(host, port)
    actual_host, actual_port = server.server_address[:2]
    print(f"PDF Hidden Audit Web UI: http://{actual_host}:{actual_port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping server.")
    finally:
        server.server_close()
