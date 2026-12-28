---
title: Pdf Hidden Audit
emoji: 💻
colorFrom: purple
colorTo: blue
sdk: gradio
sdk_version: 6.17.3
python_version: '3.12'
app_file: app.py
suggested_hardware: zero-a10g
pinned: false
license: mit
---

# PDF Hidden Audit

检测 PDF 中的提示词注入信号、隐形文字、元数据、隐藏图层、JavaScript 动作及历史修订痕迹，并输出 Markdown 和 JSON 报告。

Inspect PDFs for prompt-injection signals and hidden content, including invisible text, metadata, layers, JavaScript actions and incremental updates. Results are available as Markdown and JSON.

隐藏文字通过逐页渲染判断：文字在文件里，但页面上看不出来（白字、透明、被遮挡、页面外、极小字号），就会列出原文和页码。支持中文。

Hidden text is found by rendering each page: text that is in the file but not visible (white, transparent, covered, off-page or tiny) is listed with its page number.

## 使用与下载 / Use and download

登录免费的 Hugging Face 账号后使用，每天额度更多。也可以免费下载到本地，不限次数，文件不上传（需要 Python 3.9+）：

Sign in with a free Hugging Face account for a larger daily quota, or run it locally with no quota and no upload (Python 3.9+):

```bash
python3 -m pip install "pdf-hidden-audit[render] @ https://github.com/FanZhangnan/pdf-hidden-audit/archive/refs/heads/main.zip"
python3 -m pdf_hidden_audit web
```

## 运行配置 / Runtime

- Python 3.12 + Gradio 6.17.3。
- 此 Space 保留现有 **ZeroGPU** 配置，并将实际检测入口注册为 `@spaces.GPU(duration=30)` 任务以满足平台启动要求。
- 2026-10-11 核验时，免费个人账号可以托管最多两个 ZeroGPU Gradio Space；创建或降级为 CPU Space 需要付费计划。检测逻辑本身使用 CPU，此配置用于平台兼容；调用仍受平台排队和日配额限制。
- 托管版本关闭外部工具和 OCR。纯扫描图片中的文字不会被 OCR 检查；未检出信号不等于文件安全。
- 文件最大 25 MB，同时执行 1 个检测任务，等待队列最多 16 个任务。
- 上传文件由 Gradio 暂存，并按 5 分钟间隔清理超过 5 分钟的临时缓存；不会在分析结束时立即删除。报告可能包含文件原文片段。

The existing Space uses **ZeroGPU** and registers its real audit callback with `@spaces.GPU(duration=30)`. The scan logic runs on CPU; the decorator provides compatibility with the current free hosting tier and calls remain subject to ZeroGPU queues and daily quotas. With a paid plan, CPU Basic is the more suitable hardware for this app. External tools and OCR are disabled. Image-only text is outside its hosted scan coverage. A lack of detected signals does not establish safety. Uploads are limited to 25 MB and temporary files are periodically cleaned, rather than deleted immediately after analysis.

## 本地启动 / Local run

```bash
python -m pip install -r requirements.txt
python app.py
```

完整本地项目 / Full local project: https://github.com/FanZhangnan/pdf-hidden-audit
