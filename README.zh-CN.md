# PDF Prompt Injection & Hidden Content Audit

[English](README.md) | 中文说明

![PDF Prompt Injection & Hidden Content Audit](./docs/assets/hero.png)

```mermaid
flowchart LR
  A["PDF 文件"] --> B["隐藏内容审计"]
  A --> C["OCR 图片文字识别"]
  B --> D["提示词攻击检测"]
  C --> D
  D --> E["能不能发布或上传给 AI？"]
```

这是一个用于审计 PDF 隐藏提示词攻击和隐藏内容的 Codex skill。它不是简单打开 PDF 看页面，而是把 PDF 当成一个文件结构来检查：AI prompt injection、元数据、附件、动作、表单、注释、图层、增量更新残留，以及其他肉眼不容易发现的风险信号。

在线试用：[Hugging Face Space](https://huggingface.co/spaces/FelixFZN/pdf-hidden-audit)

## 为什么需要它

PDF 下载到电脑上，不等于它只有页面上肉眼看到的内容。一个 PDF 里可能还藏着不可见文字、隐藏批注、元数据、旧版本残留、附件、动作，或者专门写给 AI 助手和自动化 agent 的隐藏指令。

这个工具适合用在三个关键时刻：发给客户/投资人/媒体之前、公开发布之前、上传给 ChatGPT/Claude/RAG/知识库/agent 之前。它会同时检查 PDF 文件结构里的文字、隐藏内容，以及 OCR 能读到的扫描件/图片文字。

## 它能检查什么

![审计覆盖范围](./docs/assets/coverage.png)

```mermaid
flowchart TB
  R["审计覆盖范围"] --> A["AI / RAG 攻击"]
  R --> B["PDF 隐藏内容"]
  R --> C["隐私与发布残留"]
  R --> D["图片文字 OCR"]
  A --> A1["隐藏提示词<br/>伪装系统消息<br/>知识库投毒<br/>工具滥用指令"]
  B --> B1["不可见文字<br/>隐藏注释<br/>可选图层<br/>附件与动作"]
  C --> C1["元数据<br/>增量更新<br/>可疑字符串<br/>擦除残留"]
  D --> D1["扫描件<br/>截图<br/>水印<br/>图片里的提示词"]
```

内置审计脚本会检查：

- 面向 AI 助手、RAG、知识库、自动化 agent 的隐藏提示词攻击，例如忽略之前指令、伪装系统/开发者消息、隐藏指令、外传数据、滥用工具调用、知识库投毒等。
- 文档信息字典和 XMP 元数据，例如标题、作者、创建软件、创建时间、修改时间。
- 嵌入文件、文件规格、关联文件、PDF portfolio 标记。
- JavaScript、打开动作、附加动作、启动外部程序、提交表单、富媒体、3D、影片、声音和 rendition 动作。
- AcroForm、XFA、widget 注释和常见表单标记。
- 隐藏注释、不可见注释、NoView 标记。
- 可选内容组、图层和默认关闭的图层配置。
- 增量更新、多 EOF、对象流、加密标记、可疑原始字符串、不可见文字渲染模式、零透明度、白色绘制、裁剪、遮罩和页面外坐标启发式信号。

## 快速开始

![本地审计流程](./docs/assets/pipeline.png)

```mermaid
sequenceDiagram
  participant User as 用户
  participant Web as 本地 Web 界面
  participant Audit as PDF 审计器
  participant OCR as 本地 OCR
  User->>Web: 拖入 PDF
  Web->>Audit: 检查 PDF 结构
  Audit->>OCR: 识别扫描件和图片文字
  OCR-->>Audit: 返回 OCR 文本和覆盖状态
  Audit-->>Web: 返回风险结论和报告
  Web-->>User: 展示能否发布/上传
```

安装为本地命令：

```bash
python3 -m pip install "pdf-hidden-audit[render] @ git+https://github.com/FanZhangnan/pdf-hidden-audit"
```

`render` 会安装 `pypdfium2` 和 `numpy`，用于逐页渲染，找出「文件里有、页面上看不见」的文字（白字、透明、被遮挡、页面外、极小字号），并读取中文等特殊编码的文字。**建议装上**，不装时这些内容可能漏报，报告里会注明。

已经下载源码的话：

```bash
python3 -m pip install -e ".[render]"
```

如果你的 Python 会尝试联网安装构建依赖，或使用较旧的 pip，可以使用离线兼容方式：

```bash
python3 -m pip install -e . --no-use-pep517
```

macOS 的用户级脚本通常安装到 `~/Library/Python/3.9/bin` 一类目录。如果 `pdf-hidden-audit` 不在 `PATH` 中，也可以直接运行：

```bash
python3 -m pdf_hidden_audit --help
```

启动拖拽上传的本地 Web 界面：

```bash
pdf-hidden-audit web
```

打开终端里显示的本地地址，默认是 `http://127.0.0.1:8765`。Web 界面会把上传文件写入临时目录，审计完成后删除原始 PDF。

开发者和 CI 可以使用 CLI：

```bash
pdf-hidden-audit scan input.pdf --json audit.json --markdown audit.md
pdf-hidden-audit scan input.pdf --fail-on high
pdf-hidden-audit batch ./docs --json-dir ./reports --markdown-dir ./reports
```

如果怀疑提示词藏在截图、扫描件、图片水印或页面截图里，可以显式启用 OCR：

```bash
pdf-hidden-audit scan input.pdf --ocr --json audit.json
pdf-hidden-audit batch ./docs --ocr --ocr-lang eng --ocr-max-pages 50 --json-dir ./reports
```

OCR 需要本机安装 `tesseract`，以及 `pdftoppm`（Poppler）或 `mutool`（MuPDF）用于把 PDF 页面渲染成图片。没有这些工具时，审计不会失败，但报告里的 `ocr` 会写明未覆盖图片文字。

Web 界面会自动检测 OCR 依赖。如果缺失，会显示“自动安装 OCR”按钮，并按当前系统选择固定安装命令。OCR 引擎使用的是开源、本地运行的 Tesseract OCR；PDF 页面转图片优先使用 Poppler 的 `pdftoppm`，也支持 MuPDF 的 `mutool`。

如果需要隐藏报告里的证据片段：

```bash
pdf-hidden-audit scan input.pdf --json audit.json --redact-evidence
```

旧脚本入口仍然可用：

```bash
python3 scripts/audit_pdf_hidden_content.py input.pdf
```

生成 JSON 和 Markdown 报告：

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

如果要把 OCR 文本也纳入隐藏提示词攻击检测：

```python
report = audit_pdf(Path("input.pdf"), ocr=True, ocr_lang="eng", ocr_max_pages=25)
```

## 适合谁用

- 律师、法务、合规人员。
- 咨询顾问、投行、FA、投资人。
- 研究员、作者、自媒体创作者。
- 经常发送合同、报价单、BP、简历、报告、资料包的人。

如果你的 PDF 曾经打码、删除内容、合并页面、导出多次，或者要发给客户、媒体、甲方、投资人，建议先跑一次审计。

## 实现说明

结构扫描只用 Python 标准库。可选的渲染检查使用 PDFium（`pypdfium2`）：每页画两遍，一遍有字、一遍没字，只看文字本身给页面带来了多少变化。变化小到看不出来，就判定为隐藏文字。所以深色背景上的正常白字不会误报，纸张纹理或照片背景也不会被当成文字的反差。

规则命中隐藏文字时按高风险处理。正文里看得见的「send … to」「use … tool」这类日常说法，只有挨着「忽略之前的指令」之类的句子才会提示。

它使用 best-effort 的原始对象扫描、流解码和风险启发式规则。可用时，它也会调用成熟外部工具做交叉验证：

- `exiftool`：更完整的元数据检查。
- `qpdf`：PDF 结构校验。
- `pdfinfo`：Poppler 工具集中的页面和文档信息检查。
- `mutool`：MuPDF 提供的底层 PDF 检查工具。

准确说，这个项目是：

> 自写静态审计器 + 成熟工具增强 + Codex workflow 封装。

## 报告怎么看

审计结果会按风险等级输出：

- `high`：主动隐藏内容、可执行动作或明显风险。
- `medium`：非显眼内容、隐私风险、依赖阅读器行为的风险。
- `low`：元数据或结构信号，建议人工复查。

报告中的 “not detected” 只表示当前检查没有发现对应信号，不等于证明 PDF 绝对不存在隐藏内容。

CLI 的 `--fail-on high|medium|low|any|never` 可以用于 CI 拦截。默认是 `never`，也就是只报告不失败。

JSON 报告包含 `schema_version`、`overall_risk` 和 `risk_score`，便于 Web、CLI 和自动化系统复用同一份结构化结果。

报告还包含 `ai_prompt_injection`，用于回答“这个 PDF 能不能直接上传给 AI / RAG / 知识库 / agent”。如果 verdict 是 `block_ai_upload`，不要直接上传，先清理相关内容或只上传人工确认过的文本。

报告中的 `ocr` 段用于说明 OCR 覆盖情况：是否启用、是否实际可用、使用的渲染器、扫描页数、识别字符数和警告。OCR 识别出的页面文字会进入 `ai_prompt_injection` 检测，来源标记为 `ocr-page`。

## 限制

渲染检查默认最多 200 页或 15 秒，超出部分会在报告里注明。每页要多画几遍，耗时约为以前的两倍，长文件可能会先碰到时间上限。被裁剪掉的字，或用「不可见」渲染模式写入的字，如果正好叠在图片或纹理上，仍可能漏报（扫描件的 OCR 文字层就属于后者）。反过来，压在扫描图下面的文字会被报为隐藏。`pypdfium2` 版本太旧、不支持单独关掉文字时，会退回只比较像素明暗的旧方法，纹理背景上容易漏报。

这是静态审计工具，不是“100% 证明 PDF 安全”的按钮，也不是完整的恶意软件沙箱。

加密文件、异常编码、损坏结构、对象流、复杂压缩、OCR 识别错误、阅读器特定行为，都可能影响扫描结果。高敏感文件建议结合完整 PDF 解析工具、页面渲染、OCR/文本对比和人工打码/遮盖检查一起使用。
