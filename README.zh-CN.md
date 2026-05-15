# PDF Hidden Audit

[English](README.md) | 中文说明

这是一个用于审计 PDF 隐藏内容的 Codex skill。它不是简单打开 PDF 看页面，而是把 PDF 当成一个文件结构来检查：元数据、附件、动作、表单、注释、图层、增量更新残留，以及其他肉眼不容易发现的风险信号。

## 它能检查什么

内置审计脚本会检查：

- 文档信息字典和 XMP 元数据，例如标题、作者、创建软件、创建时间、修改时间。
- 嵌入文件、文件规格、关联文件、PDF portfolio 标记。
- JavaScript、打开动作、附加动作、启动外部程序、提交表单、富媒体、3D、影片、声音和 rendition 动作。
- AcroForm、XFA、widget 注释和常见表单标记。
- 隐藏注释、不可见注释、NoView 标记。
- 可选内容组、图层和默认关闭的图层配置。
- 增量更新、多 EOF、对象流、加密标记、可疑原始字符串、不可见文字渲染模式、零透明度、白色绘制、裁剪、遮罩和页面外坐标启发式信号。

## 快速开始

```bash
python3 scripts/audit_pdf_hidden_content.py input.pdf
```

生成 JSON 和 Markdown 报告：

```bash
python3 scripts/audit_pdf_hidden_content.py input.pdf --json audit.json --markdown audit.md
```

## 适合谁用

- 律师、法务、合规人员。
- 咨询顾问、投行、FA、投资人。
- 研究员、作者、自媒体创作者。
- 经常发送合同、报价单、BP、简历、报告、资料包的人。

如果你的 PDF 曾经打码、删除内容、合并页面、导出多次，或者要发给客户、媒体、甲方、投资人，建议先跑一次审计。

## 实现说明

核心扫描器是一个自包含的 Python 标准库脚本，不依赖 `pypdf`、`pdfplumber`、`PyMuPDF` 这类第三方 Python PDF 库。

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

## 限制

这是静态审计工具，不是“100% 证明 PDF 安全”的按钮。

加密文件、异常编码、损坏结构、对象流、复杂压缩、阅读器特定行为，都可能影响扫描结果。高敏感文件建议结合完整 PDF 解析工具、页面渲染、OCR/文本对比和人工打码/遮盖检查一起使用。
