from pathlib import Path

from setuptools import find_packages, setup


ROOT = Path(__file__).parent

setup(
    name="pdf-hidden-audit",
    version="0.2.0",
    description="Audit PDFs for metadata and hidden or visually non-obvious content.",
    long_description=(ROOT / "README.md").read_text(encoding="utf-8"),
    long_description_content_type="text/markdown",
    packages=find_packages(include=["pdf_hidden_audit", "pdf_hidden_audit.*"]),
    python_requires=">=3.9",
    extras_require={"render": ["pypdfium2>=4.30", "numpy>=1.24"]},
    entry_points={"console_scripts": ["pdf-hidden-audit=pdf_hidden_audit.cli:main"]},
)
