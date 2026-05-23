import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "audit_pdf_hidden_content.py"

spec = importlib.util.spec_from_file_location("audit_pdf_hidden_content", SCRIPT)
auditor = importlib.util.module_from_spec(spec)
assert spec.loader is not None
sys.modules[spec.name] = auditor
spec.loader.exec_module(auditor)


def write_pdf(tmp_path: Path, body: bytes, name: str = "sample.pdf") -> Path:
    path = tmp_path / name
    path.write_bytes(body)
    return path


def minimal_pdf(catalog_extra: bytes = b"", page_extra: bytes = b"", content: bytes = b"BT (hello) Tj ET", extra_objects: bytes = b"") -> bytes:
    return b"""%PDF-1.4
1 0 obj
<< /Type /Catalog /Pages 2 0 R """ + catalog_extra + b""" >>
endobj
2 0 obj
<< /Type /Pages /Count 1 /Kids [3 0 R] >>
endobj
3 0 obj
<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R """ + page_extra + b""" >>
endobj
4 0 obj
<< /Length """ + str(len(content)).encode("ascii") + b""" >>
stream
""" + content + b"""
endstream
endobj
""" + extra_objects + b"""xref
0 5
0000000000 65535 f 
trailer << /Root 1 0 R >>
startxref
0
%%EOF
"""


def titles(report):
    return [finding["title"] for finding in report["findings"]]


class AuditPdfHiddenContentTests(unittest.TestCase):
    def test_minimal_pdf_has_no_high_or_medium_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = auditor.audit_pdf(write_pdf(Path(tmp), minimal_pdf()), run_tools=False)

        self.assertEqual(report["summary"]["finding_counts"]["high"], 0)
        self.assertEqual(report["summary"]["finding_counts"]["medium"], 0)

    def test_javascript_open_action_is_high_risk(self):
        pdf = minimal_pdf(catalog_extra=b'/OpenAction << /S /JavaScript /JS (app.alert("hi")) >>')
        with tempfile.TemporaryDirectory() as tmp:
            report = auditor.audit_pdf(write_pdf(Path(tmp), pdf), run_tools=False)

        self.assertGreaterEqual(report["summary"]["finding_counts"]["high"], 1)
        self.assertIn("JavaScript action or script payload detected", titles(report))
        self.assertIn("document open action detected", titles(report))

    def test_invisible_text_rendering_mode_is_high_risk(self):
        pdf = minimal_pdf(content=b"BT 3 Tr (secret) Tj ET")
        with tempfile.TemporaryDirectory() as tmp:
            report = auditor.audit_pdf(write_pdf(Path(tmp), pdf), run_tools=False)

        self.assertIn("Invisible text rendering mode detected", titles(report))

    def test_hidden_annotation_flags_are_high_risk(self):
        annotation = b"""5 0 obj
<< /Type /Annot /Subtype /Text /Rect [0 0 10 10] /F 34 /Contents (hidden note) >>
endobj
"""
        pdf = minimal_pdf(page_extra=b"/Annots [5 0 R]", extra_objects=annotation)
        with tempfile.TemporaryDirectory() as tmp:
            report = auditor.audit_pdf(write_pdf(Path(tmp), pdf), run_tools=False)

        self.assertIn("Annotation has hidden or no-view flags", titles(report))

    def test_incremental_update_markers_are_reported(self):
        pdf = minimal_pdf() + b"\n1 0 obj\n<< /Prev 123 >>\nendobj\nstartxref\n456\n%%EOF\n"
        with tempfile.TemporaryDirectory() as tmp:
            report = auditor.audit_pdf(write_pdf(Path(tmp), pdf), run_tools=False)

        self.assertIn("Incremental update markers detected", titles(report))
        self.assertEqual(report["incremental_updates"]["eof_count"], 2)
        self.assertEqual(report["incremental_updates"]["startxref_count"], 2)
        self.assertEqual(report["incremental_updates"]["prev_count"], 1)

    def test_cli_writes_json_and_markdown_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            pdf = write_pdf(tmp_path, minimal_pdf())
            json_path = tmp_path / "audit.json"
            markdown_path = tmp_path / "audit.md"

            result = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    str(pdf),
                    "--json",
                    str(json_path),
                    "--markdown",
                    str(markdown_path),
                    "--no-tools",
                ],
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Audit complete:", result.stdout)
            self.assertTrue(json_path.exists())
            self.assertTrue(markdown_path.exists())
            report = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(report["file"]["name"], pdf.name)
            self.assertTrue(markdown_path.read_text(encoding="utf-8").startswith("# PDF Prompt Injection & Hidden Content Audit"))


if __name__ == "__main__":
    unittest.main()
