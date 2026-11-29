import unittest

from openguard.models import (
    AuditReport,
    AuditSummary,
    FindingCategory,
    SecretFinding,
    Severity,
    VulnerabilityFinding,
)
from openguard.reporters.pdf_reporter import render_pdf_bytes


class TestPdfReporterControlChars(unittest.TestCase):
    def test_render_pdf_bytes_strips_invalid_xml_control_chars(self) -> None:
        report = AuditReport(
            target_name="demo\x00\x1b[31m-repo\x0b",
            target_path="/tmp/demo",
            summary=AuditSummary(total_score=72.0, grade="C"),
            secrets=[
                SecretFinding(
                    rule_id="OG-SEC-001",
                    rule_name="Key\x00Rule",
                    severity=Severity.HIGH,
                    file_path="app.py",
                    line_number=3,
                    snippet="TOKEN = '\x1b[32msecret\x0c'",
                    matched_masked="sec***",
                    raw_hash="h1",
                )
            ],
            vulnerabilities=[
                VulnerabilityFinding(
                    id="CVE-2026-0009",
                    component_name="pkg",
                    component_version="1.0.0",
                    ecosystem="PyPI",
                    severity=Severity.HIGH,
                    category=FindingCategory.VULNERABILITY,
                    fixed_version="1.0.1",
                    summary="Summary with\x00null and\x1b[0mANSI",
                )
            ],
        )
        pdf_bytes = render_pdf_bytes(report)
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        self.assertGreater(len(pdf_bytes), 500)


if __name__ == "__main__":
    unittest.main()
