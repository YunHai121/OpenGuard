import unittest

from openguard.config import AuditConfig
from openguard.models import (
    AuditReport,
    AuditSummary,
    CodeSecurityFinding,
    FindingCategory,
    Severity,
    VulnerabilityFinding,
)
from openguard.reporters.markdown_reporter import render_markdown_report, render_pr_comment
from openguard.utils.scan_cache import compute_config_fingerprint


class TestMarkdownTableEscapeAndCacheFp(unittest.TestCase):
    def test_markdown_escapes_pipes_and_collapses_newlines_in_tables(self) -> None:
        report = AuditReport(
            target_name="demo",
            target_path="/tmp/demo",
            summary=AuditSummary(total_score=65.0, grade="D"),
            vulnerabilities=[
                VulnerabilityFinding(
                    id="CVE-2026-0001",
                    component_name="demo-pkg",
                    component_version="1.0.0",
                    ecosystem="npm",
                    severity=Severity.HIGH,
                    category=FindingCategory.VULNERABILITY,
                    fixed_version="1.0.1",
                    summary="Line 1 | pipe\nLine 2 details",
                )
            ],
            code_security_findings=[
                CodeSecurityFinding(
                    rule_id="OG-DOCKER-003",
                    rule_name="curl | bash",
                    cwe_id="CWE-829",
                    severity=Severity.HIGH,
                    file_path="Dockerfile",
                    line_number=4,
                    snippet="RUN curl x | bash",
                    description="Pipes curl | bash\nacross lines",
                    remediation="verify checksum",
                )
            ],
        )

        md = render_markdown_report(report)
        self.assertIn("Line 1 \\| pipe Line 2 details", md)
        self.assertIn("Pipes curl \\| bash across lines", md)

        pr = render_pr_comment(report)
        self.assertIn("curl \\| bash (CWE-829)", pr)

    def test_config_fingerprint_changes_with_max_file_size_kb(self) -> None:
        fp1 = compute_config_fingerprint(AuditConfig(max_file_size_kb=512))
        fp2 = compute_config_fingerprint(AuditConfig(max_file_size_kb=2048))
        self.assertNotEqual(fp1, fp2)


if __name__ == "__main__":
    unittest.main()
