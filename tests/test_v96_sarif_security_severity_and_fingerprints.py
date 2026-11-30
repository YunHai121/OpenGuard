"""Tests for Round #88 SARIF 2.1.0 security-severity, CWE tags, ruleIndex, and fingerprints."""

from __future__ import annotations

import unittest

from openguard.models import (
    AuditReport,
    AuditSummary,
    CodeSecurityFinding,
    FindingCategory,
    Severity,
)
from openguard.reporters.sarif_sbom_reporter import render_sarif


class TestSarifSecuritySeverityAndFingerprints(unittest.TestCase):
    """Verify Trivy/Semgrep/GitHub Code Scanning SARIF 2.1.0 metadata."""

    def test_sarif_includes_security_severity_cwe_tags_rule_index_and_fingerprints(self) -> None:
        finding = CodeSecurityFinding(
            rule_id="OG-TAINT-PY-001",
            rule_name="SQL Injection",
            category=FindingCategory.CODE_SECURITY,
            severity=Severity.CRITICAL,
            cwe_id="CWE-89",
            language="python",
            file_path="src\\db.py",
            line_number=42,
            snippet="cursor.execute(sql)",
            description="Unsanitized user input reaches SQL execution.",
            remediation="Use parameterized queries.",
        )
        report = AuditReport(
            target_path=".",
            target_name="demo",
            summary=AuditSummary(total_score=70.0, grade="C", files_scanned=1, lines_scanned=50),
            code_security_findings=[finding],
        )
        sarif = render_sarif(report)
        run = sarif["runs"][0]
        rules = run["tool"]["driver"]["rules"]
        results = run["results"]

        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["properties"]["security-severity"], "9.5")
        self.assertEqual(rules[0]["properties"]["precision"], "high")
        self.assertIn("external/cwe/cwe-89", rules[0]["properties"]["tags"])
        self.assertEqual(rules[0]["help"]["text"], "Use parameterized queries.")

        self.assertEqual(results[0]["ruleIndex"], 0)
        self.assertEqual(results[0]["level"], "error")
        self.assertIn("primaryLocationLineHash", results[0]["partialFingerprints"])
        self.assertEqual(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/db.py",
        )


if __name__ == "__main__":
    unittest.main()
