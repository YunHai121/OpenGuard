"""Tests for Round #93 EU CRA/NIST SSDF compliance CRITICAL-unknown gating & VEX accounting."""

from __future__ import annotations

import unittest

from openguard.compliance import evaluate_compliance, render_compliance_markdown
from openguard.models import AuditReport, AuditSummary, Severity, VulnerabilityFinding


class TestComplianceUnknownCriticalAndVex(unittest.TestCase):
    """Verify CRITICAL CVEs with unknown reachability fail OG-CMP-02 and VEX buckets sum."""

    def test_unknown_reachability_critical_cve_fails_cmp02_and_accounts_in_vex(self) -> None:
        vuln = VulnerabilityFinding(
            id="CVE-2026-8888",
            component_name="demo-lib",
            component_version="1.0.0",
            ecosystem="Go",
            severity=Severity.CRITICAL,
            cvss_score=9.8,
            summary="Critical RCE in non-Python/JS target",
            source="test",
            reachability_level="unknown",
            priority_tier="P1",
        )
        report = AuditReport(
            target_path=".",
            target_name="demo",
            project_license="MIT",
            summary=AuditSummary(total_score=75.0, grade="B", files_scanned=1, lines_scanned=10),
            vulnerabilities=[vuln],
        )
        res = evaluate_compliance(report)
        by_id = {c["id"]: c for c in res["controls"]}
        self.assertFalse(by_id["OG-CMP-02"]["passed"])
        self.assertEqual(res["vex_summary"]["total_cves"], 1)
        self.assertEqual(res["vex_summary"]["in_triage_unknown"], 1)

        md = render_compliance_markdown(res)
        self.assertIn("OG-CMP-02", md)


if __name__ == "__main__":
    unittest.main()
