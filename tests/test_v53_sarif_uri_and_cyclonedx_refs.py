import unittest

from openguard.models import (
    AuditReport,
    AuditSummary,
    CodeSecurityFinding,
    DependencyComponent,
    FindingCategory,
    SecretFinding,
    Severity,
    VulnerabilityFinding,
)
from openguard.reporters.sarif_sbom_reporter import render_cyclonedx, render_sarif


class TestSarifUriAndCycloneDxRefs(unittest.TestCase):
    def test_sarif_normalizes_windows_paths_and_drive_letter_import_locations(self) -> None:
        report = AuditReport(
            target_name="demo",
            target_path="C:\\repo",
            summary=AuditSummary(total_score=50.0, grade="D"),
            secrets=[
                SecretFinding(
                    rule_id="OG-SEC-001",
                    rule_name="Key",
                    severity=Severity.HIGH,
                    file_path="src\\auth\\env.py",
                    line_number=5,
                    matched_masked="***",
                    raw_hash="h1",
                )
            ],
            code_security_findings=[
                CodeSecurityFinding(
                    rule_id="OG-SAST-001",
                    rule_name="SQLi",
                    cwe_id="CWE-89",
                    severity=Severity.HIGH,
                    file_path="src\\api\\db.py",
                    line_number=12,
                    snippet="execute(q)",
                    description="sqli",
                    remediation="param",
                )
            ],
            vulnerabilities=[
                VulnerabilityFinding(
                    id="CVE-2024-9999",
                    component_name="requests",
                    component_version="2.19.0",
                    ecosystem="PyPI",
                    severity=Severity.HIGH,
                    category=FindingCategory.VULNERABILITY,
                    source_file="",
                    import_locations=["C:\\repo\\app.py:18"],
                    summary="vuln",
                )
            ],
        )

        sarif = render_sarif(report)
        uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in sarif["runs"][0]["results"]]
        self.assertEqual(uris[0], "src/auth/env.py")
        self.assertEqual(uris[1], "src/api/db.py")
        self.assertEqual(uris[2], "C:/repo/app.py")

    def test_cyclonedx_matches_exact_ecosystem_version_bom_ref_and_omits_empty_purl(self) -> None:
        report = AuditReport(
            target_name="monorepo",
            target_path="/tmp/monorepo",
            summary=AuditSummary(total_score=70.0, grade="C"),
            components=[
                DependencyComponent(
                    name="lodash",
                    version="4.17.21",
                    ecosystem="npm",
                    source_file="package-lock.json",
                    purl="pkg:npm/lodash@4.17.21",
                ),
                DependencyComponent(
                    name="lodash",
                    version="4.17.15",
                    ecosystem="npm",
                    source_file="legacy/package-lock.json",
                    purl="pkg:npm/lodash@4.17.15",
                ),
                DependencyComponent(
                    name="internal-lib",
                    version="1.0.0",
                    ecosystem="PyPI",
                    source_file="requirements.txt",
                    purl="",
                ),
            ],
            vulnerabilities=[
                VulnerabilityFinding(
                    id="CVE-2021-23337",
                    component_name="lodash",
                    component_version="4.17.15",
                    ecosystem="npm",
                    severity=Severity.HIGH,
                    category=FindingCategory.VULNERABILITY,
                    summary="prototype pollution",
                )
            ],
        )

        cdx = render_cyclonedx(report)
        self.assertEqual(cdx["vulnerabilities"][0]["affects"][0]["ref"], "pkg:npm/lodash@4.17.15")
        internal_comp = [c for c in cdx["components"] if c["name"] == "internal-lib"][0]
        self.assertNotIn("purl", internal_comp)


if __name__ == "__main__":
    unittest.main()
