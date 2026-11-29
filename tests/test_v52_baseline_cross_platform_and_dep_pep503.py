import subprocess
import tempfile
import unittest
from pathlib import Path

from openguard.baseline import fingerprint_sast, fingerprint_secret, get_git_diff_added_lines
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
from openguard.remediation.dep_remediator import DependencyRemediator


class TestBaselineCrossPlatformAndDepPep503(unittest.TestCase):
    def test_baseline_fingerprints_normalize_windows_and_posix_paths(self) -> None:
        s_win = SecretFinding(
            rule_id="OG-SEC-001",
            rule_name="Test Secret",
            severity=Severity.HIGH,
            file_path="src\\auth\\config.py",
            line_number=10,
            snippet="API_KEY='***'",
            matched_masked="***",
            raw_hash="abc123",
            is_historical_only=False,
        )
        s_posix = SecretFinding(
            rule_id="OG-SEC-001",
            rule_name="Test Secret",
            severity=Severity.HIGH,
            file_path="src/auth/config.py",
            line_number=10,
            snippet="API_KEY='***'",
            matched_masked="***",
            raw_hash="abc123",
            is_historical_only=False,
        )
        self.assertEqual(fingerprint_secret(s_win), fingerprint_secret(s_posix))

        c_win = CodeSecurityFinding(
            rule_id="OG-SAST-001",
            rule_name="SQLi",
            cwe_id="CWE-89",
            severity=Severity.HIGH,
            file_path="src\\api\\views.py",
            line_number=42,
            snippet="cursor.execute(query)",
            description="SQL injection risk",
            remediation="Use parameterized query",
        )
        c_posix = CodeSecurityFinding(
            rule_id="OG-SAST-001",
            rule_name="SQLi",
            cwe_id="CWE-89",
            severity=Severity.HIGH,
            file_path="src/api/views.py",
            line_number=42,
            snippet="cursor.execute(query)",
            description="SQL injection risk",
            remediation="Use parameterized query",
        )
        self.assertEqual(fingerprint_sast(c_win), fingerprint_sast(c_posix))

    def test_git_diff_added_lines_handles_noprefix_and_rejects_flag_ref(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init"], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "diff.noprefix", "true"], cwd=str(repo), check=True)

            target = repo / "app.py"
            target.write_text("x = 1\n", encoding="utf-8")
            subprocess.run(["git", "add", "app.py"], cwd=str(repo), check=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=str(repo), check=True, capture_output=True)

            target.write_text("x = 1\ny = 2\n", encoding="utf-8")
            subprocess.run(["git", "add", "app.py"], cwd=str(repo), check=True)

            added = get_git_diff_added_lines(repo, staged=True)
            self.assertIn("app.py", added)
            self.assertIn(2, added["app.py"])
            self.assertEqual(get_git_diff_added_lines(repo, base_ref="--stat"), {})

    def test_dep_remediator_pep503_variants_and_no_downgrade(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text(
                "scikit_learn==1.0.0\nrequests==2.32.4\n",
                encoding="utf-8",
            )
            (root / "pyproject.toml").write_text(
                '[project]\ndependencies = [\n  "scikit_learn>=1.0.0",\n  "requests>=2.32.4",\n]\n',
                encoding="utf-8",
            )

            report = AuditReport(
                target_name="demo",
                target_path=str(root),
                summary=AuditSummary(total_score=80.0, grade="B"),
                components=[
                    DependencyComponent(
                        name="scikit_learn",
                        version="1.0.0",
                        ecosystem="PyPI",
                        source_file="requirements.txt",
                        direct=True,
                    ),
                    DependencyComponent(
                        name="scikit_learn",
                        version="1.0.0",
                        ecosystem="PyPI",
                        source_file="pyproject.toml",
                        direct=True,
                    ),
                    DependencyComponent(
                        name="requests",
                        version="2.32.4",
                        ecosystem="PyPI",
                        source_file="requirements.txt",
                        direct=True,
                    ),
                ],
                vulnerabilities=[
                    VulnerabilityFinding(
                        id="CVE-2024-0001",
                        component_name="scikit-learn",
                        component_version="1.0.0",
                        ecosystem="PyPI",
                        severity=Severity.HIGH,
                        category=FindingCategory.VULNERABILITY,
                        fixed_version="1.5.0",
                        summary="test",
                    ),
                    VulnerabilityFinding(
                        id="CVE-2024-0002",
                        component_name="requests",
                        component_version="2.32.4",
                        ecosystem="PyPI",
                        severity=Severity.MEDIUM,
                        category=FindingCategory.VULNERABILITY,
                        fixed_version="2.32.0",
                        summary="older fix must not downgrade",
                    ),
                ],
            )

            res = DependencyRemediator().remediate(root, report, apply=True)
            self.assertEqual(res.files_modified, 2)
            req_after = (root / "requirements.txt").read_text(encoding="utf-8")
            pyp_after = (root / "pyproject.toml").read_text(encoding="utf-8")
            self.assertIn("scikit_learn==1.5.0", req_after)
            self.assertIn("requests==2.32.4", req_after)
            self.assertIn('"scikit_learn>=1.5.0"', pyp_after)
            self.assertIn('"requests>=2.32.4"', pyp_after)


if __name__ == "__main__":
    unittest.main()
