import ast
import tempfile
import unittest
from pathlib import Path

from openguard.models import AuditReport, AuditSummary, SecretFinding, Severity
from openguard.remediation.secret_remediator import SecretRemediator


class TestSecretRemediatorFutureImportAndTraversal(unittest.TestCase):
    def test_preserves_multiline_docstring_and_future_import_and_blocks_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            outside = Path(tmp) / "outside.py"
            outside.write_text('OUTSIDE_SECRET = "ghp_1234567890abcdef1234567890abcdef1234"\n', encoding="utf-8")

            app_py = root / "app.py"
            app_py.write_text(
                '"""\nMulti-line module docstring.\n"""\n'
                "from __future__ import annotations\n\n"
                'API_TOKEN = "ghp_1234567890abcdef1234567890abcdef1234"\n',
                encoding="utf-8",
            )

            report = AuditReport(
                target_name="demo",
                target_path=str(root),
                summary=AuditSummary(total_score=60.0, grade="D"),
                secrets=[
                    SecretFinding(
                        rule_id="OG-SEC-001",
                        rule_name="GitHub PAT",
                        severity=Severity.HIGH,
                        file_path="app.py",
                        line_number=6,
                        matched_masked="ghp_***1234",
                        raw_hash="h1",
                    ),
                    SecretFinding(
                        rule_id="OG-SEC-001",
                        rule_name="GitHub PAT",
                        severity=Severity.HIGH,
                        file_path="../outside.py",
                        line_number=1,
                        matched_masked="ghp_***1234",
                        raw_hash="h2",
                    ),
                ],
            )

            res = SecretRemediator().remediate(root, report, apply=True)
            self.assertEqual(res.files_modified, 1)
            self.assertEqual(res.findings_remediated, 1)

            modified = app_py.read_text(encoding="utf-8")
            ast.parse(modified)  # Must not raise SyntaxError
            self.assertLess(
                modified.index("from __future__ import annotations"),
                modified.index("import os"),
            )
            self.assertIn('os.getenv("API_TOKEN", "")', modified)
            self.assertIn("ghp_1234567890abcdef1234567890abcdef1234", outside.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
