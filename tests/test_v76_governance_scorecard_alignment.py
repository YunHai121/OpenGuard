import tempfile
import unittest
from pathlib import Path

from openguard.scanners.governance_checker import GovernanceChecker


class TestGovernanceScorecardAlignment(unittest.TestCase):
    def test_recognizes_gitlab_docs_security_contributing_go_tests_and_rejects_empty_workflows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitlab").mkdir()
            (root / "docs").mkdir()
            (root / ".github" / "workflows").mkdir(parents=True)  # empty dir should NOT count as CI
            (root / ".gitlab" / "SECURITY.md").write_text("# Security\n", encoding="utf-8")
            (root / "docs" / "CONTRIBUTING.md").write_text("# Contributing\n", encoding="utf-8")
            (root / "pkg").mkdir()
            (root / "pkg" / "handler_test.go").write_text("package pkg\n", encoding="utf-8")

            items = {i.check_id: i for i in GovernanceChecker().check_repository(root, "MIT", [])}
            self.assertTrue(items["OG-GOV-003"].passed)
            self.assertTrue(items["OG-GOV-005"].passed)
            self.assertTrue(items["OG-GOV-008"].passed)
            self.assertFalse(items["OG-GOV-009"].passed)


if __name__ == "__main__":
    unittest.main()
