"""Tests for Round #85 OpenSSF Scorecard-aligned governance checks."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from openguard.scanners.governance_checker import GovernanceChecker


class TestGovernanceScorecardPlatforms(unittest.TestCase):
    """Verify multi-platform CI, README variants, GitLab templates, and pre-commit config."""

    def test_recognizes_zh_readme_circleci_gitlab_templates_and_precommit_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.zh-CN.md").write_text(
                "# Demo\n\n## 快速开始\n\n```bash\npip install demo\n```\n" + ("说明文档内容 " * 40),
                encoding="utf-8",
            )
            (root / ".circleci").mkdir()
            (root / ".circleci" / "config.yml").write_text("version: 2.1\n", encoding="utf-8")
            (root / ".gitlab" / "issue_templates").mkdir(parents=True)
            (root / ".gitlab" / "issue_templates" / "bug.md").write_text("Bug report\n", encoding="utf-8")
            (root / ".pre-commit-config.yaml").write_text("repos: []\n", encoding="utf-8")

            items = {
                item.check_id: item
                for item in GovernanceChecker().check_repository(root, "MIT", [])
            }
            self.assertTrue(items["OG-GOV-001"].passed)
            self.assertTrue(items["OG-GOV-009"].passed)
            self.assertTrue(items["OG-GOV-011"].passed)
            self.assertTrue(items["OG-GOV-012"].passed)

    def test_recognizes_jenkinsfile_and_code_of_conduct(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Jenkinsfile").write_text("pipeline { agent any }\n", encoding="utf-8")
            (root / "CODE_OF_CONDUCT.md").write_text("# Code of Conduct\n", encoding="utf-8")

            items = {
                item.check_id: item
                for item in GovernanceChecker().check_repository(root, "Apache-2.0", [])
            }
            self.assertTrue(items["OG-GOV-009"].passed)
            self.assertTrue(items["OG-GOV-011"].passed)


if __name__ == "__main__":
    unittest.main()
