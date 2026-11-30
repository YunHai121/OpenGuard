"""Tests for Round #94 monorepo subdirectory --relative git diff & base_ref validation."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

from openguard.baseline import get_git_diff_added_lines


class TestBaselineMonorepoRelativeDiff(unittest.TestCase):
    """Verify --relative diff paths in monorepo subdirectories and unsafe base_ref rejection."""

    def test_subdirectory_diff_returns_relative_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init"], cwd=str(root), check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "ci@example.com"], cwd=str(root), check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "CI"], cwd=str(root), check=True, capture_output=True)

            sub = root / "packages" / "api"
            sub.mkdir(parents=True)
            (sub / "app.py").write_text("x = 1\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(root), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=str(root), check=True, capture_output=True)

            (sub / "app.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=str(root), check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "update"], cwd=str(root), check=True, capture_output=True)

            added = get_git_diff_added_lines(sub, base_ref="HEAD~1")
            self.assertIn("app.py", added)
            self.assertIn(2, added["app.py"])
            self.assertNotIn("packages/api/app.py", added)

    def test_rejects_whitespace_or_option_base_ref(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(get_git_diff_added_lines(root, base_ref="--output=/tmp/x"), {})
            self.assertEqual(get_git_diff_added_lines(root, base_ref="main --stat"), {})


if __name__ == "__main__":
    unittest.main()
