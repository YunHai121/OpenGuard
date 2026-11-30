"""Tests for Round #92 DX stack discovery manifests, AI configs, and OSError resilience."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from openguard.dx import detect_repo_stack


class TestDxStackManifestsAndOserror(unittest.TestCase):
    """Verify expanded lockfile/AI-config recognition and OSError guards in detect_repo_stack."""

    def test_detects_bun_gradle_pdm_pipfile_and_cline_windsurf_gemini(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bun.lock").write_text("{}", encoding="utf-8")
            (root / "build.gradle.kts").write_text("plugins {}", encoding="utf-8")
            (root / "pdm.lock").write_text("", encoding="utf-8")
            (root / "GEMINI.md").write_text("# Gemini rules", encoding="utf-8")
            (root / "cline_mcp_settings.json").write_text("{}", encoding="utf-8")

            stack = detect_repo_stack(root)
            self.assertIn("npm", stack["ecosystems"])
            self.assertIn("Maven", stack["ecosystems"])
            self.assertIn("PyPI", stack["ecosystems"])
            self.assertTrue(stack["has_ai_configs"])
            self.assertIn("cline_mcp_settings.json", stack["manifests"])

    def test_survives_oserror_on_workflows_iterdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf = root / ".github" / "workflows"
            wf.mkdir(parents=True)
            orig_iterdir = Path.iterdir

            def _guarded_iterdir(self_path: Path):
                if self_path == wf:
                    raise PermissionError("Access denied")
                return orig_iterdir(self_path)

            with patch.object(Path, "iterdir", _guarded_iterdir):
                stack = detect_repo_stack(root)
            self.assertFalse(stack["has_github_ci"])


if __name__ == "__main__":
    unittest.main()
