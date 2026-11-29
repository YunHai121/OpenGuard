import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from openguard.dx import detect_repo_stack, run_doctor


class TestDxGitlabAndEdgeCases(unittest.TestCase):
    def test_detect_repo_stack_registers_gitlab_ci_and_precommit_yml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text("pyyaml>=6.0\n", encoding="utf-8")
            (root / ".gitlab-ci.yml").write_text("stages:\n  - test\n", encoding="utf-8")
            (root / ".pre-commit-config.yml").write_text("repos: []\n", encoding="utf-8")

            stack = detect_repo_stack(root)
            self.assertTrue(stack["has_gitlab_ci"])
            self.assertTrue(stack["has_ci"])
            self.assertIn("GitLab CI", stack["ecosystems"])
            self.assertTrue(stack["has_precommit"])

    def test_detect_repo_stack_survives_iterdir_permission_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sub").mkdir()
            orig_iterdir = Path.iterdir

            def _flaky_iterdir(self_path: Path):
                if self_path.name == "sub":
                    raise PermissionError("access denied")
                return orig_iterdir(self_path)

            with patch.object(Path, "iterdir", _flaky_iterdir):
                stack = detect_repo_stack(root)
            self.assertEqual(stack["repo_name"], root.name)
            self.assertIsInstance(stack["ecosystems"], list)

    def test_run_doctor_recognizes_gitlab_and_docs_codeowners(self) -> None:
        for rel in (".gitlab/CODEOWNERS", "docs/CODEOWNERS"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / ".gitlab-ci.yml").write_text("stages:\n  - test\n", encoding="utf-8")
                co = root / rel
                co.parent.mkdir(parents=True, exist_ok=True)
                co.write_text("* @maintainer\n", encoding="utf-8")

                doc = run_doctor(root)
                ci_check = next(c for c in doc["checks"] if c["id"] == "OG-DOC-05")
                self.assertEqual(ci_check["status"], "OK")
                self.assertIn("CODEOWNERS", ci_check["details"])


if __name__ == "__main__":
    unittest.main()
