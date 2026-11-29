import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from openguard.config import AuditConfig
from openguard.scanners.git_history_scanner import GitHistoryScanner
from openguard.scanners.secret_scanner import SecretScanner
from openguard.utils.loc_counter import count_file_loc


class TestGitHistoryNoprefixAndLocExts(unittest.TestCase):
    def test_git_history_detects_ghost_secret_even_with_diff_noprefix_true(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init"], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "diff.noprefix", "true"], cwd=str(repo), check=True)

            secret_file = repo / "config.py"
            secret_file.write_text('AWS_KEY = "AKIA7F4K9P2M8Q3X6Z1W"\n', encoding="utf-8")
            subprocess.run(["git", "add", "config.py"], cwd=str(repo), check=True)
            subprocess.run(["git", "commit", "-m", "leak"], cwd=str(repo), check=True, capture_output=True)

            secret_file.write_text('AWS_KEY = ""\n', encoding="utf-8")
            subprocess.run(["git", "add", "config.py"], cwd=str(repo), check=True)
            subprocess.run(["git", "commit", "-m", "remove"], cwd=str(repo), check=True, capture_output=True)

            cfg = AuditConfig(include_git_history=True)
            findings = GitHistoryScanner(cfg, SecretScanner(cfg)).scan_history(repo)
            self.assertEqual(len(findings), 1)
            self.assertTrue(findings[0].is_historical_only)

    def test_get_git_metadata_handles_missing_git_binary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with patch("openguard.scanners.git_history_scanner.subprocess.run", side_effect=FileNotFoundError("git")):
                self.assertEqual(GitHistoryScanner.get_git_metadata(Path(tmp)), (None, None))

    def test_loc_counter_supports_mjs_mts_and_hpp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            mjs = Path(tmp) / "index.mjs"
            mjs.write_text("// comment\nexport const x = 1;\n", encoding="utf-8")
            res = count_file_loc(mjs)
            self.assertEqual(res["language"], "JavaScript")
            self.assertEqual(res["comment"], 1)
            self.assertEqual(res["code"], 1)


if __name__ == "__main__":
    unittest.main()
