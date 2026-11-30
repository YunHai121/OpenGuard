import json
import tempfile
import unittest
from pathlib import Path

from openguard.scanners.install_script_scanner import InstallScriptScanner


class TestLockfileV1AndInsecureGit(unittest.TestCase):
    def test_audits_v1_package_lock_and_git_plaintext_urls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock_v1 = {
                "name": "legacy-app",
                "lockfileVersion": 1,
                "dependencies": {
                    "evil-git": {
                        "version": "1.0.0",
                        "resolved": "git+http://evil.example/repo.git#deadbeef",
                    },
                    "weak-pkg": {
                        "version": "1.0.0",
                        "resolved": "https://registry.npmjs.org/weak-pkg/-/weak-pkg-1.0.0.tgz",
                        "integrity": "sha1-abc123",
                    },
                },
            }
            (root / "package-lock.json").write_text(json.dumps(lock_v1), encoding="utf-8")
            findings = InstallScriptScanner().scan_repository(root)
            ids = {f.id for f in findings}
            self.assertIn("OG-SUP-LOCK-001", ids)
            self.assertIn("OG-SUP-LOCK-002", ids)


if __name__ == "__main__":
    unittest.main()
