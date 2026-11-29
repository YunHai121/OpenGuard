import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from openguard.web.app import create_app


class TestTriageIgnoreDotfilesAndExts(unittest.TestCase):
    def test_triage_ignore_preserves_dotfiles_and_uses_language_comment_syntax(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            (root / ".github" / "workflows").mkdir(parents=True)
            wf = root / ".github" / "workflows" / "ci.yml"
            wf.write_text("on: push\n", encoding="utf-8")

            mjs = root / "index.mjs"
            mjs.write_text("const token = 'demo';\n", encoding="utf-8")

            cpp = root / "main.cpp"
            cpp.write_text('const char* k = "demo";\n', encoding="utf-8")

            client = TestClient(create_app(db_path=Path(tmp) / "history.db"))

            r1 = client.post(
                "/api/triage/ignore",
                json={"target": str(root), "file_path": ".github/workflows/ci.yml", "mode": "ignorefile"},
            )
            self.assertEqual(r1.status_code, 200)
            self.assertEqual(r1.json()["target"], ".github/workflows/ci.yml")
            ig_lines = (root / ".openguardignore").read_text(encoding="utf-8").splitlines()
            self.assertIn(".github/workflows/ci.yml", ig_lines)

            r2 = client.post(
                "/api/triage/ignore",
                json={"target": str(root), "file_path": "index.mjs", "line_number": 1, "mode": "inline"},
            )
            self.assertEqual(r2.status_code, 200)
            self.assertIn("// openguard: ignore", mjs.read_text(encoding="utf-8"))

            r3 = client.post(
                "/api/triage/ignore",
                json={"target": str(root), "file_path": "main.cpp", "line_number": 1, "mode": "inline"},
            )
            self.assertEqual(r3.status_code, 200)
            self.assertIn("// openguard: ignore", cpp.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
