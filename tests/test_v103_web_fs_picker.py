"""Tests for Web Workbench local directory/file picker API (/api/fs/list & /api/fs/dialog)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

from openguard.web.app import create_app


class TestWebFsPicker(unittest.TestCase):
    """Verify /api/fs/list directory browsing, repo detection, and /api/fs/dialog."""

    def test_fs_list_returns_entries_and_repo_badge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_dir = root / "my-project"
            repo_dir.mkdir()
            (repo_dir / "pyproject.toml").write_text('[project]\nname="x"\n', encoding="utf-8")
            (root / "notes.py").write_text("print(1)\n", encoding="utf-8")

            client = TestClient(create_app(db_path=root / "history.db"))
            resp = client.get("/api/fs/list", params={"path": str(root)})
            self.assertEqual(resp.status_code, 200)
            data = resp.json()
            self.assertEqual(Path(data["current_path"]), root.resolve())
            names = {e["name"]: e for e in data["entries"]}
            self.assertIn("my-project", names)
            self.assertTrue(names["my-project"]["is_dir"])
            self.assertTrue(names["my-project"]["is_repo"])
            self.assertIn("notes.py", names)
            self.assertFalse(names["notes.py"]["is_dir"])

            missing = client.get("/api/fs/list", params={"path": str(root / "no-such-dir")})
            self.assertEqual(missing.status_code, 404)

    def test_fs_dialog_handles_selection_and_headless_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            client = TestClient(create_app(db_path=root / "history.db"))

            with patch(
                "openguard.web.app.subprocess.run",
                return_value=SimpleNamespace(returncode=0, stdout=json.dumps({"selected": str(root)}), stderr=""),
            ):
                ok = client.post("/api/fs/dialog", json={"mode": "dir", "initial_dir": str(root)})
                self.assertEqual(ok.status_code, 200)
                self.assertTrue(ok.json()["supported"])
                self.assertEqual(ok.json()["selected"], str(root))

            with patch(
                "openguard.web.app.subprocess.run",
                return_value=SimpleNamespace(returncode=1, stdout="", stderr="no display"),
            ):
                fallback = client.post("/api/fs/dialog", json={"mode": "file"})
                self.assertEqual(fallback.status_code, 200)
                self.assertFalse(fallback.json()["supported"])


if __name__ == "__main__":
    unittest.main()
