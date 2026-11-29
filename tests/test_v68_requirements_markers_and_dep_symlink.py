import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from openguard.scanners.dependency_parser import DependencyParser


class TestRequirementsMarkersAndDepSymlink(unittest.TestCase):
    def test_parses_environment_marker_in_requirements_and_repo_includes_tomli(self) -> None:
        repo_req = Path(__file__).resolve().parents[1] / "requirements.txt"
        self.assertIn("tomli>=2.0.1; python_version < '3.11'", repo_req.read_text(encoding="utf-8"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text(
                "PyYAML>=6.0.1\ntomli>=2.0.1; python_version < '3.11'\n",
                encoding="utf-8",
            )
            comps, _, _ = DependencyParser().parse_repository(root)
            by_name = {c.name.lower(): c for c in comps}
            self.assertIn("tomli", by_name)
            self.assertEqual(by_name["tomli"].version, "2.0.1")

    def test_parse_repository_ignores_external_walk_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = Path(tmp).parent / "outside_deps"
            with patch(
                "openguard.scanners.dependency_parser.os.walk",
                return_value=[(str(outside), [], ["requirements.txt"])],
            ):
                comps, edges, _ = DependencyParser().parse_repository(root)
            self.assertEqual(comps, [])
            self.assertEqual(edges, [])


if __name__ == "__main__":
    unittest.main()
