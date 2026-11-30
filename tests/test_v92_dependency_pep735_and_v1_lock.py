"""Tests for Round #84 dependency parser enhancements (PEP 735 & npm v1 lockfile)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from openguard.scanners.dependency_parser import DependencyParser


class TestDependencyPep735AndV1Lock(unittest.TestCase):
    """Verify PEP 735 dependency-groups and npm v1 nested lockfile parsing."""

    def test_pyproject_pep735_dependency_groups_parsed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text(
                "\n".join(
                    [
                        '[project]',
                        'name = "demo-pkg"',
                        'version = "0.1.0"',
                        'dependencies = ["requests>=2.31.0"]',
                        "",
                        "[dependency-groups]",
                        'dev = ["pytest>=8.0.0", {include-group = "lint"}]',
                        'lint = ["ruff==0.6.0"]',
                    ]
                ),
                encoding="utf-8",
            )
            components, _edges, _graph = DependencyParser().parse_repository(root)
            names = {c.name.lower(): c for c in components}
            self.assertIn("requests", names)
            self.assertIn("pytest", names)
            self.assertIn("ruff", names)
            self.assertEqual(names["pytest"].ecosystem, "PyPI")
            self.assertEqual(names["ruff"].version, "0.6.0")

    def test_package_lock_v1_nested_dependencies_and_edges(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock_data = {
                "name": "demo-app",
                "lockfileVersion": 1,
                "dependencies": {
                    "express": {
                        "version": "4.18.2",
                        "requires": {"accepts": "~1.3.8", "lodash": "4.17.21"},
                        "dependencies": {
                            "accepts": {
                                "version": "1.3.8",
                                "requires": {"mime-types": "~2.1.34"},
                                "dependencies": {
                                    "mime-types": {
                                        "version": "2.1.35",
                                    }
                                },
                            }
                        },
                    },
                    "lodash": {
                        "version": "4.17.21",
                    },
                },
            }
            (root / "package-lock.json").write_text(
                json.dumps(lock_data), encoding="utf-8"
            )
            components, edges, _graph = DependencyParser().parse_repository(root)
            by_name = {c.name: c for c in components}
            self.assertIn("express", by_name)
            self.assertIn("accepts", by_name)
            self.assertIn("mime-types", by_name)
            self.assertIn("lodash", by_name)

            self.assertTrue(by_name["express"].direct)
            self.assertFalse(by_name["accepts"].direct)
            self.assertFalse(by_name["mime-types"].direct)

            self.assertIn(("express", "accepts"), edges)
            self.assertIn(("express", "lodash"), edges)
            self.assertIn(("accepts", "mime-types"), edges)


if __name__ == "__main__":
    unittest.main()
