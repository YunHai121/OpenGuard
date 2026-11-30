import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from openguard.scanners.reachability_analyzer import PYPI_IMPORT_ALIASES, ReachabilityAnalyzer


class TestReachabilityMtsAliasesReexport(unittest.TestCase):
    def test_collects_mts_reexports_and_extended_pypi_aliases(self) -> None:
        self.assertIn("dateutil", PYPI_IMPORT_ALIASES["python-dateutil"])
        self.assertIn("openssl", PYPI_IMPORT_ALIASES["pyopenssl"])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "index.mts").write_text(
                "export { get } from 'axios';\nimport * as ld from 'lodash';\nld.template('x');\n",
                encoding="utf-8",
            )
            imports, calls = ReachabilityAnalyzer().collect_imports_and_calls(root)
            self.assertIn("axios", imports["npm"])
            self.assertIn("lodash", imports["npm"])
            self.assertIn("ld.template", calls["npm"])

    def test_ignores_external_walk_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = Path(tmp).parent / "outside_reach"
            with patch(
                "openguard.scanners.reachability_analyzer.os.walk",
                return_value=[(str(outside), [], ["app.py"])],
            ):
                imports, calls = ReachabilityAnalyzer().collect_imports_and_calls(root)
            self.assertEqual(dict(imports["PyPI"]), {})
            self.assertEqual(dict(calls["PyPI"]), {})


if __name__ == "__main__":
    unittest.main()
