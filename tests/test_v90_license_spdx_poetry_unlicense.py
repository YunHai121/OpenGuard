"""Regression tests for Round #82: SPDX normalization, Unlicense/CC0/0BSD & Poetry license detection."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from openguard.scanners.license_analyzer import LicenseAnalyzer, normalize_spdx_id


class TestLicenseSpdxPoetryUnlicense(unittest.TestCase):
    def test_spdx_normalization_avoids_substring_mit_and_handles_unlicense_cc0(self) -> None:
        self.assertNotEqual(normalize_spdx_id("Proprietary Limited"), "MIT")
        self.assertEqual(normalize_spdx_id("The Unlicense"), "Unlicense")
        self.assertEqual(normalize_spdx_id("CC0 1.0 Universal"), "CC0-1.0")
        self.assertEqual(normalize_spdx_id("0BSD"), "0BSD")
        self.assertEqual(normalize_spdx_id("Boost Software License 1.0"), "BSL-1.0")

    def test_detect_project_license_poetry_and_npm_dict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text(
                '[tool.poetry]\nname = "demo"\nlicense = "Apache-2.0"\n',
                encoding="utf-8",
            )
            self.assertEqual(LicenseAnalyzer().detect_project_license(root), "Apache-2.0")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text(
                '{"name": "demo", "license": {"type": "The Unlicense"}}',
                encoding="utf-8",
            )
            self.assertEqual(LicenseAnalyzer().detect_project_license(root), "Unlicense")


if __name__ == "__main__":
    unittest.main()
