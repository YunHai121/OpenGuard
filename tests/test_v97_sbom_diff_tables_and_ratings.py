"""Tests for Round #89 SBOM diff markdown tables and multi-rating severity selection."""

from __future__ import annotations

import unittest

from openguard.sbom_tools import diff_cyclonedx_sboms, render_sbom_diff_markdown


class TestSbomDiffTablesAndRatings(unittest.TestCase):
    """Verify highest severity across multiple CycloneDX ratings and version/removed diff tables."""

    def test_diff_picks_highest_rating_and_renders_version_and_removed_tables(self) -> None:
        before = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {"name": "requests", "version": "2.28.0", "purl": "pkg:pypi/requests@2.28.0"},
                {"name": "legacy-pkg", "version": "1.0.0", "purl": "pkg:pypi/legacy-pkg@1.0.0"},
            ],
            "vulnerabilities": [],
        }
        after = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {"name": "requests", "version": "2.32.3", "purl": "pkg:pypi/requests@2.32.3"},
            ],
            "vulnerabilities": [
                {
                    "id": "CVE-2026-9999",
                    "ratings": [
                        {"severity": "low", "method": "CVSSv3"},
                        {"severity": "critical", "method": "CVSSv31"},
                    ],
                    "affects": [{"ref": "pkg:pypi/requests@2.32.3"}],
                    "description": "Multi-rating test vulnerability",
                }
            ],
        }
        diff = diff_cyclonedx_sboms(before, after)
        self.assertEqual(len(diff.new_vulnerabilities), 1)
        self.assertEqual(diff.new_vulnerabilities[0]["severity"], "CRITICAL")

        md = render_sbom_diff_markdown(diff)
        self.assertIn("### Version Changes", md)
        self.assertIn("`2.28.0` | `2.32.3`", md)
        self.assertIn("### Removed Components", md)
        self.assertIn("`legacy-pkg`", md)


if __name__ == "__main__":
    unittest.main()
