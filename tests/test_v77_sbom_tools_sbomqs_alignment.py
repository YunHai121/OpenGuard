import unittest

from openguard.sbom_tools import diff_cyclonedx_sboms, render_sbom_diff_markdown, score_sbom_quality


class TestSBOMToolsSbomqsAlignment(unittest.TestCase):
    def test_dual_or_license_is_not_flagged_as_copyleft_intro_and_md_escaped(self) -> None:
        before = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [], "vulnerabilities": []}
        after = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "components": [
                {
                    "name": "dual-pkg",
                    "version": "1.0.0",
                    "purl": "pkg:npm/dual-pkg@1.0.0",
                    "licenses": [{"expression": "MIT OR GPL-3.0-only"}],
                },
                {
                    "name": "gpl-pkg",
                    "version": "2.0.0",
                    "purl": "pkg:pypi/gpl-pkg@2.0.0",
                    "licenses": [{"license": {"id": "MIT"}}, {"license": {"id": "GPL-3.0-only"}}],
                },
            ],
            "vulnerabilities": [
                {
                    "id": "CVE-2026-9999",
                    "ratings": [{"severity": "HIGH"}],
                    "affects": [{"ref": "pkg:pypi/gpl-pkg@2.0.0"}],
                    "description": "Line1\nLine2 | pipe",
                }
            ],
        }
        diff = diff_cyclonedx_sboms(before, after)
        drifts = {d["component"]: d for d in diff.license_drifts}
        self.assertNotIn("dual-pkg", drifts)
        self.assertIn("gpl-pkg", drifts)
        self.assertEqual(drifts["gpl-pkg"]["is_copyleft_intro"], "true")

        md = render_sbom_diff_markdown(diff)
        self.assertIn("Line1 Line2 \\| pipe", md)

    def test_score_sbom_quality_rejects_empty_cyclonedx_15_tools_object(self) -> None:
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": "urn:uuid:1234",
            "metadata": {"timestamp": "2026-11-30T00:00:00Z", "tools": {"components": []}},
            "components": [],
        }
        qr = score_sbom_quality(sbom)
        ntia2 = next(c for c in qr.checks if c["id"] == "NTIA-2")
        self.assertFalse(ntia2["passed"])


if __name__ == "__main__":
    unittest.main()
