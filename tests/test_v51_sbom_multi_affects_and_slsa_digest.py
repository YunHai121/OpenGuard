import json
import tempfile
import unittest
from pathlib import Path

from openguard.reporters.slsa_provenance import IN_TOTO_STATEMENT_TYPE, SLSA_PROVENANCE_PREDICATE_TYPE, verify_slsa_provenance
from openguard.sbom_tools import diff_cyclonedx_sboms, score_sbom_quality


class TestSBOMMultiAffectsAndSLSADigest(unittest.TestCase):
    def test_sbom_diff_indexes_all_affected_components_and_numeric_spec_version(self) -> None:
        before = {"bomFormat": "CycloneDX", "specVersion": "1.10", "serialNumber": "urn:uuid:1", "components": [], "vulnerabilities": []}
        after = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.10",
            "serialNumber": "urn:uuid:2",
            "metadata": {"timestamp": "2026-11-29T00:00:00Z", "tools": [{"name": "OpenGuard"}]},
            "components": [],
            "vulnerabilities": [
                {
                    "id": "CVE-2026-99999",
                    "ratings": [{"severity": "high"}],
                    "affects": [{"ref": "pkg:pypi/pkg-a@1.0"}, {"ref": "pkg:pypi/pkg-b@2.0"}],
                }
            ],
        }
        diff = diff_cyclonedx_sboms(before, after)
        self.assertEqual({v["ref"] for v in diff.new_vulnerabilities}, {"pkg:pypi/pkg-a@1.0", "pkg:pypi/pkg-b@2.0"})
        qr = score_sbom_quality(after)
        self.assertTrue(qr.checks[0]["passed"])

    def test_slsa_verify_rejects_stripped_subject_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
            att = root / "att.json"
            att.write_text(
                json.dumps(
                    {
                        "_type": IN_TOTO_STATEMENT_TYPE,
                        "predicateType": SLSA_PROVENANCE_PREDICATE_TYPE,
                        "subject": [{"name": "pyproject.toml", "digest": {}}],
                    }
                ),
                encoding="utf-8",
            )
            ok, errs = verify_slsa_provenance(att, repo_root=root)
            self.assertFalse(ok)
            self.assertTrue(any("Missing sha256 digest" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
