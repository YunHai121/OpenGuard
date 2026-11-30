"""Tests for Round #95 SLSA v1.0 provenance structure & sha256 validation."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from openguard.models import AuditReport, AuditSummary, DependencyComponent
from openguard.reporters.slsa_provenance import render_slsa_provenance, verify_slsa_provenance


class TestSlsaProvenanceValidation(unittest.TestCase):
    """Verify SLSA predicate validation, 64-hex sha256 check, and POSIX subject normalization."""

    def test_rejects_empty_predicate_or_invalid_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            att = root / "bad.slsa.json"
            att.write_text(
                json.dumps(
                    {
                        "_type": "https://in-toto.io/Statement/v1",
                        "predicateType": "https://slsa.dev/provenance/v1",
                        "subject": [{"name": "demo#OG-1", "digest": {"sha256": "not-a-hex"}}],
                        "predicate": {},
                    }
                ),
                encoding="utf-8",
            )
            ok, errs = verify_slsa_provenance(att)
            self.assertFalse(ok)
            self.assertTrue(any("buildType" in e for e in errs))
            self.assertTrue(any("builder.id" in e for e in errs))
            self.assertTrue(any("Invalid sha256 digest" in e for e in errs))

    def test_valid_attestation_normalizes_windows_paths_and_verifies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sub = root / "sub"
            sub.mkdir()
            (sub / "requirements.txt").write_text("requests==2.32.3\n", encoding="utf-8")
            (root / "SECURITY.md").write_text("# Security\n", encoding="utf-8")
            report = AuditReport(
                target_path=str(root),
                target_name="demo",
                summary=AuditSummary(total_score=100.0, grade="A+", files_scanned=2, lines_scanned=2),
                components=[
                    DependencyComponent(
                        name="requests",
                        version="2.32.3",
                        ecosystem="PyPI",
                        source_file="sub\\requirements.txt",
                        direct=True,
                    )
                ],
            )
            prov = render_slsa_provenance(report)
            subj_names = [s["name"] for s in prov["subject"]]
            self.assertIn("sub/requirements.txt", subj_names)
            self.assertIn("SECURITY.md", subj_names)

            att = root / "ok.slsa.json"
            att.write_text(json.dumps(prov), encoding="utf-8")
            ok, errs = verify_slsa_provenance(att, repo_root=root)
            self.assertTrue(ok, errs)


if __name__ == "__main__":
    unittest.main()
