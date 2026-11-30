"""Regression tests for Round #83: OSV-Scanner/Trivy-benchmarked OSV metadata & typosquatting."""

from __future__ import annotations

import unittest
from unittest.mock import MagicMock, patch

from openguard.models import DependencyComponent, Severity
from openguard.scanners.vuln_scanner import VulnScanner


class TestVulnOsvSeverityFixedAndTyposquat(unittest.TestCase):
    def test_extracts_osv_severity_fixed_version_and_cve_kev_alias(self) -> None:
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "results": [
                {
                    "vulns": [
                        {
                            "id": "GHSA-9999-xxxx-1111",
                            "aliases": ["CVE-2024-23334"],
                            "summary": "Directory traversal in aiohttp",
                            "database_specific": {"severity": "CRITICAL"},
                            "affected": [
                                {
                                    "ranges": [
                                        {
                                            "type": "ECOSYSTEM",
                                            "events": [{"introduced": "0"}, {"fixed": "3.9.2"}],
                                        }
                                    ]
                                }
                            ],
                        }
                    ]
                }
            ]
        }
        mock_client = MagicMock()
        mock_client.__enter__.return_value = mock_client
        mock_client.post.return_value = mock_resp

        comp = DependencyComponent(
            name="aiohttp",
            version="3.9.1",
            ecosystem="PyPI",
            source_file="requirements.txt",
        )
        with patch("openguard.scanners.vuln_scanner.httpx.Client", return_value=mock_client):
            findings = VulnScanner(offline=False)._query_osv_batch([comp])

        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.id, "GHSA-9999-xxxx-1111")
        self.assertEqual(f.severity, Severity.CRITICAL)
        self.assertEqual(f.fixed_version, "3.9.2")
        self.assertTrue(f.in_cisa_kev)
        self.assertEqual(f.epss_score, 0.812)

    def test_typosquatting_detects_crossenv_and_botocore_clone(self) -> None:
        comps = [
            DependencyComponent(name="crossenv", version="1.0.0", ecosystem="npm", source_file="package.json"),
            DependencyComponent(name="boto3s", version="1.0.0", ecosystem="PyPI", source_file="requirements.txt"),
        ]
        findings = VulnScanner(offline=True).scan_components(comps)
        typo_ids = [f.id for f in findings]
        self.assertIn("OG-TYPO-CROSSENV", typo_ids)
        self.assertIn("OG-TYPO-BOTO3S", typo_ids)


if __name__ == "__main__":
    unittest.main()
