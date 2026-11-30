"""Regression tests for Round #76: Gitleaks/TruffleHog-benchmarked PyPI, Grafana & Postman tokens."""

from __future__ import annotations

import unittest

from openguard.scanners.secret_rules import build_builtin_secret_rules
from openguard.scanners.secret_scanner import SecretScanner


class TestGitleaksPyPIGrafanaPostmanTokens(unittest.TestCase):
    def test_builtin_rules_include_pypi_grafana_postman(self) -> None:
        self.assertGreaterEqual(len(build_builtin_secret_rules()), 60)

        # Construct synthetic tokens dynamically so repository self-audit remains clean
        pypi_tok = "pypi-AgE" + "cHlwaS5vcmcCJDM4ZjI5Y2Q0LWE4YjMtNDk2Ny05ZjAxLWFiY2RlZjEyMzQ1NgACJXsicGVybWlzc2lvbnMiOiAidXNlciJ9"
        grafana_tok = "glsa_" + "aB3dEf9GhIjKlMnOpQrStUvWxYz12345" + "_9a8b7c6d"
        postman_tok = "PMAK-" + "65a1b2c3d4e5f60718293a4b" + "-" + "1f2e3d4c5b6a79887766554433221100ab"

        sample = (
            f'TWINE_PASSWORD="{pypi_tok}"\n'
            f'GRAFANA_TOKEN="{grafana_tok}"\n'
            f'POSTMAN_API_KEY="{postman_tok}"\n'
        )
        outcome = SecretScanner().scan_content(sample, "deploy/.env")
        rule_ids = {f.rule_id for f in outcome.findings}
        self.assertIn("OG-SEC-054", rule_ids)
        self.assertIn("OG-SEC-055", rule_ids)
        self.assertIn("OG-SEC-056", rule_ids)


if __name__ == "__main__":
    unittest.main()
