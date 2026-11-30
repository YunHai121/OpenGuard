"""Regression tests for Round #72: Hadolint/Trivy-benchmarked Dockerfile rules."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from openguard.scanners.dockerfile_scanner import DockerfileScanner


class TestDockerfileHadolintTrivyRules(unittest.TestCase):
    def test_detects_sudo_chmod777_and_risky_expose(self) -> None:
        df = """FROM python:3.11.10-slim
RUN sudo apt-get update && chmod -R 777 /app
EXPOSE 22/tcp 8080
USER appuser
"""
        findings = DockerfileScanner().scan_content(df, "Dockerfile")
        rule_ids = [f.rule_id for f in findings]
        self.assertIn("OG-DOCKER-007", rule_ids)
        self.assertIn("OG-DOCKER-008", rule_ids)
        self.assertIn("OG-DOCKER-009", rule_ids)
        self.assertNotIn("OG-DOCKER-002", rule_ids)

    def test_clean_dockerfile_produces_zero_findings(self) -> None:
        df = """FROM python:3.11.10-slim
RUN chmod 750 /app
EXPOSE 8080/tcp
USER appuser
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Dockerfile").write_text(df, encoding="utf-8")
            findings = DockerfileScanner().scan_repository(root)
            self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
