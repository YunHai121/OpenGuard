"""Tests for Round #96 Dockerfile multi-key ENV secret & SetUID/SetGID detection."""

from __future__ import annotations

import unittest

from openguard.scanners.dockerfile_scanner import DockerfileScanner


class TestDockerfileMultiEnvAndSetuid(unittest.TestCase):
    """Verify multi-key ENV secret extraction (OG-DOCKER-004) and SetUID/SetGID (OG-DOCKER-010)."""

    def test_detects_multi_key_env_secret_and_setuid(self) -> None:
        df = "\n".join(
            [
                "FROM python:3.12.7-slim",
                "ENV NODE_ENV=production API_KEY=sk-proj-K9mP4xR7vN2qL8wZ5cT1yB6hJ3fD0sA9",
                "RUN chmod 4755 /usr/local/bin/helper && chmod u+s /usr/local/bin/tool",
                "USER appuser",
            ]
        )
        findings = DockerfileScanner().scan_content(df, "Dockerfile")
        rule_ids = [f.rule_id for f in findings]
        self.assertIn("OG-DOCKER-004", rule_ids)
        self.assertIn("OG-DOCKER-010", rule_ids)

    def test_ignores_safe_chmod_and_placeholder_multi_env(self) -> None:
        df = "\n".join(
            [
                "FROM python:3.12.7-slim",
                "ENV NODE_ENV=production API_KEY=${API_KEY}",
                "RUN chmod 0755 /usr/local/bin/app",
                "USER appuser",
            ]
        )
        findings = DockerfileScanner().scan_content(df, "Dockerfile")
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
