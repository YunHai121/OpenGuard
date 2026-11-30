"""Regression tests for Round #98: Docker Compose default 0.0.0.0 port binding and security_opt unconfined."""

from __future__ import annotations

import unittest

from openguard.scanners.iac_scanner import IaCScanner


class TestIaCComposePortsAndSeccomp(unittest.TestCase):
    def test_detects_default_public_port_ipv6_and_unconfined_seccomp(self) -> None:
        compose = """services:
  redis:
    image: redis:7.2
    security_opt:
      - seccomp:unconfined
    ports:
      - "6379:6379"
      - "[::]:5432:5432/tcp"
      - published: 27017
        target: 27017
"""
        findings = IaCScanner().scan_content(compose, "docker-compose.yml")
        rule_ids = [f.rule_id for f in findings]
        self.assertIn("OG-IAC-010", rule_ids)
        self.assertEqual(rule_ids.count("OG-IAC-003"), 3)

    def test_allows_loopback_bound_sensitive_ports(self) -> None:
        compose = """services:
  db:
    image: postgres:16
    ports:
      - "127.0.0.1:5432:5432"
      - "[::1]:6379:6379"
      - host_ip: 127.0.0.1
        published: 3306
        target: 3306
"""
        findings = IaCScanner().scan_content(compose, "compose.yaml")
        self.assertEqual([f for f in findings if f.rule_id == "OG-IAC-003"], [])


if __name__ == "__main__":
    unittest.main()
