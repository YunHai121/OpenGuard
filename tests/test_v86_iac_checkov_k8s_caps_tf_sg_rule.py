"""Regression tests for Round #78: Checkov/Trivy-Config-benchmarked K8s capabilities & Terraform sg_rule."""

from __future__ import annotations

import unittest

from openguard.scanners.iac_scanner import IaCScanner


class TestIaCCheckovK8sCapsAndTfSgRule(unittest.TestCase):
    def test_kubernetes_capabilities_add_and_ephemeral_container_detected(self) -> None:
        manifest = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      containers:
        - name: app
          securityContext:
            capabilities:
              add: ["NET_ADMIN", "SYS_PTRACE"]
      ephemeralContainers:
        - name: debug
          securityContext:
            capabilities:
              add: ["SYS_ADMIN"]
"""
        findings = IaCScanner().scan_content(manifest, "deploy.yaml")
        cap_findings = [f for f in findings if f.rule_id == "OG-IAC-004"]
        self.assertEqual(len(cap_findings), 2)

    def test_terraform_aws_security_group_rule_ingress_vs_egress(self) -> None:
        tf = """
resource "aws_security_group_rule" "allow_all_in" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}

resource "aws_security_group_rule" "allow_all_out" {
  type        = "egress"
  from_port   = 0
  to_port     = 0
  protocol    = "-1"
  cidr_blocks = ["0.0.0.0/0"]
}
"""
        findings = IaCScanner().scan_content(tf, "network.tf")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "OG-IAC-007")


if __name__ == "__main__":
    unittest.main()
