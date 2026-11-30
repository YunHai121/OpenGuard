"""Regression tests for Round #77: Zizmor/Scorecard-benchmarked CIWorkflowScanner."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from openguard.scanners.ci_workflow_scanner import CIWorkflowScanner


class TestCIZizmorSelfHostedAndInjection(unittest.TestCase):
    def test_self_hosted_runner_release_injection_and_secret_echo(self) -> None:
        wf = """name: Release
on: [pull_request, release]
permissions:
  contents: read
jobs:
  build:
    runs-on: [self-hosted, linux]
    steps:
      - name: Print release
        run: echo "${{ github.event.release.name }}"
      - name: Leak secret
        run: echo "${{ secrets.DEPLOY_TOKEN }}"
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "release.yml").write_text(wf, encoding="utf-8")

            findings = CIWorkflowScanner().scan_repository(root)
            rule_ids = [f.rule_id for f in findings]
            self.assertIn("OG-CI-009", rule_ids)
            self.assertIn("OG-CI-004", rule_ids)
            self.assertIn("OG-CI-008", rule_ids)


if __name__ == "__main__":
    unittest.main()
