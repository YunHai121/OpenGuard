"""Regression tests for Round #97: Zizmor-benchmarked CIWorkflowScanner hardening."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from openguard.scanners.ci_workflow_scanner import CIWorkflowScanner


class TestCIZizmorEnvAndUnsecure(unittest.TestCase):
    def test_detects_commits_array_prt_merge_and_unsecure_commands(self) -> None:
        wf = """name: PR Audit
on: pull_request_target
permissions:
  contents: read
env:
  ACTIONS_ALLOW_UNSECURE_COMMANDS: true
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        with:
          ref: refs/pull/${{ github.event.pull_request.number }}/merge
      - name: Check commit
        run: echo "${{ github.event.commits[0].message }}"
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "pr.yml").write_text(wf, encoding="utf-8")

            findings = CIWorkflowScanner().scan_repository(root)
            by_id = {f.rule_id: f for f in findings}
            self.assertIn("OG-CI-003", by_id)
            self.assertIn("OG-CI-004", by_id)
            self.assertIn("OG-CI-010", by_id)
            self.assertEqual(by_id["OG-CI-010"].severity, "HIGH")

    def test_safe_env_binding_does_not_trigger_script_injection(self) -> None:
        wf = """name: Safe Issue Triage
on: issues
permissions:
  contents: read
jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - name: Safe echo
        env:
          ISSUE_TITLE: ${{ github.event.issue.title }}
        run: echo "$ISSUE_TITLE"
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "safe.yml").write_text(wf, encoding="utf-8")

            findings = CIWorkflowScanner().scan_repository(root)
            rule_ids = [f.rule_id for f in findings]
            self.assertNotIn("OG-CI-004", rule_ids)


if __name__ == "__main__":
    unittest.main()
