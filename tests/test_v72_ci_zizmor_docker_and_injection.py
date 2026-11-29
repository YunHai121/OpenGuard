import tempfile
import unittest
from pathlib import Path

from openguard.scanners.ci_workflow_scanner import CIWorkflowScanner


class TestCIZizmorDockerAndInjection(unittest.TestCase):
    def test_github_workflow_catches_docker_uses_latest_and_extended_injections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "zizmor.yml").write_text(
                "on:\n  workflow_dispatch:\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: docker://alpine:latest\n      - run: echo ${{ github.event.pull_request.head.ref }}\n      - run: echo ${{ github.event.inputs.target }}\n",
                encoding="utf-8",
            )

            findings = CIWorkflowScanner().scan_repository(root)
            rules = [f.rule_id for f in findings]
            self.assertIn("OG-CI-006", rules)
            self.assertEqual(rules.count("OG-CI-004"), 2)


if __name__ == "__main__":
    unittest.main()
