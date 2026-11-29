import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from openguard.scanners.ci_workflow_scanner import CIWorkflowScanner


class TestCIPipeToShellAndSymlink(unittest.TestCase):
    def test_detects_sudo_env_and_absolute_shell_pipe_in_gitlab_and_github_ci(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(
                "on: push\npermissions:\n  contents: read\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: curl -fsSL https://example.com/setup.sh | sudo bash\n      - run: wget -qO- https://example.com/a.sh | /bin/sh\n",
                encoding="utf-8",
            )
            (root / ".gitlab-ci.yml").write_text(
                "image: python:3.11-slim\ntest:\n  script:\n    - curl -sSL https://example.com/init.sh | env ash\n",
                encoding="utf-8",
            )

            findings = CIWorkflowScanner().scan_repository(root)
            og_ci_005 = [f for f in findings if f.rule_id == "OG-CI-005"]
            self.assertEqual(len(og_ci_005), 3)

    def test_scan_repository_handles_oserror_and_external_relative_to_valueerror(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            sub = root / "external_link"
            sub.mkdir()

            orig_iterdir = Path.iterdir

            def _flaky_iterdir(self_path: Path):
                if self_path.name == "workflows":
                    raise PermissionError("denied")
                return orig_iterdir(self_path)

            with patch.object(Path, "iterdir", _flaky_iterdir):
                with patch(
                    "openguard.scanners.ci_workflow_scanner.os.walk",
                    return_value=[(str(Path(tmp).parent / "outside"), [], [".gitlab-ci.yml"])],
                ):
                    findings = CIWorkflowScanner().scan_repository(root)
            self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
