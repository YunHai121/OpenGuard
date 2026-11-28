import tempfile
import unittest
from pathlib import Path

from openguard.scanners.ci_workflow_scanner import CIWorkflowScanner
from openguard.scanners.dockerfile_scanner import DockerfileScanner


class TestGitLabImageDictAndDockerfileMultiline(unittest.TestCase):
    def test_gitlab_ci_image_object_syntax_detects_latest(self) -> None:
        gitlab_ci = (
            "test_job:\n"
            "  image:\n"
            "    name: python:latest\n"
            "    entrypoint: [\"\"]\n"
            "  script:\n"
            "    - pytest\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / ".gitlab-ci.yml"
            p.write_text(gitlab_ci, encoding="utf-8")
            findings = CIWorkflowScanner().scan_repository(Path(tmp))
        self.assertTrue(any(f.rule_id == "OG-CI-006" and "python:latest" in f.snippet for f in findings))

    def test_dockerfile_multiline_pipe_to_shell_and_uid_zero_group(self) -> None:
        df = (
            "FROM python:3.11-slim\n"
            "RUN curl -fsSL https://example.com/install.sh \\\n"
            "    | bash\n"
            "USER 0:app\n"
        )
        findings = DockerfileScanner().scan_content(df, "Dockerfile")
        ids = {f.rule_id for f in findings}
        self.assertIn("OG-DOCKER-003", ids)
        self.assertIn("OG-DOCKER-002", ids)


if __name__ == "__main__":
    unittest.main()
