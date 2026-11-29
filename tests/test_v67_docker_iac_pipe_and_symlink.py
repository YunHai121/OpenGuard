import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from openguard.scanners.dockerfile_scanner import DockerfileScanner
from openguard.scanners.iac_scanner import IaCScanner


class TestDockerAndIaCPipeAndSymlink(unittest.TestCase):
    def test_dockerfile_catches_sudo_env_path_and_python3_pipe_to_shell(self) -> None:
        content = (
            "FROM python:3.11-slim\n"
            "RUN curl -fsSL https://example.com/install.sh | sudo bash\n"
            "RUN wget -qO- https://example.com/a.sh | /bin/sh\n"
            "RUN curl -sSL https://example.com/b.sh | env ash\n"
            "RUN curl -sSL https://example.com/c.py | python3\n"
            "USER appuser\n"
        )
        findings = DockerfileScanner().scan_content(content, "Dockerfile")
        og_docker_003 = [f for f in findings if f.rule_id == "OG-DOCKER-003"]
        self.assertEqual(len(og_docker_003), 4)

    def test_docker_and_iac_scanners_ignore_external_walk_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = Path(tmp).parent / "outside_target"

            with patch(
                "openguard.scanners.dockerfile_scanner.os.walk",
                return_value=[(str(outside), [], ["Dockerfile"])],
            ):
                self.assertEqual(DockerfileScanner().scan_repository(root), [])

            with patch(
                "openguard.scanners.iac_scanner.os.walk",
                return_value=[(str(outside), [], ["docker-compose.yml"])],
            ):
                self.assertEqual(IaCScanner().scan_repository(root), [])


if __name__ == "__main__":
    unittest.main()
