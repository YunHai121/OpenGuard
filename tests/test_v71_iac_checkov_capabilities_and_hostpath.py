import unittest

from openguard.scanners.iac_scanner import IaCScanner


class TestIaCCheckovCapabilitiesAndHostPath(unittest.TestCase):
    def test_docker_compose_detects_host_pid_ipc_and_dangerous_cap_add(self) -> None:
        compose = (
            "services:\n"
            "  app:\n"
            "    image: python:3.11-slim\n"
            "    pid: host\n"
            "    ipc: host\n"
            "    cap_add:\n"
            "      - SYS_ADMIN\n"
            "      - NET_ADMIN\n"
        )
        findings = IaCScanner().scan_content(compose, "docker-compose.yml")
        rules = [f.rule_id for f in findings]
        self.assertEqual(rules.count("OG-IAC-003"), 2)
        self.assertIn("OG-IAC-001", rules)

    def test_kubernetes_detects_sensitive_hostpath_mounts(self) -> None:
        k8s_yaml = (
            "apiVersion: v1\n"
            "kind: Pod\n"
            "metadata:\n"
            "  name: risky-pod\n"
            "spec:\n"
            "  volumes:\n"
            "    - name: dockersock\n"
            "      hostPath:\n"
            "        path: /var/run/docker.sock\n"
            "    - name: hostetc\n"
            "      hostPath:\n"
            "        path: /etc\n"
            "  containers:\n"
            "    - name: app\n"
            "      image: nginx:1.25\n"
        )
        findings = IaCScanner().scan_content(k8s_yaml, "pod.yaml")
        iac_002 = [f for f in findings if f.rule_id == "OG-IAC-002"]
        self.assertEqual(len(iac_002), 2)
        sevs = {str(f.severity.value if hasattr(f.severity, 'value') else f.severity) for f in iac_002}
        self.assertEqual(sevs, {"CRITICAL", "HIGH"})


if __name__ == "__main__":
    unittest.main()
