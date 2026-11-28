import tempfile
import unittest
from pathlib import Path

from openguard.config import AuditConfig
from openguard.scanners.code_security_scanner import CodeSecurityScanner
from openguard.scanners.iac_scanner import IaCScanner


class TestK8sNullAndSastExcludes(unittest.TestCase):
    def test_k8s_null_template_or_jobtemplate_does_not_crash(self) -> None:
        k8s_yaml = (
            "apiVersion: apps/v1\n"
            "kind: Deployment\n"
            "metadata:\n"
            "  name: empty-tmpl\n"
            "spec:\n"
            "  template:\n"
            "---\n"
            "apiVersion: batch/v1\n"
            "kind: CronJob\n"
            "metadata:\n"
            "  name: empty-cron\n"
            "spec:\n"
            "  jobTemplate:\n"
        )
        findings = IaCScanner().scan_content(k8s_yaml, "k8s.yaml")
        self.assertEqual(findings, [])

    def test_docker_compose_long_syntax_port_dict_exposure(self) -> None:
        compose = (
            "services:\n"
            "  db:\n"
            "    image: postgres:16\n"
            "    ports:\n"
            "      - target: 5432\n"
            "        published: 5432\n"
            "        host_ip: '0.0.0.0'\n"
        )
        findings = IaCScanner().scan_content(compose, "compose.yml")
        self.assertTrue(any(f.rule_id == "OG-IAC-003" and "5432" in f.snippet for f in findings))

    def test_code_security_scanner_skips_default_exclude_dirs_even_with_empty_excludes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nm = root / "node_modules" / "pkg"
            nm.mkdir(parents=True)
            (nm / "index.js").write_text("eval(userInput);\n", encoding="utf-8")
            (root / "app.py").write_text("x = 1\n", encoding="utf-8")

            hits = CodeSecurityScanner(AuditConfig(exclude_patterns=[])).scan_directory(root)
            self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
