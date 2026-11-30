"""Regression tests for Round #80: GoSec/SpotBugs/Semgrep-benchmarked Go & Java SAST rules."""

from __future__ import annotations

import unittest

from openguard.config import AuditConfig
from openguard.scanners.code_security_scanner import CodeSecurityScanner


class TestSASTGoJavaGoSecSpotBugs(unittest.TestCase):
    def test_go_gosec_sql_template_and_command_context(self) -> None:
        go_code = """package main
import (
    "context"
    "database/sql"
    "fmt"
    "html/template"
    "os/exec"
)
func handler(ctx context.Context, db *sql.DB, id string, cmd string, raw string) template.HTML {
    _ = exec.CommandContext(ctx, "bash", "-c", cmd)
    _, _ = db.QueryContext(ctx, fmt.Sprintf("SELECT * FROM users WHERE id=%s", id))
    return template.HTML(raw)
}
"""
        findings = CodeSecurityScanner(AuditConfig()).scan_content(go_code, "main.go")
        ids = [f.rule_id for f in findings]
        self.assertIn("OG-SAST-GO-002", ids)
        self.assertIn("OG-SAST-GO-004", ids)
        self.assertIn("OG-SAST-GO-005", ids)

    def test_java_shell_processbuilder_and_spel_injection(self) -> None:
        java_code = """
import org.springframework.expression.spel.standard.SpelExpressionParser;
public class Demo {
    public void run(String cmd, String expr) throws Exception {
        new ProcessBuilder("sh", "-c", cmd).start();
        SpelExpressionParser parser = new SpelExpressionParser();
        parser.parseExpression(expr).getValue();
    }
}
"""
        findings = CodeSecurityScanner(AuditConfig()).scan_content(java_code, "Demo.java")
        ids = [f.rule_id for f in findings]
        self.assertIn("OG-SAST-JAVA-002", ids)
        self.assertIn("OG-SAST-JAVA-004", ids)

    def test_safe_parameterized_go_and_java_clean(self) -> None:
        safe_go = """package main
func safe(db *sql.DB, id string) {
    _, _ = db.Query("SELECT * FROM users WHERE id=$1", id)
}
"""
        safe_java = """public class Safe {
    public void run() throws Exception {
        new ProcessBuilder("ls", "-la").start();
    }
}
"""
        scanner = CodeSecurityScanner(AuditConfig())
        self.assertEqual(scanner.scan_content(safe_go, "safe.go"), [])
        self.assertEqual(scanner.scan_content(safe_java, "Safe.java"), [])


if __name__ == "__main__":
    unittest.main()
