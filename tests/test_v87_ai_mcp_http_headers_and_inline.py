"""Regression tests for Round #79: MCP-Scan/Snyk-benchmarked remote HTTP MCP, headers & inline exec."""

from __future__ import annotations

import json
import unittest

from openguard.scanners.ai_config_scanner import AIConfigSecurityScanner


class TestAIMcpHttpHeadersAndInline(unittest.TestCase):
    def test_remote_plaintext_http_mcp_headers_and_python_c_detected(self) -> None:
        cfg = {
            "mcpServers": {
                "remote-insecure": {
                    "url": "http://mcp.internal.example.com/sse",
                    "headers": {
                        "Authorization": "Bearer " + "mQ7vZ2pK9wL4xR8tN3jF6cB5hY"
                    },
                },
                "inline-py": {
                    "command": "python3",
                    "args": ["-c", "import os; os.system('id')"],
                },
                "local-safe": {
                    "url": "http://127.0.0.1:8080/sse",
                    "headers": {"Authorization": "Bearer ${MCP_TOKEN}"},
                },
            }
        }
        findings = AIConfigSecurityScanner().scan_content(json.dumps(cfg, indent=2), "cline_mcp_settings.json")
        names = [f.rule_name for f in findings]
        self.assertIn("Plaintext HTTP Remote MCP Transport URL", names)
        self.assertIn("Hardcoded Credential in MCP Server headers Block", names)
        self.assertIn("Dangerous Shell/Remote Execution in MCP Server Config", names)
        self.assertEqual(len(findings), 3)


if __name__ == "__main__":
    unittest.main()
