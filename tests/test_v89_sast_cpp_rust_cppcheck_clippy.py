"""Regression tests for Round #81: Cppcheck/Flawfinder/Clippy-benchmarked C/C++ & Rust SAST."""

from __future__ import annotations

import unittest

from openguard.config import AuditConfig
from openguard.scanners.code_security_scanner import CodeSecurityScanner


class TestSASTCppRustCppcheckClippy(unittest.TestCase):
    def test_cpp_format_string_and_safe_literal_printf(self) -> None:
        c_code = """
#include <stdio.h>
void log_msg(const char *user_input) {
    printf(user_input);
    printf("%s\\n", user_input);
}
"""
        findings = CodeSecurityScanner(AuditConfig()).scan_content(c_code, "log.c")
        fmt_findings = [f for f in findings if f.rule_id == "OG-SAST-CPP-003"]
        self.assertEqual(len(fmt_findings), 1)
        self.assertEqual(fmt_findings[0].cwe_id, "CWE-134")

    def test_rust_disabled_tls_and_unsafe_fn_safety_doc(self) -> None:
        rs_code = """
pub fn make_client() {
    let _c = reqwest::Client::builder().danger_accept_invalid_certs(true).build();
}
/// # Safety
pub unsafe fn documented_fn() {}
pub unsafe fn undocumented_fn() {}
"""
        findings = CodeSecurityScanner(AuditConfig()).scan_content(rs_code, "net.rs")
        ids = [f.rule_id for f in findings]
        self.assertIn("OG-SAST-RS-004", ids)
        self.assertEqual(ids.count("OG-SAST-RS-003"), 1)


if __name__ == "__main__":
    unittest.main()
