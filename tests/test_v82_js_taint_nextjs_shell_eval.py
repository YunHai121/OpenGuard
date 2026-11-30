"""Regression tests for Round #74: Semgrep-JS/CodeQL-benchmarked JSTaintAnalyzer."""

from __future__ import annotations

import unittest

from openguard.scanners.js_taint_analyzer import JSTaintAnalyzer


class TestJSTaintNextJSShellAndEval(unittest.TestCase):
    def test_nextjs_app_router_spawn_shell_and_eval(self) -> None:
        code = """
export const GET = async (req) => {
  const cmd = req.nextUrl.searchParams.get("cmd");
  spawn(cmd, [], { shell: true });
};

export const POST = async (req) => {
  const { code } = req.body;
  eval(code);
};
"""
        findings = JSTaintAnalyzer().analyze(code, "route.ts")
        rule_ids = [f.rule_id for f in findings]
        self.assertIn("OG-TAINT-JS-001", rule_ids)
        self.assertIn("OG-TAINT-JS-006", rule_ids)

    def test_react_dangerously_set_inner_html_and_res_sendfile(self) -> None:
        code = """
app.get("/view", (req, res) => {
  const { html, tpl } = req.query;
  res.sendFile(tpl);
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
});
"""
        findings = JSTaintAnalyzer().analyze(code, "page.tsx")
        rule_ids = [f.rule_id for f in findings]
        self.assertIn("OG-TAINT-JS-002", rule_ids)
        self.assertIn("OG-TAINT-JS-004", rule_ids)

    def test_safe_spawn_without_shell_and_dompurify_clean(self) -> None:
        code = """
app.get("/safe", (req, res) => {
  const { cmd, html } = req.query;
  const qs = new URLSearchParams({ q: cmd });
  fetch(`/api/search?${qs.toString()}`);
  spawn("ls", [cmd], { shell: false });
  res.send(DOMPurify.sanitize(html));
});
"""
        findings = JSTaintAnalyzer().analyze(code, "safe.ts")
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
