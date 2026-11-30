"""Regression tests for Round #73: Semgrep/CodeQL-benchmarked PythonTaintAnalyzer."""

from __future__ import annotations

import unittest

from openguard.scanners.taint_analyzer import PythonTaintAnalyzer


class TestPythonTaintSemgrepCodeQL(unittest.TestCase):
    def test_tuple_unpacking_and_asyncio_subprocess_shell(self) -> None:
        code = """
import asyncio
import os

async def handle(request):
    safe_id, raw_cmd = "ok", request.args["cmd"]
    os.system(safe_id)
    await asyncio.create_subprocess_shell(raw_cmd)
"""
        findings = PythonTaintAnalyzer().analyze(code, "app.py")
        cmd_findings = [f for f in findings if f.rule_id == "OG-TAINT-PY-002"]
        self.assertEqual(len(cmd_findings), 1)
        self.assertIn("create_subprocess_shell", cmd_findings[0].snippet)

    def test_keyword_arg_sqli_with_flask_request(self) -> None:
        code = """
import flask

def query_user(cursor):
    u = flask.request.args.get("u")
    cursor.execute(sql=f"SELECT * FROM users WHERE name='{u}'")
"""
        findings = PythonTaintAnalyzer().analyze(code, "db.py")
        sqli_findings = [f for f in findings if f.rule_id == "OG-TAINT-PY-001"]
        self.assertEqual(len(sqli_findings), 1)
        self.assertEqual(sqli_findings[0].cwe_id, "CWE-89")

    def test_ssti_and_safe_static_template(self) -> None:
        code = """
import jinja2

def render_views(request):
    safe_tpl = jinja2.Template("Hello {{ name }}")
    raw_tpl = request.form["tpl"]
    vuln_tpl = jinja2.Template(raw_tpl)
    return safe_tpl, vuln_tpl
"""
        findings = PythonTaintAnalyzer().analyze(code, "views.py")
        ssti_findings = [f for f in findings if f.rule_id == "OG-TAINT-PY-005"]
        self.assertEqual(len(ssti_findings), 1)
        self.assertEqual(ssti_findings[0].cwe_id, "CWE-94")


if __name__ == "__main__":
    unittest.main()
