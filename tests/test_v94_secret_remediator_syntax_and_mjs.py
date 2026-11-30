"""Tests for Round #86 SecretRemediator syntax safety, kebab-case naming, and .mjs support."""

from __future__ import annotations

import ast
import tempfile
import unittest
from pathlib import Path

from openguard.auditor import OpenGuardAuditor
from openguard.config import AuditConfig
from openguard.remediation.secret_remediator import SecretRemediator


class TestSecretRemediatorSyntaxAndMjs(unittest.TestCase):
    """Verify prefixed string stripping, JS operator precedence, kebab-case keys, and .mjs."""

    def test_remediates_python_f_string_without_syntax_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            py_file = repo / "app.py"
            py_file.write_text(
                'OPENAI_KEY = f"sk-proj-K9mP4xR7vN2qL8wZ5cT1yB6hJ3fD0sA9eG4uW"\n',
                encoding="utf-8",
            )
            report = OpenGuardAuditor(AuditConfig(offline=True)).audit(repo)
            res = SecretRemediator().remediate(repo, report, apply=True)
            self.assertEqual(res.files_modified, 1)
            fixed = py_file.read_text(encoding="utf-8")
            ast.parse(fixed)
            self.assertIn('OPENAI_KEY = os.getenv("OPENAI_KEY", "")', fixed)

    def test_remediates_mjs_parenthesized_and_yaml_kebab_case_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            mjs_file = repo / "auth.mjs"
            mjs_file.write_text(
                'export const AUTH_HEADER = "Bearer " + "ghp_K9mP4xR7vN2qL8wZ5cT1yB6hJ3fD0sA9eG4u";\n',
                encoding="utf-8",
            )
            yml_file = repo / "config.yml"
            stripe_tok = "sk_live_" + "51N9xK2mP4rT7vW8zQ3yB6hJ1fD0sA9eG4uW"
            yml_file.write_text(
                f'stripe-secret: "{stripe_tok}"\n',
                encoding="utf-8",
            )
            report = OpenGuardAuditor(AuditConfig(offline=True)).audit(repo)
            res = SecretRemediator().remediate(repo, report, apply=True)
            self.assertGreaterEqual(res.files_modified, 2)
            self.assertIn('(process.env.AUTH_HEADER || "")', mjs_file.read_text(encoding="utf-8"))
            self.assertIn('"${STRIPE_SECRET}"', yml_file.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
