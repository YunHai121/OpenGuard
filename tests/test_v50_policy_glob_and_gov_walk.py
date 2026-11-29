import tempfile
import unittest
from pathlib import Path

from openguard.config import AuditConfig
from openguard.scanners.governance_checker import GovernanceChecker
from openguard.scanners.policy_engine import PolicyEngine


class TestPolicyGlobAndGovWalk(unittest.TestCase):
    def test_policy_engine_double_star_glob_matches_direct_child_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            (src / "app.py").write_text("danger_call(1)\n", encoding="utf-8")
            (src / "ignored.py").write_text("danger_call(2)\n", encoding="utf-8")

            cfg = AuditConfig(
                custom_sast_rules=[
                    {
                        "id": "OG-CUSTOM-GLOB",
                        "name": "Custom Glob Rule",
                        "pattern": r"\bdanger_call\s*\(",
                        "paths": ["src/**/*.py"],
                        "exclude_paths": ["src/**/ignored.py"],
                        "severity": "HIGH",
                    }
                ]
            )
            findings = PolicyEngine().scan_custom_code_rules(root, cfg)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].file_path, "src/app.py")

    def test_governance_checker_ignores_tests_inside_node_modules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nm_test = root / "node_modules" / "pkg"
            nm_test.mkdir(parents=True)
            (nm_test / "foo.test.js").write_text("test('x', () => {})\n", encoding="utf-8")

            items = GovernanceChecker().check_repository(root, "MIT", [])
            gov8 = next(i for i in items if i.check_id == "OG-GOV-008")
            self.assertFalse(gov8.passed)


if __name__ == "__main__":
    unittest.main()
