"""Tests for Round #87 DependencyRemediator PEP 508 bounds, markers, and npm optionalDependencies."""

from __future__ import annotations

import json
import unittest

from openguard.remediation.dep_remediator import DependencyRemediator


class TestDepRemediatorBoundsAndMarkers(unittest.TestCase):
    """Verify PEP 508 upper bounds / markers and npm optionalDependencies upgrades."""

    def test_requirements_txt_preserves_upper_bound_and_markers(self) -> None:
        src = "requests>=2.28.0,<3.0; python_version >= '3.10'\n"
        updated, changed, breaking, skipped = DependencyRemediator._upgrade_requirements_txt(
            src, {("pypi", "requests"): "2.32.3"}, allow_major=False
        )
        self.assertEqual(len(changed), 1)
        self.assertEqual(breaking, [])
        self.assertEqual(skipped, [])
        self.assertEqual(updated, "requests>=2.32.3,<3.0; python_version >= '3.10'\n")

    def test_pyproject_toml_preserves_bounds_and_package_json_optional_deps(self) -> None:
        pyproject = '[project]\ndependencies = [\n  "requests>=2.28.0,<3.0",\n  "urllib3==1.26.15; python_version >= \'3.8\'",\n]\n'
        updated_py, changed_py, _, _ = DependencyRemediator._upgrade_pyproject_toml(
            pyproject,
            {("pypi", "requests"): "2.32.3", ("pypi", "urllib3"): "2.2.2"},
            allow_major=True,
        )
        self.assertEqual(len(changed_py), 2)
        self.assertIn('"requests>=2.32.3,<3.0"', updated_py)
        self.assertIn('"urllib3==2.2.2; python_version >= \'3.8\'"', updated_py)

        pkg_json = json.dumps(
            {
                "name": "demo",
                "optionalDependencies": {"axios": "^1.6.0"},
                "overrides": {"lodash": "4.17.20"},
            }
        )
        updated_js, changed_js, _, _ = DependencyRemediator._upgrade_package_json(
            pkg_json,
            {("npm", "axios"): "1.7.7", ("npm", "lodash"): "4.17.21"},
            allow_major=True,
        )
        self.assertEqual(len(changed_js), 2)
        parsed = json.loads(updated_js)
        self.assertEqual(parsed["optionalDependencies"]["axios"], "^1.7.7")
        self.assertEqual(parsed["overrides"]["lodash"], "^4.17.21")


if __name__ == "__main__":
    unittest.main()
