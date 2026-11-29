import unittest

from openguard.models import LicenseCompatibility, Severity
from openguard.scanners.license_analyzer import LicenseAnalyzer


class TestSpdxCompoundAndOrLicenses(unittest.TestCase):
    def test_conjunctive_and_licenses_pick_most_restrictive(self) -> None:
        compat, sev, _, _ = LicenseAnalyzer._check_pair("MIT", "MIT AND GPL-3.0")
        self.assertEqual(compat, LicenseCompatibility.INCOMPATIBLE)
        self.assertEqual(sev, Severity.HIGH)

        compat_agpl, sev_agpl, _, _ = LicenseAnalyzer._check_pair("MIT", "Apache-2.0 AND AGPL-3.0")
        self.assertEqual(compat_agpl, LicenseCompatibility.INCOMPATIBLE)
        self.assertEqual(sev_agpl, Severity.CRITICAL)

        compat_weak, sev_weak, _, _ = LicenseAnalyzer._check_pair("MIT", "MIT AND MPL-2.0")
        self.assertEqual(compat_weak, LicenseCompatibility.REVIEW_REQUIRED)
        self.assertEqual(sev_weak, Severity.MEDIUM)

    def test_disjunctive_or_and_parenthesized_licenses_pick_least_restrictive(self) -> None:
        compat_dual, _, _, _ = LicenseAnalyzer._check_pair("MIT", "(MIT OR GPL-3.0)")
        self.assertEqual(compat_dual, LicenseCompatibility.COMPATIBLE)

        compat_weak_or, sev_weak_or, _, _ = LicenseAnalyzer._check_pair("MIT", "LGPL-3.0 OR GPL-3.0")
        self.assertEqual(compat_weak_or, LicenseCompatibility.REVIEW_REQUIRED)
        self.assertEqual(sev_weak_or, Severity.MEDIUM)

        compat_nested, _, _, _ = LicenseAnalyzer._check_pair("MIT", "MIT OR (Apache-2.0 AND GPL-3.0)")
        self.assertEqual(compat_nested, LicenseCompatibility.COMPATIBLE)


if __name__ == "__main__":
    unittest.main()
