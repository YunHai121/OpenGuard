import unittest

from openguard.models import DependencyComponent
from openguard.scanners.vuln_scanner import VulnScanner, _safe_parse_version


class TestVulnScannerVersionsAndMonorepo(unittest.TestCase):
    def test_safe_parse_version_ignores_upper_bound_and_exclusion_specs(self) -> None:
        self.assertIsNone(_safe_parse_version("<3.0.0"))
        self.assertIsNone(_safe_parse_version("!=2.31.0"))
        self.assertEqual(str(_safe_parse_version(">=2.19.0,<3.0.0")), "2.19.0")

    def test_monorepo_multi_version_cves_are_not_deduped_away(self) -> None:
        scanner = VulnScanner(offline=True)
        comps = [
            DependencyComponent(
                name="lodash",
                version="4.17.15",
                ecosystem="npm",
                source_file="services/a/package-lock.json",
            ),
            DependencyComponent(
                name="lodash",
                version="4.17.20",
                ecosystem="npm",
                source_file="services/b/package-lock.json",
            ),
            DependencyComponent(
                name="requests",
                version="<3.0.0",
                ecosystem="PyPI",
                source_file="requirements.txt",
            ),
        ]
        findings = scanner.scan_components(comps)
        lodash_versions = {f.component_version for f in findings if f.id == "CVE-2021-23337"}
        self.assertEqual(lodash_versions, {"4.17.15", "4.17.20"})
        req_cves = [f for f in findings if f.component_name == "requests"]
        self.assertEqual(req_cves, [])


if __name__ == "__main__":
    unittest.main()
