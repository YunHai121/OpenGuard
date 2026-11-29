import tempfile
import unittest
from pathlib import Path

from openguard.models import DependencyComponent, Severity, VulnerabilityFinding
from openguard.scanners.reachability_analyzer import ReachabilityAnalyzer


class TestMultilineJSReachability(unittest.TestCase):
    def test_multiline_es_import_marks_cve_call_reachable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "client.tsx").write_text(
                "import {\n"
                "  createFromFetch,\n"
                "  decodeReply\n"
                "} from 'react-server-dom-webpack/client';\n\n"
                "export async function load(resp: Response) {\n"
                "  return createFromFetch(resp);\n"
                "}\n",
                encoding="utf-8",
            )
            comp = DependencyComponent(
                name="react-server-dom-webpack",
                version="19.0.0",
                ecosystem="npm",
                source_file="package.json",
                direct=True,
            )
            vuln = VulnerabilityFinding(
                id="CVE-2025-55182",
                component_name="react-server-dom-webpack",
                component_version="19.0.0",
                ecosystem="npm",
                severity=Severity.CRITICAL,
                cvss_score=10.0,
                summary="React Server Components RCE",
                fixed_version="19.0.1",
            )
            ReachabilityAnalyzer().enrich(root, [comp], [vuln])
            self.assertTrue(vuln.reachable)
            self.assertEqual(vuln.reachability_level, "call_reachable")
            self.assertIn("client.tsx:1", vuln.import_locations)


if __name__ == "__main__":
    unittest.main()
