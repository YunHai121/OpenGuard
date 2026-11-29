import unittest
import xml.etree.ElementTree as ET

from openguard.models import AuditReport, AuditSummary, FindingCategory, Severity, VulnerabilityFinding
from openguard.reporters.badge_generator import render_badge_svg
from openguard.reporters.html_reporter import render_html_report


class TestHtmlScriptEscapeAndBadgeXml(unittest.TestCase):
    def test_html_escapes_closing_script_in_meta_json_and_fallback_fixed_version(self) -> None:
        report = AuditReport(
            target_name="demo",
            target_path="/tmp/demo",
            scan_id="OG-</script><script>alert(1)</script>",
            summary=AuditSummary(total_score=75.0, grade="C"),
            vulnerabilities=[
                VulnerabilityFinding(
                    id="CVE-2026-1234",
                    component_name="pkg",
                    component_version="1.0.0",
                    ecosystem="PyPI",
                    severity=Severity.HIGH,
                    category=FindingCategory.VULNERABILITY,
                    fixed_version="",
                    summary="test",
                )
            ],
        )
        html_out = render_html_report(report)
        self.assertNotIn("</script><script>alert(1)", html_out)
        self.assertIn("<\\/script>", html_out)
        self.assertIn("安全版本 待上游发布", html_out)

    def test_badge_svg_escapes_xml_special_chars_in_grade(self) -> None:
        report = AuditReport(
            target_name="demo",
            target_path="/tmp/demo",
            summary=AuditSummary(total_score=96.0, grade="A+&<1>"),
        )
        svg = render_badge_svg(report)
        ET.fromstring(svg)  # Must parse cleanly as valid XML
        self.assertIn("A+&amp;&lt;1&gt;", svg)


if __name__ == "__main__":
    unittest.main()
