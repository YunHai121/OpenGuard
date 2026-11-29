import unittest

from openguard.config import AuditConfig
from openguard.scanners.code_security_scanner import CodeSecurityScanner


class TestSemgrepDeserializationSinks(unittest.TestCase):
    def test_detects_dill_cloudpickle_jsonpickle_joblib_and_yaml_unsafe_load(self) -> None:
        code = (
            "import dill, cloudpickle, jsonpickle, joblib, yaml\n"
            "def load_all(blob, text):\n"
            "    a = dill.loads(blob)\n"
            "    b = cloudpickle.loads(blob)\n"
            "    c = jsonpickle.decode(text)\n"
            "    d = joblib.load('model.joblib')\n"
            "    e = yaml.unsafe_load(text)\n"
            "    return a, b, c, d, e\n"
        )
        findings = CodeSecurityScanner(AuditConfig(offline=True)).scan_content(code, "loader.py")
        py002 = [f for f in findings if f.rule_id == "OG-SAST-PY-002"]
        py003 = [f for f in findings if f.rule_id == "OG-SAST-PY-003"]
        self.assertEqual(len(py002), 4)
        self.assertEqual(len(py003), 1)


if __name__ == "__main__":
    unittest.main()
