import unittest

from openguard.utils.ast_analyzer import analyze_python_source


class TestAstAnalyzerEnvironGet(unittest.TestCase):
    def test_recognizes_nested_os_environ_get_and_dedups_assign_tags(self) -> None:
        src = (
            "import os\n"
            'TOKEN = os.environ.get("API_TOKEN", "fallback")\n'
            'ALT = os.getenv("ALT_TOKEN")\n'
        )
        ctxs = analyze_python_source(src, file_path="app.py")
        self.assertTrue(ctxs[2].is_env_lookup)
        self.assertEqual(ctxs[2].call_name, "os.environ.get")
        self.assertIn("env_lookup", ctxs[2].tags)
        self.assertEqual(sum(1 for t in ctxs[2].tags if t.startswith("assign:")), 1)
        self.assertTrue(ctxs[3].is_env_lookup)


if __name__ == "__main__":
    unittest.main()
