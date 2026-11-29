import unittest

from openguard.config import is_path_excluded


class TestConfigExcludeAndDiffPaths(unittest.TestCase):
    def test_is_path_excluded_does_not_overmatch_sibling_prefix(self) -> None:
        patterns = ["src/v1", "docs/gen/**", "legacy/*"]
        self.assertTrue(is_path_excluded("src/v1", patterns))
        self.assertTrue(is_path_excluded("src/v1/handler.py", patterns))
        self.assertFalse(is_path_excluded("src/v10/handler.py", patterns))
        self.assertFalse(is_path_excluded("src/v1_backup.py", patterns))

        self.assertTrue(is_path_excluded("docs/gen/api.md", patterns))
        self.assertTrue(is_path_excluded("docs/gen/sub/ref.md", patterns))
        self.assertFalse(is_path_excluded("docs/general/intro.md", patterns))

        self.assertTrue(is_path_excluded("legacy/old.py", patterns))
        self.assertFalse(is_path_excluded("legacy_v2/new.py", patterns))


if __name__ == "__main__":
    unittest.main()
