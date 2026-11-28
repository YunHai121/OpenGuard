import tempfile
import unittest
from pathlib import Path

from openguard.aibom import discover_ai_assets
from openguard.scanners.ml_model_scanner import inspect_pickle_bytes


class TestMLGadgetsAndAIBOMKwargs(unittest.TestCase):
    def test_detects_pickle_bypass_gadgets_open_loads_and_torch_hub(self) -> None:
        # Protocol 4 STACK_GLOBAL for builtins.open and _pickle.loads
        payload = (
            b"\x80\x04"
            b"\x8c\x08builtins\x8c\x04open\x93"
            b"\x8c\x07_pickle\x8c\x05loads\x93"
            b"\x8c\x09torch.hub\x8c\x04load\x93"
            b"."
        )
        hits = inspect_pickle_bytes(payload)
        self.assertIn("builtins.open", hits)
        self.assertIn("_pickle.loads", hits)
        self.assertIn("torch.hub.load", hits)

    def test_aibom_discovers_huggingface_keyword_args_and_main_unpinned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "train.py").write_text(
                'from transformers import AutoModel\n'
                'from datasets import load_dataset\n'
                'm = AutoModel.from_pretrained(pretrained_model_name_or_path="Qwen/Qwen2.5-7B", revision="v1.0.0")\n'
                'ds = load_dataset(path="org/private-corpus", revision="main")\n',
                encoding="utf-8",
            )
            report = discover_ai_assets(root)
            by_name = {a.name: a for a in report.assets}
            self.assertIn("Qwen/Qwen2.5-7B", by_name)
            self.assertTrue(by_name["Qwen/Qwen2.5-7B"].pinned)
            self.assertEqual(by_name["Qwen/Qwen2.5-7B"].purl, "pkg:huggingface/Qwen/Qwen2.5-7B@v1.0.0")
            self.assertIn("org/private-corpus", by_name)
            self.assertFalse(by_name["org/private-corpus"].pinned)


if __name__ == "__main__":
    unittest.main()
