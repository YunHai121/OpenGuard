"""Tests for Round #90 AIBOM weight formats and LLM model/provider discovery."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from openguard.aibom import discover_ai_assets


class TestAibomModelsAndFormats(unittest.TestCase):
    """Verify .pth/.keras weight discovery and expanded LLM model/provider mapping."""

    def test_discovers_pth_keras_and_expanded_llm_providers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "weights.pth").write_bytes(b"dummy-pth")
            (root / "model.keras").write_bytes(b"dummy-keras")
            (root / "app.py").write_text(
                "\n".join(
                    [
                        'client.chat(model="ernie-4.0-turbo")',
                        'client.chat(model="hunyuan-turbo")',
                        'client.chat(model="gemma-2-9b-it")',
                        'client.chat(model="phi-4-mini")',
                        'client.chat(model="nova-pro-v1")',
                    ]
                ),
                encoding="utf-8",
            )
            aibom = discover_ai_assets(root)
            by_name = {a.name: a for a in aibom.assets}
            self.assertIn("weights.pth", by_name)
            self.assertFalse(by_name["weights.pth"].safe_format)
            self.assertIn("model.keras", by_name)
            self.assertEqual(by_name["ernie-4.0-turbo"].provider, "Baidu (ERNIE)")
            self.assertEqual(by_name["hunyuan-turbo"].provider, "Tencent (Hunyuan)")
            self.assertEqual(by_name["gemma-2-9b-it"].provider, "Google")
            self.assertEqual(by_name["phi-4-mini"].provider, "Microsoft")
            self.assertEqual(by_name["nova-pro-v1"].provider, "AWS Bedrock")


if __name__ == "__main__":
    unittest.main()
