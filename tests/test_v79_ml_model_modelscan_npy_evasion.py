"""Regression tests for Round #71: ModelScan/Fickling-benchmarked MLModelScanner .npy/.npz & evasion fixes."""

from __future__ import annotations

import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from openguard.scanners.ml_model_scanner import MLModelScanner, inspect_pickle_bytes


def _build_npy_bytes(descr: str, payload: bytes) -> bytes:
    header_str = f"{{'descr': '{descr}', 'fortran_order': False, 'shape': (1,), }}".encode("latin1")
    # Pad header + newline to 16-byte alignment (per NumPy NPY v1.0 spec)
    preamble_len = 10
    total = preamble_len + len(header_str) + 1
    pad_len = (16 - (total % 16)) % 16
    header = header_str + (b" " * pad_len) + b"\n"
    return b"\x93NUMPY\x01\x00" + len(header).to_bytes(2, "little") + header + payload


class TestMLModelModelScanNpyAndEvasion(unittest.TestCase):
    def test_protocol0_trailing_padding_evasion_detected(self) -> None:
        # Protocol 0 pickle payload followed by >16 bytes of trailing whitespace/padding
        evasive_p0 = b"cos\nsystem\n(S'id'\ntR." + (b" " * 64)
        hits = inspect_pickle_bytes(evasive_p0)
        self.assertIn("os.system", hits)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "evasive.pkl").write_bytes(evasive_p0)
            findings = MLModelScanner().scan_repository(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule_id, "OG-ML-001")
            self.assertIn("os.system", findings[0].snippet)

    def test_expanded_modelscan_fickling_gadgets_detected(self) -> None:
        # Protocol 2 pickle calling shutil.rmtree
        shutil_payload = b"\x80\x02cshutil\nrmtree\n(X\x04\x00\x00\x00/tmp\x85R."
        self.assertIn("shutil.rmtree", inspect_pickle_bytes(shutil_payload))

        # Protocol 4 STACK_GLOBAL calling torch.storage._load_from_bytes
        torch_payload = (
            b"\x80\x04\x8c\rtorch.storage\x94\x8c\x10_load_from_bytes\x94\x93."
        )
        self.assertIn("torch.storage._load_from_bytes", inspect_pickle_bytes(torch_payload))

        # Protocol 4 STACK_GLOBAL calling asyncio.create_subprocess_shell
        async_payload = (
            b"\x80\x04\x8c\x07asyncio\x94\x8c\x17create_subprocess_shell\x94\x93."
        )
        self.assertIn("asyncio.create_subprocess_shell", inspect_pickle_bytes(async_payload))

    def test_malicious_npy_object_array_detected_and_numeric_npy_clean(self) -> None:
        malicious_pickle = b"\x80\x02cposix\nsystem\n(X\x02\x00\x00\x00id\x85R."
        mal_npy = _build_npy_bytes("|O", malicious_pickle)
        benign_npy = _build_npy_bytes("<f4", b"\x00\x00\x80?")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "poisoned_weights.npy").write_bytes(mal_npy)
            (root / "clean_embeddings.npy").write_bytes(benign_npy)

            findings = MLModelScanner().scan_repository(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule_id, "OG-ML-001")
            self.assertEqual(findings[0].file_path, "poisoned_weights.npy")
            self.assertIn("posix.system", findings[0].snippet)

    def test_malicious_npz_archive_detected(self) -> None:
        malicious_pickle = b"\x80\x04\x8c\x08builtins\x94\x8c\x04eval\x94\x93."
        mal_npy = _build_npy_bytes("|O", malicious_pickle)

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("arr_0.npy", mal_npy)
            zf.writestr("arr_1.npy", _build_npy_bytes("<f4", b"\x00\x00\x80?"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "dataset.npz").write_bytes(buf.getvalue())
            findings = MLModelScanner().scan_repository(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule_id, "OG-ML-001")
            self.assertEqual(findings[0].file_path, "dataset.npz")
            self.assertIn("builtins.eval", findings[0].snippet)


if __name__ == "__main__":
    unittest.main()
