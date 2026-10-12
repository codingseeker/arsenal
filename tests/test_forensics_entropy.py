"""Tests for `arsenal forensics entropy`."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from arsenal.forensics import entropy


class EntropyCoreTests(unittest.TestCase):
    def test_uniform_data_has_high_entropy(self) -> None:
        self.assertGreaterEqual(entropy.shannon_entropy(bytes(range(256))), 7.9)

    def test_repeated_byte_has_zero_entropy(self) -> None:
        self.assertEqual(entropy.shannon_entropy(b"\x00" * 1000), 0.0)

    def test_empty_data_is_zero(self) -> None:
        self.assertEqual(entropy.shannon_entropy(b""), 0.0)

    def test_assessment_labels(self) -> None:
        self.assertIn("low", entropy.assess(5.0))
        self.assertIn("moderate", entropy.assess(7.5))
        self.assertIn("high", entropy.assess(7.9))

    def test_collect_reports_files(self) -> None:
        tmp = tempfile.mkdtemp()
        path = Path(tmp) / "data.bin"
        path.write_bytes(b"\x00" * 100)
        payload = entropy.collect([path])
        self.assertTrue(payload["ok"])
        result = payload["results"][0]
        self.assertEqual(result["entropy"], 0.0)
        self.assertIn("low", result["assessment"])

    def test_collect_reports_missing_file(self) -> None:
        payload = entropy.collect([Path("/no/such/file.bin")])
        self.assertFalse(payload["ok"])
        self.assertEqual(len(payload["failures"]), 1)

    def test_payload_notes_heuristic_limit(self) -> None:
        self.assertIn("does not prove", entropy.NOTE)

    def test_large_file_counts_whole_file(self) -> None:
        tmp = tempfile.mkdtemp()
        path = Path(tmp) / "big.bin"
        path.write_bytes(bytes(range(256)) * 8192)
        payload = entropy.collect([path])
        result = payload["results"][0]
        self.assertEqual(result["bytes"], 256 * 8192)
        self.assertGreaterEqual(result["entropy"], 7.9)

    def test_whole_file_is_counted_not_sampled(self) -> None:
        # A file larger than one read chunk must still be counted fully: a
        # uniform first chunk followed by a single repeated byte would score
        # near 8.0 if only sampled, but drops sharply with whole-file counts.
        tmp = tempfile.mkdtemp()
        path = Path(tmp) / "mixed.bin"
        path.write_bytes(bytes(range(256)) * 8192 + b"\x00" * (2**20))
        payload = entropy.collect([path])
        result = payload["results"][0]
        self.assertEqual(result["bytes"], 256 * 8192 + 2**20)
        expected = entropy.shannon_entropy(path.read_bytes())
        self.assertEqual(result["entropy"], expected)


if __name__ == "__main__":
    unittest.main()
