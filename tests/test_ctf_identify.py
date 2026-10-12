"""Tests for `arsenal ctf identify`."""

from __future__ import annotations

import unittest

from arsenal.ctf import identify


class IdentifyHashTests(unittest.TestCase):
    def test_32_hex_chars_guesses_md5_family(self) -> None:
        candidates = identify.identify_hash("098f6bcd4621d373cade4e832627b4f6")
        self.assertIn("md5", candidates)
        self.assertIn("ntlm", candidates)

    def test_40_hex_chars_guesses_sha1(self) -> None:
        candidates = identify.identify_hash("a9993e364706816aba3e25717850c26c9cd0d89d")
        self.assertEqual(candidates, ["sha1"])

    def test_64_hex_chars_guesses_sha256_family(self) -> None:
        candidates = identify.identify_hash(
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        )
        self.assertIn("sha256", candidates)
        self.assertIn("sha3_256", candidates)

    def test_non_hex_string_has_no_hash_guess(self) -> None:
        self.assertEqual(identify.identify_hash("not-a-hash"), [])

    def test_uppercase_hex_is_treated_as_hex(self) -> None:
        candidates = identify.identify_hash("A9993E364706816ABA3E25717850C26C9CD0D89D")
        self.assertEqual(candidates, ["sha1"])


class IdentifyEncodingTests(unittest.TestCase):
    def test_hex_detection(self) -> None:
        candidates = identify.identify_encoding("48656c6c6f")
        self.assertIn("hex", candidates)

    def test_base64_detection(self) -> None:
        candidates = identify.identify_encoding("aGVsbG8gd29ybGQ=")
        self.assertIn("base64", candidates)

    def test_url_encoding_detection(self) -> None:
        candidates = identify.identify_encoding("hello%20world")
        self.assertIn("url-encoded", candidates)

    def test_plain_text_detection(self) -> None:
        candidates = identify.identify_encoding("just plain words")
        self.assertEqual(candidates, ["plain text"])

    def test_empty_input(self) -> None:
        self.assertEqual(identify.identify_encoding(""), [])


class IdentifyCollectTests(unittest.TestCase):
    def test_collect_reports_candidates(self) -> None:
        payload = identify.collect(["098f6bcd4621d373cade4e832627b4f6"])
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["identified"], 1)
        self.assertIn("hash_candidates", payload["results"][0])

    def test_collect_notes_uncertainty(self) -> None:
        payload = identify.collect(["098f6bcd4621d373cade4e832627b4f6"])
        self.assertIn("definitive identification impossible", payload["note"])

    def test_collect_marks_identified_count(self) -> None:
        payload = identify.collect(["\x00\x01", "098f6bcd4621d373cade4e832627b4f6"])
        self.assertEqual(payload["count"], 2)
        self.assertEqual(payload["identified"], 1)


class IdentifyFileSignatureTests(unittest.TestCase):
    def test_png_signature_candidate(self) -> None:
        import tempfile
        from pathlib import Path

        tmp = tempfile.mkdtemp()
        path = Path(tmp) / "x.png"
        path.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16)
        entry = identify.identify_file_signature(path)
        self.assertIsNone(entry["error"])
        self.assertIn("PNG image", entry["signature_candidates"])
        self.assertEqual(entry["magic_hex"], "89504e470d0a1a0a")

    def test_text_file_candidate(self) -> None:
        import tempfile
        from pathlib import Path

        tmp = tempfile.mkdtemp()
        path = Path(tmp) / "notes.txt"
        path.write_text("just some readable text\n", encoding="utf-8")
        entry = identify.identify_file_signature(path)
        self.assertIn("UTF-8 text", entry["signature_candidates"])

    def test_missing_file_reports_error(self) -> None:
        from pathlib import Path

        entry = identify.identify_file_signature(Path("/no/such/file.bin"))
        self.assertIsNotNone(entry["error"])
        self.assertEqual(entry["signature_candidates"], [])

    def test_collect_reports_file_count(self) -> None:
        import tempfile
        from pathlib import Path

        tmp = tempfile.mkdtemp()
        path = Path(tmp) / "x.png"
        path.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16)
        payload = identify.collect([], files=[path])
        self.assertEqual(payload["file_count"], 1)
        self.assertEqual(payload["count"], 0)
        self.assertEqual(payload["files"][0]["signature_candidates"], ["PNG image"])


if __name__ == "__main__":
    unittest.main()
