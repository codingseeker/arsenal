"""Tests for `arsenal forensics meta`."""

from __future__ import annotations

import json
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from arsenal.core.errors import EXIT_ERROR, EXIT_OK, InputError
from arsenal.forensics import meta as forensics_meta
from tests.support import run_cli


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def _build_synthetic_png() -> bytes:
    ihdr = _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    text = _png_chunk(b"tEXt", b"Author\x00Alice")
    ztxt = _png_chunk(b"zTXt", b"Software\x00\x00" + zlib.compress(b"ArsenalTest"))
    itxt = _png_chunk(
        b"iTXt",
        b"Comment\x00\x01\x00en\x00Comment\x00" + zlib.compress("UTF8-\u2713".encode("utf-8")),
    )
    iend = _png_chunk(b"IEND", b"")
    return forensics_meta.PNG_SIGNATURE + ihdr + text + ztxt + itxt + iend


def _build_synthetic_jpeg_with_exif_and_com() -> bytes:
    # Little-endian TIFF with Make ("TestCam") in IFD0 and pointer to ExifIFD with DateTimeOriginal.
    ifd0_offset = 8
    # 2 entries in IFD0 (Make=0x010f, ExifIFDPtr=0x8769): 2 + 2*12 + 4 = 30 bytes -> offset 38
    make_bytes = b"TestCam\x00"
    make_offset = 38
    exif_ifd_offset = make_offset + len(make_bytes)
    # 1 entry in ExifIFD (DateTimeOriginal=0x9003): 2 + 12 + 4 = 18 bytes -> offset + 18
    dt_bytes = b"2026:12:13 10:00:00\x00"
    dt_offset = exif_ifd_offset + 18

    tiff = bytearray()
    tiff += b"II"
    tiff += struct.pack("<HI", 42, ifd0_offset)
    # IFD0
    tiff += struct.pack("<H", 2)
    tiff += struct.pack("<HHII", 0x010F, 2, len(make_bytes), make_offset)
    tiff += struct.pack("<HHII", 0x8769, 4, 1, exif_ifd_offset)
    tiff += struct.pack("<I", 0)
    tiff += make_bytes
    # ExifIFD
    tiff += struct.pack("<H", 1)
    tiff += struct.pack("<HHII", 0x9003, 2, len(dt_bytes), dt_offset)
    tiff += struct.pack("<I", 0)
    tiff += dt_bytes

    app1_payload = b"Exif\x00\x00" + bytes(tiff)
    com_payload = b"Synthetic JPEG comment"
    app1_seg = b"\xff\xe1" + struct.pack(">H", len(app1_payload) + 2) + app1_payload
    com_seg = b"\xff\xfe" + struct.pack(">H", len(com_payload) + 2) + com_payload
    return b"\xff\xd8" + com_seg + app1_seg + b"\xff\xd9"


def _build_synthetic_pdf() -> bytes:
    utf16_author = ("FEFF" + "Bob".encode("utf-16-be").hex()).encode("ascii")
    return (
        b"%PDF-1.7\n"
        b"1 0 obj\n<< /Type /Catalog >>\nendobj\n"
        b"2 0 obj\n<< "
        b"/Title (Arsenal \\(Test\\) Doc) "
        b"/Author <" + utf16_author + b"> "
        b"/Creator (SyntheticScript) "
        b"/Producer (ArsenalStdlib) "
        b"/CreationDate (D:20261213100000Z) "
        b"/ModDate (D:20261213110000Z) "
        b">>\nendobj\n"
        b"trailer\n<< /Info 2 0 R >>\n%%EOF\n"
    )


class ForensicsMetaTests(unittest.TestCase):
    def test_parses_png_text_ztxt_and_itxt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            png_path = Path(td) / "sample.png"
            png_path.write_bytes(_build_synthetic_png())

            code, stdout, stderr = run_cli(
                ["forensics", "meta", str(png_path), "--format", "json"]
            )
            self.assertEqual(code, EXIT_OK, stderr)
            payload = json.loads(stdout)
            self.assertEqual(payload["format"], "png")
            self.assertTrue(payload["supported"])
            chunks = {c["keyword"]: c for c in payload["metadata"]["text_chunks"]}
            self.assertEqual(chunks["Author"]["text"], "Alice")
            self.assertEqual(chunks["Software"]["text"], "ArsenalTest")
            self.assertEqual(chunks["Comment"]["text"], "UTF8-\u2713")
            self.assertEqual(chunks["Comment"]["language"], "en")

    def test_parses_jpeg_com_and_exif_ascii_tags(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            jpg_path = Path(td) / "photo.jpg"
            jpg_path.write_bytes(_build_synthetic_jpeg_with_exif_and_com())

            payload = forensics_meta.collect(jpg_path)
            self.assertEqual(payload["format"], "jpeg")
            self.assertEqual(payload["metadata"]["comments"], ["Synthetic JPEG comment"])
            self.assertEqual(payload["metadata"]["exif"]["Make"], "TestCam")
            self.assertEqual(
                payload["metadata"]["exif"]["DateTimeOriginal"],
                "2026:12:13 10:00:00",
            )

    def test_parses_pdf_info_dictionary_fields(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pdf_path = Path(td) / "doc.pdf"
            pdf_path.write_bytes(_build_synthetic_pdf())

            code, stdout, _ = run_cli(["forensics", "meta", str(pdf_path)])
            self.assertEqual(code, EXIT_OK)
            self.assertIn("Arsenal (Test) Doc", stdout)
            self.assertIn("Bob", stdout)

            payload = forensics_meta.collect(pdf_path)
            self.assertEqual(payload["format"], "pdf")
            info = payload["metadata"]["info"]
            self.assertEqual(info["Title"], "Arsenal (Test) Doc")
            self.assertEqual(info["Author"], "Bob")
            self.assertEqual(info["Creator"], "SyntheticScript")
            self.assertEqual(info["Producer"], "ArsenalStdlib")
            self.assertEqual(info["CreationDate"], "D:20261213100000Z")
            self.assertEqual(info["ModDate"], "D:20261213110000Z")

    def test_handles_unsupported_corrupt_and_missing_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            txt = root / "plain.txt"
            txt.write_text("just plain text\n", encoding="utf-8")
            res_txt = forensics_meta.collect(txt)
            self.assertFalse(res_txt["supported"])
            self.assertEqual(res_txt["format"], "unsupported")

            corrupt_png = root / "corrupt.png"
            corrupt_png.write_bytes(
                forensics_meta.PNG_SIGNATURE
                + _png_chunk(b"zTXt", b"Bad\x00\x00not-zlib")
                + b"\x00\x00\x00\x20tEXt"  # truncated header/chunk
            )
            res_cpng = forensics_meta.collect(corrupt_png)
            self.assertTrue(res_cpng["supported"])
            self.assertTrue(res_cpng["warnings"])

            corrupt_jpg = root / "corrupt.jpg"
            corrupt_jpg.write_bytes(b"\xff\xd8\xff\xe1\x00\x10Exif\x00\x00ZZBAD")
            res_cjpg = forensics_meta.collect(corrupt_jpg)
            self.assertTrue(res_cjpg["supported"])
            self.assertTrue(res_cjpg["warnings"])

            with self.assertRaises(InputError):
                forensics_meta.collect(root / "missing.png")
            with self.assertRaises(InputError):
                forensics_meta.collect(root)
            code_missing, _, _ = run_cli(
                ["forensics", "meta", str(root / "missing.png")]
            )
            self.assertEqual(code_missing, EXIT_ERROR)


if __name__ == "__main__":
    unittest.main()
