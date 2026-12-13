"""Lightweight, read-only metadata inspection for PNG, JPEG, and PDF files.

Uses only the Python standard library with bounded reads and bounded zlib
decompression so malformed or oversized files cannot exhaust memory.
"""

from __future__ import annotations

import os
import re
import struct
import zlib
from pathlib import Path

from arsenal.core.errors import InputError

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
JPEG_SOI = b"\xff\xd8"
PDF_HEADER = b"%PDF-"

MAX_PNG_CHUNKS = 10_000
MAX_PNG_CHUNK_BYTES = 1_048_576
MAX_DECOMPRESSED_BYTES = 2_097_152
MAX_JPEG_SEGMENTS = 1_024
MAX_JPEG_SEGMENT_BYTES = 65_536
MAX_EXIF_ENTRIES = 256
MAX_PDF_SCAN_BYTES = 2_097_152
MAX_PDF_TOTAL_FULL_BYTES = 4_194_304

_EXIF_IFD0_TAGS = {
    0x010E: "ImageDescription",
    0x010F: "Make",
    0x0110: "Model",
    0x0131: "Software",
    0x0132: "DateTime",
    0x013B: "Artist",
    0x8298: "Copyright",
}
_EXIF_SUB_TAGS = {
    0x9003: "DateTimeOriginal",
    0x9004: "DateTimeDigitized",
    0xA430: "CameraOwnerName",
    0xA431: "BodySerialNumber",
    0xA434: "LensModel",
}
_EXIF_IFD_POINTER_TAG = 0x8769

_PDF_INFO_KEYS = (
    "Title",
    "Author",
    "Creator",
    "Producer",
    "CreationDate",
    "ModDate",
)
_PDF_KEY_RE = re.compile(
    rb"/(" + b"|".join(key.encode("ascii") for key in _PDF_INFO_KEYS) + rb")\b"
)


def _decompress_bounded(data: bytes) -> tuple[bytes, bool]:
    """Decompress zlib data up to MAX_DECOMPRESSED_BYTES, returning (out, truncated)."""
    decompressor = zlib.decompressobj()
    out = decompressor.decompress(data, MAX_DECOMPRESSED_BYTES + 1)
    if len(out) > MAX_DECOMPRESSED_BYTES:
        return out[:MAX_DECOMPRESSED_BYTES], True
    if not decompressor.eof:
        tail = decompressor.flush(MAX_DECOMPRESSED_BYTES - len(out) + 1)
        out += tail
        if len(out) > MAX_DECOMPRESSED_BYTES:
            return out[:MAX_DECOMPRESSED_BYTES], True
    return out, False


def _inspect_png(handle, size: int) -> tuple[dict[str, object], list[str], bool]:
    metadata: dict[str, object] = {"text_chunks": []}
    warnings: list[str] = []
    truncated = False
    handle.seek(len(PNG_SIGNATURE))
    chunks_seen = 0
    text_chunks: list[dict[str, object]] = []

    while chunks_seen < MAX_PNG_CHUNKS:
        header = handle.read(8)
        if not header:
            break
        if len(header) < 8:
            warnings.append("truncated PNG chunk header")
            truncated = True
            break
        length, chunk_type = struct.unpack(">I4s", header)
        chunks_seen += 1
        type_name = chunk_type.decode("latin-1")

        if type_name in ("tEXt", "zTXt", "iTXt"):
            pos = handle.tell()
            if pos + length + 4 > size:
                warnings.append(f"truncated PNG {type_name} chunk exceeds file size")
                truncated = True
                break
            if length > MAX_PNG_CHUNK_BYTES:
                warnings.append(
                    f"skipped oversized PNG {type_name} chunk ({length} bytes)"
                )
                truncated = True
                handle.seek(length + 4, os.SEEK_CUR)
                continue
            payload = handle.read(length)
            crc = handle.read(4)
            if len(payload) < length or len(crc) < 4:
                warnings.append(f"truncated PNG {type_name} chunk")
                truncated = True
                break
            _parse_png_text_chunk(type_name, payload, text_chunks, warnings)
        else:
            pos = handle.tell()
            if pos + length + 4 > size:
                warnings.append(f"truncated PNG {type_name} chunk exceeds file size")
                truncated = True
                break
            handle.seek(length + 4, os.SEEK_CUR)

        if type_name == "IEND":
            break
    else:
        warnings.append(f"stopped after {MAX_PNG_CHUNKS} PNG chunks")
        truncated = True

    metadata["text_chunks"] = text_chunks
    return metadata, warnings, truncated


def _parse_png_text_chunk(
    chunk_type: str,
    payload: bytes,
    out: list[dict[str, object]],
    warnings: list[str],
) -> None:
    if b"\x00" not in payload:
        warnings.append(f"malformed PNG {chunk_type} chunk (missing NUL separator)")
        return
    raw_keyword, rest = payload.split(b"\x00", 1)
    keyword = raw_keyword.decode("latin-1")
    if chunk_type == "tEXt":
        out.append(
            {
                "chunk": "tEXt",
                "keyword": keyword,
                "text": rest.decode("latin-1"),
            }
        )
        return
    if chunk_type == "zTXt":
        if not rest:
            warnings.append(f"malformed PNG zTXt chunk for {keyword!r}")
            return
        method = rest[0]
        if method != 0:
            warnings.append(f"unsupported PNG zTXt compression method {method}")
            return
        try:
            raw_text, was_truncated = _decompress_bounded(rest[1:])
        except zlib.error as exc:
            warnings.append(f"corrupt zlib stream in PNG zTXt {keyword!r}: {exc}")
            return
        if was_truncated:
            warnings.append(f"decompressed PNG zTXt {keyword!r} truncated at limit")
        out.append(
            {
                "chunk": "zTXt",
                "keyword": keyword,
                "text": raw_text.decode("latin-1"),
            }
        )
        return
    # iTXt: comp_flag(1) + comp_method(1) + lang_tag\0 + translated_kw\0 + text
    if len(rest) < 2:
        warnings.append(f"malformed PNG iTXt chunk for {keyword!r}")
        return
    comp_flag = rest[0]
    comp_method = rest[1]
    body = rest[2:]
    if body.count(b"\x00") < 2:
        warnings.append(f"malformed PNG iTXt header for {keyword!r}")
        return
    lang_raw, trans_raw, text_raw = body.split(b"\x00", 2)
    if comp_flag == 1:
        if comp_method != 0:
            warnings.append(f"unsupported PNG iTXt compression method {comp_method}")
            return
        try:
            text_bytes, was_truncated = _decompress_bounded(text_raw)
        except zlib.error as exc:
            warnings.append(f"corrupt zlib stream in PNG iTXt {keyword!r}: {exc}")
            return
        if was_truncated:
            warnings.append(f"decompressed PNG iTXt {keyword!r} truncated at limit")
    else:
        text_bytes = text_raw
    entry: dict[str, object] = {
        "chunk": "iTXt",
        "keyword": keyword,
        "text": text_bytes.decode("utf-8", errors="replace"),
    }
    if lang_raw:
        entry["language"] = lang_raw.decode("ascii", errors="replace")
    if trans_raw:
        entry["translated_keyword"] = trans_raw.decode("utf-8", errors="replace")
    out.append(entry)


def _parse_ifd(
    tiff: bytes,
    offset: int,
    endian: str,
    tag_map: dict[int, str],
    out: dict[str, str],
    warnings: list[str],
) -> int | None:
    if offset < 0 or offset + 2 > len(tiff):
        warnings.append("truncated EXIF IFD header")
        return None
    entry_count = struct.unpack_from(f"{endian}H", tiff, offset)[0]
    if entry_count > MAX_EXIF_ENTRIES:
        warnings.append(f"EXIF IFD entry count {entry_count} capped at {MAX_EXIF_ENTRIES}")
        entry_count = MAX_EXIF_ENTRIES
    cursor = offset + 2
    exif_sub_offset: int | None = None
    for _ in range(entry_count):
        if cursor + 12 > len(tiff):
            warnings.append("truncated EXIF IFD entry")
            break
        tag, field_type, count, value_or_offset = struct.unpack_from(
            f"{endian}HHII", tiff, cursor
        )
        cursor += 12
        if tag == _EXIF_IFD_POINTER_TAG and field_type == 4 and count == 1:
            exif_sub_offset = value_or_offset
            continue
        if tag not in tag_map or field_type != 2 or count == 0:
            continue
        if count > MAX_JPEG_SEGMENT_BYTES:
            continue
        if count <= 4:
            raw_val = tiff[cursor - 4 : cursor - 4 + count]
        else:
            if value_or_offset + count > len(tiff):
                warnings.append(f"out-of-bounds EXIF tag 0x{tag:04x}")
                continue
            raw_val = tiff[value_or_offset : value_or_offset + count]
        text = raw_val.rstrip(b"\x00").decode("ascii", errors="replace").strip()
        if text:
            out[tag_map[tag]] = text
    return exif_sub_offset


def _parse_exif_app1(
    payload: bytes, warnings: list[str]
) -> dict[str, str]:
    exif: dict[str, str] = {}
    if len(payload) < 14:
        warnings.append("truncated EXIF APP1 payload")
        return exif
    tiff = payload[6:]
    order = tiff[:2]
    if order == b"II":
        endian = "<"
    elif order == b"MM":
        endian = ">"
    else:
        warnings.append("invalid TIFF byte order in EXIF header")
        return exif
    magic, ifd0_offset = struct.unpack_from(f"{endian}HI", tiff, 2)
    if magic != 42:
        warnings.append("invalid TIFF magic number in EXIF header")
        return exif
    sub_offset = _parse_ifd(tiff, ifd0_offset, endian, _EXIF_IFD0_TAGS, exif, warnings)
    if sub_offset is not None:
        _parse_ifd(tiff, sub_offset, endian, _EXIF_SUB_TAGS, exif, warnings)
    return exif


def _inspect_jpeg(handle) -> tuple[dict[str, object], list[str], bool]:
    metadata: dict[str, object] = {"comments": [], "exif": {}}
    warnings: list[str] = []
    truncated = False
    handle.seek(len(JPEG_SOI))
    segments_seen = 0
    comments: list[str] = []
    exif: dict[str, str] = {}

    while segments_seen < MAX_JPEG_SEGMENTS:
        byte = handle.read(1)
        if not byte:
            break
        while byte == b"\xff":
            nxt = handle.read(1)
            if not nxt:
                byte = b""
                break
            if nxt != b"\xff":
                byte = nxt
                break
        else:
            continue
        if not byte:
            break
        marker = byte[0]
        if marker == 0xD9 or marker == 0xDA:  # EOI or SOS (image scan begins)
            break
        if marker == 0x00 or marker == 0x01 or 0xD0 <= marker <= 0xD7:
            continue
        length_bytes = handle.read(2)
        if len(length_bytes) < 2:
            warnings.append("truncated JPEG segment length")
            truncated = True
            break
        seg_len = struct.unpack(">H", length_bytes)[0]
        if seg_len < 2:
            warnings.append(f"invalid JPEG segment length {seg_len}")
            truncated = True
            break
        segments_seen += 1
        payload_len = seg_len - 2
        if marker in (0xFE, 0xE1) and payload_len <= MAX_JPEG_SEGMENT_BYTES:
            payload = handle.read(payload_len)
            if len(payload) < payload_len:
                warnings.append("truncated JPEG metadata segment")
                truncated = True
                break
            if marker == 0xFE:
                comments.append(payload.decode("utf-8", errors="replace"))
            elif marker == 0xE1 and payload.startswith(b"Exif\x00\x00"):
                exif.update(_parse_exif_app1(payload, warnings))
        else:
            if marker in (0xFE, 0xE1) and payload_len > MAX_JPEG_SEGMENT_BYTES:
                warnings.append(
                    f"skipped oversized JPEG segment 0x{marker:02x} ({payload_len} bytes)"
                )
                truncated = True
            handle.seek(payload_len, os.SEEK_CUR)
    else:
        warnings.append(f"stopped after {MAX_JPEG_SEGMENTS} JPEG segments")
        truncated = True

    metadata["comments"] = comments
    metadata["exif"] = exif
    return metadata, warnings, truncated


def _decode_pdf_bytes(raw: bytes) -> str:
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", errors="replace").rstrip("\x00")
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", errors="replace").rstrip("\x00")
    return raw.decode("latin-1", errors="replace")


def _parse_pdf_literal(buf: bytes, start: int) -> tuple[str, int] | None:
    if start >= len(buf) or buf[start : start + 1] != b"(":
        return None
    out = bytearray()
    depth = 1
    idx = start + 1
    limit = min(len(buf), start + 16_384)
    simple = {
        ord("n"): 10,
        ord("r"): 13,
        ord("t"): 9,
        ord("b"): 8,
        ord("f"): 12,
        ord("("): ord("("),
        ord(")"): ord(")"),
        ord("\\"): ord("\\"),
    }
    while idx < limit and depth > 0:
        ch = buf[idx]
        if ch == ord("\\") and idx + 1 < limit:
            nxt = buf[idx + 1]
            if nxt in simple:
                out.append(simple[nxt])
                idx += 2
                continue
            if nxt in (10, 13):
                idx += 2
                if nxt == 13 and idx < limit and buf[idx] == 10:
                    idx += 1
                continue
            if 48 <= nxt <= 55:
                oct_end = idx + 1
                while oct_end < min(idx + 4, limit) and 48 <= buf[oct_end] <= 55:
                    oct_end += 1
                out.append(int(buf[idx + 1 : oct_end], 8) & 0xFF)
                idx = oct_end
                continue
            out.append(nxt)
            idx += 2
            continue
        if ch == ord("("):
            depth += 1
            out.append(ch)
        elif ch == ord(")"):
            depth -= 1
            if depth > 0:
                out.append(ch)
        else:
            out.append(ch)
        idx += 1
    if depth != 0:
        return None
    return _decode_pdf_bytes(bytes(out)), idx


def _parse_pdf_hex(buf: bytes, start: int) -> tuple[str, int] | None:
    if start >= len(buf) or buf[start : start + 1] != b"<" or buf[start : start + 2] == b"<<":
        return None
    end = buf.find(b">", start + 1, min(len(buf), start + 16_384))
    if end == -1:
        return None
    hex_digits = re.sub(rb"\s+", b"", buf[start + 1 : end])
    if len(hex_digits) % 2:
        hex_digits += b"0"
    try:
        raw = bytes.fromhex(hex_digits.decode("ascii"))
    except (ValueError, UnicodeDecodeError):
        return None
    return _decode_pdf_bytes(raw), end + 1


def _scan_pdf_window(buf: bytes, info: dict[str, str]) -> None:
    for match in _PDF_KEY_RE.finditer(buf):
        key = match.group(1).decode("ascii")
        if key in info:
            continue
        pos = match.end()
        while pos < len(buf) and buf[pos] in (9, 10, 12, 13, 32):
            pos += 1
        if pos >= len(buf):
            continue
        parsed = _parse_pdf_literal(buf, pos) or _parse_pdf_hex(buf, pos)
        if parsed is not None:
            value, _ = parsed
            info[key] = value


def _inspect_pdf(handle, size: int) -> tuple[dict[str, object], list[str], bool]:
    info: dict[str, str] = {}
    warnings: list[str] = []
    truncated = False
    handle.seek(0)
    if size <= MAX_PDF_TOTAL_FULL_BYTES:
        _scan_pdf_window(handle.read(size), info)
    else:
        head = handle.read(MAX_PDF_SCAN_BYTES)
        _scan_pdf_window(head, info)
        handle.seek(max(0, size - MAX_PDF_SCAN_BYTES))
        tail = handle.read(MAX_PDF_SCAN_BYTES)
        _scan_pdf_window(tail, info)
        truncated = True
        warnings.append(
            f"PDF exceeds {MAX_PDF_TOTAL_FULL_BYTES} bytes; scanned head and tail windows only"
        )
    return {"info": info}, warnings, truncated


def collect(path: Path) -> dict[str, object]:
    """Inspect PNG, JPEG, or PDF metadata in a bounded, read-only pass."""
    try:
        st = path.stat()
    except OSError as exc:
        raise InputError(f"cannot read file {path}: {exc}") from None
    if path.is_dir():
        raise InputError(f"path is a directory, expected a file: {path}")

    size = st.st_size
    try:
        with path.open("rb") as handle:
            head = handle.read(1024)
            if head.startswith(PNG_SIGNATURE):
                fmt = "png"
                metadata, warnings, truncated = _inspect_png(handle, size)
            elif head.startswith(JPEG_SOI):
                fmt = "jpeg"
                metadata, warnings, truncated = _inspect_jpeg(handle)
            elif PDF_HEADER in head:
                fmt = "pdf"
                metadata, warnings, truncated = _inspect_pdf(handle, size)
            else:
                return {
                    "command": "forensics meta",
                    "ok": True,
                    "path": str(path),
                    "size": size,
                    "format": "unsupported",
                    "supported": False,
                    "metadata": {},
                    "warnings": ["unsupported file format (expected PNG, JPEG, or PDF)"],
                    "truncated": False,
                    "note": "Read-only metadata inspection supports PNG, JPEG, and PDF files.",
                }
    except OSError as exc:
        raise InputError(f"cannot read file {path}: {exc}") from None

    return {
        "command": "forensics meta",
        "ok": True,
        "path": str(path),
        "size": size,
        "format": fmt,
        "supported": True,
        "metadata": metadata,
        "warnings": warnings,
        "truncated": truncated,
        "note": "Read-only metadata inspection using bounded standard-library parsing.",
    }
