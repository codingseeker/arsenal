"""File signature and basic content inspection for `arsenal fs type`.

Read-only and safe: files are never executed. Detection uses a small table
of well-known magic signatures plus a UTF-8 text heuristic; unmatched
content is reported as unknown rather than guessed.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

MAGIC_SIGNATURES: tuple[tuple[bytes, str, str], ...] = (
    (b"\x89PNG\r\n\x1a\n", "PNG image", "image/png"),
    (b"\xff\xd8\xff", "JPEG image", "image/jpeg"),
    (b"GIF87a", "GIF image", "image/gif"),
    (b"GIF89a", "GIF image", "image/gif"),
    (b"%PDF", "PDF document", "application/pdf"),
    (b"PK\x03\x04", "ZIP archive", "application/zip"),
    (b"PK\x05\x06", "ZIP archive (empty)", "application/zip"),
    (b"\x1f\x8b", "GZIP compressed", "application/gzip"),
    (b"\x7fELF", "ELF binary", "application/x-executable"),
    (b"MZ", "PE executable", "application/x-dosexec"),
    (b"ID3", "MP3 audio", "audio/mpeg"),
    (b"fLaC", "FLAC audio", "audio/flac"),
    (b"OggS", "OGG media", "application/ogg"),
    (b"\x00\x00\x01\x00", "ICO icon", "image/x-icon"),
    (b"SQLite format 3\x00", "SQLite database", "application/x-sqlite3"),
    (b"RIFF", "RIFF container", "application/x-riff"),
)

TEXT_PRINTABLE_THRESHOLD = 0.9


def _looks_like_text(data: bytes) -> bool:
    if not data:
        return False
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    printable = sum(1 for char in text if char.isprintable() or char in "\n\r\t")
    return printable / len(text) >= TEXT_PRINTABLE_THRESHOLD


def detect_content(data: bytes) -> tuple[str, str]:
    """Return (detected label, MIME) for a byte sample.

    Detection uses well-known magic signatures first and a printable-UTF-8
    heuristic second; unmatched content is reported as unknown rather than
    guessed.
    """
    if not data:
        return "empty", "inode/x-empty"
    for signature, label, media in MAGIC_SIGNATURES:
        if data.startswith(signature):
            return label, media
    if _looks_like_text(data):
        return "UTF-8 text", "text/plain"
    return "unknown (no known signature)", "application/octet-stream"


def _detect(path: Path, data: bytes) -> dict[str, object]:
    detected, mime = detect_content(data)
    return {
        "path": str(path),
        "size": path.stat().st_size if path.exists() else None,
        "magic_hex": data[:8].hex(),
        "detected": detected,
        "mime": mime,
        "error": None,
    }


def _describe(path: Path) -> dict[str, object]:
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            data = handle.read(1024)
    except OSError as exc:
        return {
            "path": str(path),
            "size": None,
            "magic_hex": None,
            "detected": None,
            "mime": None,
            "error": str(exc),
        }
    entry = _detect(path, data)
    entry["inspected_bytes"] = len(data)
    return entry


def collect(paths: Sequence[Path]) -> dict[str, object]:
    """Inspect each path, returning a JSON-ready payload."""
    entries = [_describe(path) for path in paths]
    failures = [entry for entry in entries if entry["error"] is not None]
    return {
        "ok": not failures,
        "command": "fs type",
        "entries": entries,
        "count": len(entries),
        "failures": len(failures),
        "note": (
            "Detection matches well-known magic signatures only; unknown "
            "content is reported as unknown, never guessed."
        ),
    }
