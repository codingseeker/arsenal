"""Hash calculation for strings and local files for `arsenal ctf hash`.

Files are streamed in bounded chunks so large inputs never load fully into
memory. Only established standard-library algorithms are offered.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from pathlib import Path

from arsenal.core.errors import InputError

SUPPORTED_ALGORITHMS = (
    "md5",
    "sha1",
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "sha3_256",
    "sha3_512",
    "blake2b",
    "blake2s",
)
LEGACY_ALGORITHMS = ("md5", "sha1")
CHUNK_SIZE = 1_048_576


def normalize_algorithm(algorithm: str) -> str:
    """Validate an algorithm name, raising InputError for unknown values."""
    candidate = algorithm.strip().lower()
    if candidate not in SUPPORTED_ALGORITHMS:
        allowed = ", ".join(SUPPORTED_ALGORITHMS)
        raise InputError(
            f"unknown hash algorithm {algorithm!r} (choose from {allowed})"
        )
    return candidate


def digest_bytes(data: bytes, algorithm: str) -> str:
    """Return the hex digest of bytes for a validated algorithm."""
    name = normalize_algorithm(algorithm)
    return hashlib.new(name, data).hexdigest()


def digest_file(path: Path, algorithm: str) -> tuple[str, int]:
    """Stream a file in chunks, returning (hex digest, bytes read)."""
    name = normalize_algorithm(algorithm)
    digest = hashlib.new(name)
    read = 0
    try:
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(CHUNK_SIZE)
                if not chunk:
                    break
                digest.update(chunk)
                read += len(chunk)
    except OSError as exc:
        raise InputError(f"cannot read file {path}: {exc}") from None
    return digest.hexdigest(), read


def collect(
    algorithm: str,
    files: Sequence[Path] = (),
    text: str | None = None,
) -> dict[str, object]:
    """Hash files and/or one text string, returning a JSON-ready payload."""
    name = normalize_algorithm(algorithm)
    results = []
    if text is not None:
        data = text.encode("utf-8")
        results.append(
            {
                "input": text,
                "algorithm": name,
                "digest": hashlib.new(name, data).hexdigest(),
                "bytes": len(data),
            }
        )
    for path in files:
        digest, size = digest_file(path, name)
        results.append(
            {
                "input": str(path),
                "algorithm": name,
                "digest": digest,
                "bytes": size,
            }
        )
    legacy = name in LEGACY_ALGORITHMS
    return {
        "algorithm": name,
        "results": results,
        "count": len(results),
        "legacy_algorithm": legacy,
        "note": (
            f"{name} is legacy and not collision-resistant; use sha256 or "
            "better for security-sensitive work."
            if legacy
            else "Digests are computed locally with the standard library."
        ),
    }
