"""Shannon entropy estimation as a heuristic indicator.

Entropy is an observation, not proof: high entropy does not prove
encryption or malware, and low entropy does not prove safety. Files are
streamed in bounded read chunks while accurate whole-file byte-frequency
counts are accumulated.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from pathlib import Path

READ_CHUNK = 1_048_576

LOW_THRESHOLD = 7.0
HIGH_THRESHOLD = 7.8

NOTE = (
    "Heuristic indicator only; high entropy does not prove encryption or "
    "malware, and low entropy does not prove safety."
)


def _entropy_from_counts(counts: Sequence[int], total: int) -> float:
    """Return Shannon entropy in bits per byte for a byte-frequency table."""
    if total <= 0:
        return 0.0
    entropy = 0.0
    for count in counts:
        if count:
            probability = count / total
            entropy -= probability * math.log2(probability)
    return round(entropy, 3)


def shannon_entropy(data: bytes) -> float:
    """Return Shannon entropy in bits per byte (0.0 for empty input)."""
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    return _entropy_from_counts(counts, len(data))


def assess(entropy: float) -> str:
    """Label an entropy value with an explicit heuristic meaning."""
    if entropy < LOW_THRESHOLD:
        return "low (likely uncompressed or text)"
    if entropy < HIGH_THRESHOLD:
        return "moderate (mixed content)"
    return "high (possibly compressed or encrypted)"


def _whole_file_counts(path: Path) -> tuple[list[int], int]:
    """Accumulate accurate byte-frequency counts across the whole file."""
    counts = [0] * 256
    total = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(READ_CHUNK)
            if not chunk:
                break
            total += len(chunk)
            for byte in chunk:
                counts[byte] += 1
    return counts, total


def collect(paths: Sequence[Path]) -> dict[str, object]:
    """Estimate entropy for each file, returning a JSON-ready payload.

    Each file is streamed in bounded chunks; the reported entropy is
    calculated from the file's complete byte-frequency counts.
    """
    results = []
    failures = []
    for path in paths:
        try:
            counts, total = _whole_file_counts(path)
        except OSError as exc:
            failures.append({"path": str(path), "error": str(exc)})
            continue
        entropy = _entropy_from_counts(counts, total)
        results.append(
            {
                "path": str(path),
                "bytes": total,
                "entropy": entropy,
                "assessment": assess(entropy),
                "error": None,
            }
        )
    return {
        "ok": not failures,
        "results": results,
        "failures": failures,
        "note": NOTE,
    }
