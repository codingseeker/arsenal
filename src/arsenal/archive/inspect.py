from __future__ import annotations

import re
import tarfile
import zipfile
from pathlib import Path

from arsenal.core.errors import InputError

DEFAULT_MAX_ENTRIES = 10_000
MAX_ENTRIES_HARD_CAP = 100_000
DEFAULT_MAX_TOTAL_SIZE = 2_147_483_648
DEFAULT_MAX_ENTRY_SIZE = 1_073_741_824
HIGH_RATIO_THRESHOLD = 100
HIGH_RATIO_MIN_SIZE = 1024

COMPRESSION_LABELS = {
    0: "stored",
    8: "deflate",
    12: "bzip2",
    14: "lzma",
    99: "zstd",
}

TAR_COMPRESSION = {
    "tar": "none",
    "tar.gz": "gzip",
    "tar.bz2": "bzip2",
    "tar.xz": "xz",
}

_WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")


def _clamp(value: int, minimum: int, maximum: int) -> int:
    if value < minimum:
        return minimum
    if value > maximum:
        return maximum
    return value


def _sniff_format(path: Path) -> str | None:
    try:
        with path.open("rb") as handle:
            head = handle.read(512)
    except OSError as exc:
        raise InputError(f"cannot read archive {path}: {exc}") from None
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if head.startswith(b"\x1f\x8b"):
        return "tar.gz"
    if head.startswith(b"BZh"):
        return "tar.bz2"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "tar.xz"
    if len(head) >= 262 and head[257:262] == b"ustar":
        return "tar"
    return None


def _file_size(path: Path) -> int:
    return path.stat().st_size


def _is_absolute(name: str) -> bool:
    return name.startswith("/") or name.startswith("\\\\") or bool(
        _WINDOWS_DRIVE.match(name)
    )


def _has_traversal(name: str) -> bool:
    return ".." in name.replace("\\", "/").split("/")


def _is_windows_style(name: str) -> bool:
    return "\\" in name


def _link_escapes(target: str) -> bool:
    if not target:
        return False
    if target.startswith("/") or _WINDOWS_DRIVE.match(target):
        return True
    normalized = target.replace("\\", "/")
    return normalized == ".." or normalized.startswith("../")


def _issue(entries: list[dict], name: str, issue: str, detail: str) -> None:
    entries.append({"name": name, "issue": issue, "detail": detail})


def _zip_entry_type(info: zipfile.ZipInfo) -> str:
    if info.is_dir():
        return "dir"
    if ((info.external_attr >> 16) & 0o170000) == 0o120000:
        return "symlink"
    return "file"


def _finish(
    path: Path,
    format_name: str,
    compression: str,
    entries: list[dict],
    issues: list[dict],
    total: int,
    counts: dict[str, int],
    truncated: bool,
    max_entries: int,
    max_total_size: int,
    max_entry_size: int,
) -> dict:
    archive_size = _file_size(path)
    overall = None
    if total and archive_size:
        overall = round(total / archive_size, 2)
    return {
        "ok": True,
        "command": "archive inspect",
        "path": str(path),
        "format": format_name,
        "compression": compression,
        "entries": entries,
        "entry_count": len(entries),
        "file_count": counts["file"],
        "directory_count": counts["dir"],
        "link_count": counts["symlink"] + counts["hardlink"],
        "special_count": counts["special"],
        "total_declared_size": total,
        "archive_size": archive_size,
        "overall_ratio": overall,
        "issue_count": len(issues),
        "issues": issues,
        "truncated": truncated,
        "limits": {
            "max_entries": max_entries,
            "max_total_size": max_total_size,
            "max_entry_size": max_entry_size,
        },
        "note": (
            "Suspicious indicators are observations, not proof of malicious "
            "intent. Only archive metadata is inspected; nothing is extracted "
            "or executed."
        ),
    }


def _collect_zip(
    path: Path,
    max_entries: int,
    max_total_size: int,
    max_entry_size: int,
) -> dict:
    try:
        archive = zipfile.ZipFile(path)
    except zipfile.BadZipFile as exc:
        raise InputError(f"malformed ZIP archive: {exc}") from None
    entries: list[dict] = []
    issues: list[dict] = []
    seen: set[str] = set()
    total = 0
    counts = {"file": 0, "dir": 0, "symlink": 0, "hardlink": 0, "special": 0}
    methods: set[str] = set()
    truncated = False
    try:
        for info in archive.infolist():
            if len(entries) >= max_entries:
                truncated = True
                break
            if total + info.file_size > max_total_size:
                truncated = True
                _issue(
                    issues,
                    info.filename,
                    "total-size-limit",
                    f"declared size would exceed {max_total_size} bytes",
                )
                break
            total += info.file_size
            entry_type = _zip_entry_type(info)
            counts[entry_type] += 1
            ratio = None
            if entry_type == "file" and info.compress_size:
                ratio = info.file_size / info.compress_size
            duplicate = info.filename in seen
            if not duplicate:
                seen.add(info.filename)
            flags: list[str] = []
            if _is_absolute(info.filename):
                flags.append("absolute-path")
                _issue(issues, info.filename, "absolute-path", "entry name is absolute")
            if _has_traversal(info.filename):
                flags.append("path-traversal")
                _issue(
                    issues,
                    info.filename,
                    "path-traversal",
                    "entry name contains '..' components",
                )
            if _is_windows_style(info.filename):
                flags.append("windows-traversal")
                _issue(
                    issues,
                    info.filename,
                    "windows-traversal",
                    "entry name uses Windows-style backslashes",
                )
            if entry_type == "symlink":
                flags.append("link-entry")
                _issue(issues, info.filename, "link-entry", "entry is a symbolic link")
            if info.file_size > max_entry_size:
                flags.append("entry-size-limit")
                _issue(
                    issues,
                    info.filename,
                    "entry-size-limit",
                    f"declared size exceeds {max_entry_size} bytes",
                )
            if (
                ratio is not None
                and info.file_size >= HIGH_RATIO_MIN_SIZE
                and ratio >= HIGH_RATIO_THRESHOLD
            ):
                flags.append("high-compression-ratio")
                _issue(
                    issues,
                    info.filename,
                    "high-compression-ratio",
                    f"compression ratio {ratio:.1f}",
                )
            if duplicate:
                flags.append("duplicate-name")
                _issue(
                    issues,
                    info.filename,
                    "duplicate-name",
                    "entry name appears more than once",
                )
            method = COMPRESSION_LABELS.get(info.compress_type, "unknown")
            methods.add(method)
            entries.append(
                {
                    "name": info.filename,
                    "type": entry_type,
                    "size": info.file_size,
                    "compressed_size": info.compress_size or None,
                    "ratio": round(ratio, 2) if ratio is not None else None,
                    "compression": method,
                    "link_target": None,
                    "duplicate": duplicate,
                    "flags": flags,
                }
            )
    finally:
        archive.close()
    compression = ",".join(sorted(methods)) if methods else "stored"
    return _finish(
        path,
        "zip",
        compression,
        entries,
        issues,
        total,
        counts,
        truncated,
        max_entries,
        max_total_size,
        max_entry_size,
    )


def _tar_member_type(member: tarfile.TarInfo) -> str:
    if member.isdir():
        return "dir"
    if member.issym():
        return "symlink"
    if member.islnk():
        return "hardlink"
    if member.isfile():
        return "file"
    return "special"


def _collect_tar(
    path: Path,
    format_name: str,
    max_entries: int,
    max_total_size: int,
    max_entry_size: int,
) -> dict:
    try:
        archive = tarfile.open(path, "r:*")
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise InputError(f"malformed TAR archive: {exc}") from None
    entries: list[dict] = []
    issues: list[dict] = []
    seen: set[str] = set()
    total = 0
    counts = {"file": 0, "dir": 0, "symlink": 0, "hardlink": 0, "special": 0}
    truncated = False
    try:
        for member in archive:
            if len(entries) >= max_entries:
                truncated = True
                break
            if total + member.size > max_total_size:
                truncated = True
                _issue(
                    issues,
                    member.name,
                    "total-size-limit",
                    f"declared size would exceed {max_total_size} bytes",
                )
                break
            total += member.size
            entry_type = _tar_member_type(member)
            counts[entry_type] += 1
            duplicate = member.name in seen
            if not duplicate:
                seen.add(member.name)
            flags: list[str] = []
            if _is_absolute(member.name):
                flags.append("absolute-path")
                _issue(issues, member.name, "absolute-path", "entry name is absolute")
            if _has_traversal(member.name):
                flags.append("path-traversal")
                _issue(
                    issues,
                    member.name,
                    "path-traversal",
                    "entry name contains '..' components",
                )
            if _is_windows_style(member.name):
                flags.append("windows-traversal")
                _issue(
                    issues,
                    member.name,
                    "windows-traversal",
                    "entry name uses Windows-style backslashes",
                )
            link_target = (
                member.linkname if entry_type in ("symlink", "hardlink") else None
            )
            if link_target is not None and _link_escapes(link_target):
                flags.append("link-target-escape")
                _issue(
                    issues,
                    member.name,
                    "link-target-escape",
                    f"link target {link_target}",
                )
            if member.size > max_entry_size:
                flags.append("entry-size-limit")
                _issue(
                    issues,
                    member.name,
                    "entry-size-limit",
                    f"declared size exceeds {max_entry_size} bytes",
                )
            if duplicate:
                flags.append("duplicate-name")
                _issue(
                    issues,
                    member.name,
                    "duplicate-name",
                    "entry name appears more than once",
                )
            entries.append(
                {
                    "name": member.name,
                    "type": entry_type,
                    "size": member.size,
                    "compressed_size": None,
                    "ratio": None,
                    "compression": None,
                    "link_target": link_target,
                    "duplicate": duplicate,
                    "flags": flags,
                }
            )
    finally:
        archive.close()
    compression = TAR_COMPRESSION.get(format_name, "none")
    return _finish(
        path,
        format_name,
        compression,
        entries,
        issues,
        total,
        counts,
        truncated,
        max_entries,
        max_total_size,
        max_entry_size,
    )


def collect(
    path: Path,
    *,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_total_size: int = DEFAULT_MAX_TOTAL_SIZE,
    max_entry_size: int = DEFAULT_MAX_ENTRY_SIZE,
) -> dict:
    max_entries = _clamp(max_entries, 1, MAX_ENTRIES_HARD_CAP)
    format_name = _sniff_format(path)
    if format_name is None:
        raise InputError(f"unsupported or unrecognized archive format: {path}")
    if format_name == "zip":
        return _collect_zip(path, max_entries, max_total_size, max_entry_size)
    return _collect_tar(
        path, format_name, max_entries, max_total_size, max_entry_size
    )