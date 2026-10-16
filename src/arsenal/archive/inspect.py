from __future__ import annotations

import io
import re
import tarfile
import zipfile
from pathlib import Path

from arsenal.core.errors import InputError

DEFAULT_MAX_ENTRIES = 10_000
MAX_ENTRIES_HARD_CAP = 100_000
DEFAULT_MAX_TOTAL_SIZE = 2_147_483_648
MAX_TOTAL_SIZE_HARD_CAP = 1 << 40
DEFAULT_MAX_ENTRY_SIZE = 1_073_741_824
MAX_ENTRY_SIZE_HARD_CAP = 1 << 35
DEFAULT_MAX_DEPTH = 2
MAX_DEPTH_HARD_CAP = 5
DEFAULT_MAX_NESTED_ARCHIVES = 100
MAX_NESTED_ARCHIVES_HARD_CAP = 100_000
HIGH_RATIO_THRESHOLD = 100
HIGH_RATIO_MIN_SIZE = 1024
HEAD_BYTES = 512
LINK_TARGET_MAX = 4096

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


def _sniff_bytes(data: bytes) -> str | None:
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if data.startswith(b"\x1f\x8b"):
        return "tar.gz"
    if data.startswith(b"BZh"):
        return "tar.bz2"
    if data.startswith(b"\xfd7zXZ\x00"):
        return "tar.xz"
    if len(data) >= 262 and data[257:262] == b"ustar":
        return "tar"
    return None


def _sniff_format(path: Path) -> str | None:
    try:
        with path.open("rb") as handle:
            head = handle.read(512)
    except OSError as exc:
        raise InputError(f"cannot read archive {path}: {exc}") from None
    return _sniff_bytes(head)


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


def _zip_link_target(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> str | None:
    """Read a ZIP symlink entry's target from its stored content.

    ZIP archives record a symlink's target as the entry body (there is no
    dedicated link metadata field, unlike TAR). The read is bounded so a
    malicious entry can never be decompressed without limit, and a target that
    cannot be read is simply reported as unavailable.
    """
    try:
        with archive.open(info) as stream:
            raw = stream.read(LINK_TARGET_MAX)
    except (
        OSError,
        RuntimeError,
        NotImplementedError,
        ValueError,
        EOFError,
        zipfile.BadZipFile,
    ):
        return None
    return raw.decode("utf-8", "replace")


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


def _entry_flags(
    issues: list[dict],
    check_name: str,
    display_name: str,
    entry_type: str,
    size: int,
    ratio: float | None,
    link_target: str | None,
    max_entry_size: int,
    *,
    mark_links: bool,
) -> list[str]:
    flags: list[str] = []
    if _is_absolute(check_name):
        flags.append("absolute-path")
        _issue(issues, display_name, "absolute-path", "entry name is absolute")
    if _has_traversal(check_name):
        flags.append("path-traversal")
        _issue(
            issues,
            display_name,
            "path-traversal",
            "entry name contains '..' components",
        )
    if _is_windows_style(check_name):
        flags.append("windows-traversal")
        _issue(
            issues,
            display_name,
            "windows-traversal",
            "entry name uses Windows-style backslashes",
        )
    if mark_links and entry_type == "symlink":
        flags.append("link-entry")
        _issue(issues, display_name, "link-entry", "entry is a symbolic link")
    if (
        link_target is not None
        and entry_type in ("symlink", "hardlink")
        and _link_escapes(link_target)
    ):
        flags.append("link-target-escape")
        _issue(issues, display_name, "link-target-escape", f"link target {link_target}")
    if size > max_entry_size:
        flags.append("entry-size-limit")
        _issue(
            issues,
            display_name,
            "entry-size-limit",
            f"declared size exceeds {max_entry_size} bytes",
        )
    if (
        ratio is not None
        and size >= HIGH_RATIO_MIN_SIZE
        and ratio >= HIGH_RATIO_THRESHOLD
    ):
        flags.append("high-compression-ratio")
        _issue(
            issues,
            display_name,
            "high-compression-ratio",
            f"compression ratio {ratio:.1f}",
        )
    return flags


class _State:
    def __init__(
        self,
        *,
        max_entries: int,
        max_total_size: int,
        max_entry_size: int,
        recursive: bool,
        max_depth: int,
        max_nested_archives: int,
    ) -> None:
        self.max_entries = max_entries
        self.max_total_size = max_total_size
        self.max_entry_size = max_entry_size
        self.recursive = recursive
        self.max_depth = max_depth
        self.max_nested_archives = max_nested_archives
        self.entries: list[dict] = []
        self.issues: list[dict] = []
        self.seen: set[str] = set()
        self.total = 0
        self.counts = {"file": 0, "dir": 0, "symlink": 0, "hardlink": 0, "special": 0}
        self.methods: set[str] = set()
        self.truncated = False
        self.limit_reached: str | None = None
        self.nested_archives: list[dict] = []
        self.nested_errors: list[dict] = []
        self.nested_count = 0

    @property
    def entry_count(self) -> int:
        return len(self.entries)

    def truncate(self, limit: str) -> None:
        if not self.truncated:
            self.truncated = True
            self.limit_reached = limit


def _record_nested_error(state: _State, entry: dict, exc: Exception) -> None:
    state.nested_errors.append(
        {"path": entry["name"], "message": str(exc) or type(exc).__name__}
    )
    entry["flags"].append("nested-archive-invalid")
    _issue(state.issues, entry["name"], "nested-archive-invalid", str(exc) or type(exc).__name__)


def _register_container(state: _State, fmt: str, entry: dict, depth: int) -> None:
    state.nested_count += 1
    state.nested_archives.append(
        {
            "path": entry["name"],
            "format": fmt,
            "depth": depth + 1,
            "size": entry["size"],
        }
    )


def _open_nested(state: _State, fmt: str, data: bytes, entry: dict, depth: int) -> None:
    try:
        if fmt == "zip":
            with zipfile.ZipFile(io.BytesIO(data)) as nested:
                _register_container(state, fmt, entry, depth)
                _walk_zip(nested, depth + 1, entry["name"], state)
        else:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as nested:
                _register_container(state, fmt, entry, depth)
                _walk_tar(nested, depth + 1, entry["name"], state)
    except (zipfile.BadZipFile, tarfile.TarError, EOFError, OSError, ValueError) as exc:
        _record_nested_error(state, entry, exc)


def _try_zip_nested(
    state: _State, archive: zipfile.ZipFile, info: zipfile.ZipInfo, entry: dict, depth: int
) -> None:
    if not state.recursive:
        return
    if entry["type"] != "file":
        return
    if info.file_size > state.max_entry_size:
        return
    fmt = None
    data: bytes | None = None
    try:
        with archive.open(info) as stream:
            head = stream.read(HEAD_BYTES)
            fmt = _sniff_bytes(head)
            if fmt is None:
                return
            if depth + 1 > state.max_depth:
                state.truncate("max-depth")
                return
            if state.nested_count >= state.max_nested_archives:
                state.truncate("max-nested-archives")
                return
            stream.seek(0)
            data = stream.read(min(info.file_size, state.max_entry_size))
    except Exception as exc:
        _record_nested_error(state, entry, exc)
        return
    _open_nested(state, fmt, data, entry, depth)


def _walk_zip(archive: zipfile.ZipFile, depth: int, label: str | None, state: _State) -> None:
    for info in archive.infolist():
        if state.truncated:
            return
        raw_name = info.filename
        if label:
            name = f"{label}!/{raw_name}"
        else:
            name = raw_name
        if state.entry_count >= state.max_entries:
            state.truncate("max-entries")
            return
        if state.total + info.file_size > state.max_total_size:
            state.truncate("max-total-size")
            _issue(
                state.issues,
                name,
                "total-size-limit",
                f"declared size would exceed {state.max_total_size} bytes",
            )
            return
        state.total += info.file_size
        entry_type = _zip_entry_type(info)
        state.counts[entry_type] += 1
        link_target = None
        if entry_type == "symlink":
            link_target = _zip_link_target(archive, info)
        ratio = None
        if entry_type == "file" and info.compress_size:
            ratio = info.file_size / info.compress_size
        duplicate = name in state.seen
        if not duplicate:
            state.seen.add(name)
        flags = _entry_flags(
            state.issues,
            raw_name,
            name,
            entry_type,
            info.file_size,
            ratio,
            link_target,
            state.max_entry_size,
            mark_links=True,
        )
        if duplicate:
            flags.append("duplicate-name")
            _issue(
                state.issues,
                name,
                "duplicate-name",
                "entry name appears more than once",
            )
        method = COMPRESSION_LABELS.get(info.compress_type, "unknown")
        if depth == 0:
            state.methods.add(method)
        entry = {
            "name": name,
            "type": entry_type,
            "size": info.file_size,
            "compressed_size": info.compress_size or None,
            "ratio": round(ratio, 2) if ratio is not None else None,
            "compression": method,
            "link_target": link_target,
            "duplicate": duplicate,
            "flags": flags,
            "depth": depth,
            "container": label,
        }
        state.entries.append(entry)
        _try_zip_nested(state, archive, info, entry, depth)


def _try_tar_nested(
    state: _State, archive: tarfile.TarFile, member: tarfile.TarInfo, entry: dict, depth: int
) -> None:
    if not state.recursive:
        return
    if entry["type"] != "file":
        return
    if member.size > state.max_entry_size:
        return
    stream = None
    fmt = None
    data: bytes | None = None
    try:
        stream = archive.extractfile(member)
        if stream is None:
            return
        head = stream.read(HEAD_BYTES)
        fmt = _sniff_bytes(head)
        if fmt is None:
            return
        if depth + 1 > state.max_depth:
            state.truncate("max-depth")
            return
        if state.nested_count >= state.max_nested_archives:
            state.truncate("max-nested-archives")
            return
        stream.seek(0)
        data = stream.read(min(member.size, state.max_entry_size))
    except Exception as exc:
        _record_nested_error(state, entry, exc)
        return
    finally:
        if stream is not None:
            stream.close()
    _open_nested(state, fmt, data, entry, depth)


def _walk_tar(archive: tarfile.TarFile, depth: int, label: str | None, state: _State) -> None:
    for member in archive:
        if state.truncated:
            return
        raw_name = member.name
        if label:
            name = f"{label}!/{raw_name}"
        else:
            name = raw_name
        if state.entry_count >= state.max_entries:
            state.truncate("max-entries")
            return
        if state.total + member.size > state.max_total_size:
            state.truncate("max-total-size")
            _issue(
                state.issues,
                name,
                "total-size-limit",
                f"declared size would exceed {state.max_total_size} bytes",
            )
            return
        state.total += member.size
        entry_type = _tar_member_type(member)
        state.counts[entry_type] += 1
        duplicate = name in state.seen
        if not duplicate:
            state.seen.add(name)
        link_target = (
            member.linkname if entry_type in ("symlink", "hardlink") else None
        )
        flags = _entry_flags(
            state.issues,
            raw_name,
            name,
            entry_type,
            member.size,
            None,
            link_target,
            state.max_entry_size,
            mark_links=False,
        )
        if duplicate:
            flags.append("duplicate-name")
            _issue(
                state.issues,
                name,
                "duplicate-name",
                "entry name appears more than once",
            )
        entry = {
            "name": name,
            "type": entry_type,
            "size": member.size,
            "compressed_size": None,
            "ratio": None,
            "compression": None,
            "link_target": link_target,
            "duplicate": duplicate,
            "flags": flags,
            "depth": depth,
            "container": label,
        }
        state.entries.append(entry)
        _try_tar_nested(state, archive, member, entry, depth)


def _finish(path: Path, format_name: str, compression: str, state: _State) -> dict:
    archive_size = _file_size(path)
    overall = None
    if state.total and archive_size:
        overall = round(state.total / archive_size, 2)
    note = (
        "Suspicious indicators are observations, not proof of malicious intent. "
        "Only archive metadata is inspected; nothing is extracted or executed."
    )
    if state.recursive:
        note += (
            " Nested archives are read through bounded in-memory buffers; "
            "nothing is written to disk."
        )
    return {
        "ok": True,
        "command": "archive inspect",
        "path": str(path),
        "format": format_name,
        "compression": compression,
        "entries": state.entries,
        "entry_count": len(state.entries),
        "file_count": state.counts["file"],
        "directory_count": state.counts["dir"],
        "link_count": state.counts["symlink"] + state.counts["hardlink"],
        "special_count": state.counts["special"],
        "total_declared_size": state.total,
        "archive_size": archive_size,
        "overall_ratio": overall,
        "issue_count": len(state.issues),
        "issues": state.issues,
        "truncated": state.truncated,
        "limit_reached": state.limit_reached,
        "recursive": state.recursive,
        "nested_archives": state.nested_archives,
        "nested_errors": state.nested_errors,
        "limits": {
            "max_entries": state.max_entries,
            "max_total_size": state.max_total_size,
            "max_entry_size": state.max_entry_size,
            "max_depth": state.max_depth,
            "max_nested_archives": state.max_nested_archives,
        },
        "note": note,
    }


def collect(
    path: Path,
    *,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_total_size: int = DEFAULT_MAX_TOTAL_SIZE,
    max_entry_size: int = DEFAULT_MAX_ENTRY_SIZE,
    recursive: bool = False,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_nested_archives: int = DEFAULT_MAX_NESTED_ARCHIVES,
) -> dict:
    max_entries = _clamp(max_entries, 1, MAX_ENTRIES_HARD_CAP)
    max_total_size = _clamp(max_total_size, 1, MAX_TOTAL_SIZE_HARD_CAP)
    max_entry_size = _clamp(max_entry_size, 1, MAX_ENTRY_SIZE_HARD_CAP)
    max_depth = _clamp(max_depth, 1, MAX_DEPTH_HARD_CAP)
    max_nested_archives = _clamp(max_nested_archives, 1, MAX_NESTED_ARCHIVES_HARD_CAP)
    state = _State(
        max_entries=max_entries,
        max_total_size=max_total_size,
        max_entry_size=max_entry_size,
        recursive=recursive,
        max_depth=max_depth,
        max_nested_archives=max_nested_archives,
    )
    format_name = _sniff_format(path)
    if format_name is None:
        raise InputError(f"unsupported or unrecognized archive format: {path}")
    if format_name == "zip":
        try:
            with zipfile.ZipFile(path) as archive:
                _walk_zip(archive, 0, path.name if recursive else None, state)
        except zipfile.BadZipFile as exc:
            raise InputError(f"malformed ZIP archive: {exc}") from None
        compression = ",".join(sorted(state.methods)) if state.methods else "stored"
    else:
        try:
            with tarfile.open(path, "r:*") as archive:
                _walk_tar(archive, 0, path.name if recursive else None, state)
        except (tarfile.TarError, EOFError, OSError) as exc:
            raise InputError(f"malformed TAR archive: {exc}") from None
        compression = TAR_COMPRESSION.get(format_name, "none")
    return _finish(path, format_name, compression, state)