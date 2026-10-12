"""Bounded directory enumeration for `arsenal fs tree`.

Read-only with explicit limits on traversal depth and entry count so huge
trees cannot be traversed unexpectedly. Symlinks are never followed.
Permission errors are reported per entry and never abort the walk.
"""

from __future__ import annotations

from pathlib import Path

from arsenal.core.output import human_size

DEFAULT_MAX_DEPTH = 10
MAX_ENTRIES = 10_000
MAX_ENTRIES_HARD_CAP = 100_000


def _extension(name: str) -> str:
    if "." not in name.lstrip("."):
        return "(none)"
    return name.rsplit(".", 1)[-1].lower()


class _TreeWalker:
    def __init__(self, max_depth: int, max_entries: int) -> None:
        self.max_depth = max_depth
        self.max_entries = max_entries
        self.lines: list[str] = []
        self.errors: list[str] = []
        self.files = 0
        self.dirs = 0
        self.total_bytes = 0
        self.extensions: dict[str, int] = {}
        self.entries = 0
        self.truncated = False

    def walk(self, root: Path, prefix: str, depth: int) -> None:
        if depth > self.max_depth:
            self.lines.append(f"{prefix}… (depth limit {self.max_depth} reached)")
            return
        try:
            children = sorted(root.iterdir(), key=lambda child: child.name.lower())
        except OSError as exc:
            self.errors.append(f"{root}: {exc}")
            return
        broken = [child for child in children if child.is_symlink() and not child.exists()]
        if broken:
            self.errors.append(
                f"{root}: {len(broken)} broken symlink(s) skipped"
            )
        visible = [child for child in children if child not in broken]
        for index, child in enumerate(visible):
            if self.truncated:
                return
            if self.entries >= self.max_entries:
                self.truncated = True
                self.lines.append(f"{prefix}… (entry limit {self.max_entries} reached)")
                return
            last = index == len(visible) - 1
            connector = "└── " if last else "├── "
            is_dir = child.is_dir() and not child.is_symlink()
            label = child.name + ("/" if is_dir else "")
            if child.is_symlink():
                label = f"{child.name} -> {child.readlink()}"
            self.lines.append(f"{prefix}{connector}{label}")
            self.entries += 1
            if is_dir:
                self.dirs += 1
                self.walk(
                    child,
                    prefix + ("    " if last else "│   "),
                    depth + 1,
                )
            else:
                self.files += 1
                try:
                    size = child.stat().st_size
                except OSError:
                    size = 0
                self.total_bytes += size
                extension = _extension(child.name)
                self.extensions[extension] = self.extensions.get(extension, 0) + 1


def collect(
    root: Path,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_entries: int = MAX_ENTRIES,
) -> dict[str, object]:
    """Enumerate a directory tree within limits, returning a JSON-ready payload."""
    if max_depth < 0:
        max_depth = 0
    if max_entries < 1:
        max_entries = MAX_ENTRIES
    elif max_entries > MAX_ENTRIES_HARD_CAP:
        max_entries = MAX_ENTRIES_HARD_CAP
    walker = _TreeWalker(max_depth, max_entries)
    walker.lines.append(str(root))
    walker.walk(root, "", 0)
    return {
        "root": str(root),
        "lines": walker.lines,
        "summary": {
            "files": walker.files,
            "directories": walker.dirs,
            "total_bytes": walker.total_bytes,
            "total_human": human_size(walker.total_bytes),
            "extensions": dict(sorted(walker.extensions.items())),
        },
        "limits": {
            "max_depth": max_depth,
            "max_entries": max_entries,
            "traversed_entries": walker.entries,
        },
        "truncated": walker.truncated,
        "errors": walker.errors,
        "error_count": len(walker.errors),
        "note": (
            "Symlinks are never followed; traversal stops at the configured "
            "depth and entry limits."
        ),
    }
