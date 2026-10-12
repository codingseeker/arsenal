"""Scope file parsing and hostname classification for `arsenal recon scope`."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from arsenal.core.errors import InputError
from arsenal.core.logging import get_logger
from arsenal.recon.hostname import parse_hostname
from arsenal.recon.input import MAX_INPUT_LINES, read_file_text

logger = get_logger("recon.scope")


@dataclass(frozen=True)
class Scope:
    """A set of canonical scope rules matched as exact or subdomain hostnames."""

    rules: tuple[str, ...]
    _rule_set: frozenset[str] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "_rule_set", frozenset(self.rules))

    def contains(self, hostname: str) -> bool:
        """True when the hostname equals a rule or is a subdomain of one."""
        if hostname in self._rule_set:
            return True
        return any(hostname.endswith("." + rule) for rule in self.rules)


def parse_scope_text(text: str, source_label: str = "scope") -> Scope:
    """Parse scope text with comments and blank lines into a Scope.

    Invalid entries and empty scopes are fatal InputErrors that name the
    offending line.
    """
    rules: set[str] = set()
    counted_lines = 0
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        counted_lines += 1
        if counted_lines > MAX_INPUT_LINES:
            raise InputError(
                f"{source_label} has more than {MAX_INPUT_LINES} scope lines"
            )
        try:
            hostname = parse_hostname(stripped)
        except InputError as exc:
            raise InputError(f"{source_label}:{lineno}: {exc.message}") from None
        rules.add(hostname.canonical)
    if not rules:
        raise InputError(f"{source_label}: scope contains no valid hostnames")
    return Scope(tuple(sorted(rules)))


def read_scope(path: Path) -> Scope:
    """Read and parse a scope file, labeling errors with its path."""
    return parse_scope_text(read_file_text(path), source_label=str(path))


def collect(scope: Scope, hostnames: Sequence[str], source: str) -> dict[str, object]:
    """Classify hostname input against a scope, returning a JSON-ready payload."""
    in_scope: list[str] = []
    out_of_scope: list[str] = []
    invalid: list[dict[str, str]] = []
    seen: set[str] = set()
    for raw in hostnames:
        try:
            hostname = parse_hostname(raw)
        except InputError as exc:
            invalid.append({"input": raw, "reason": exc.message})
            continue
        if hostname.canonical in seen:
            continue
        seen.add(hostname.canonical)
        if scope.contains(hostname.canonical):
            in_scope.append(hostname.canonical)
        else:
            out_of_scope.append(hostname.canonical)
    in_scope.sort()
    out_of_scope.sort()
    return {
        "source": source,
        "in_scope": in_scope,
        "out_of_scope": out_of_scope,
        "in_scope_count": len(in_scope),
        "out_of_scope_count": len(out_of_scope),
        "invalid": invalid,
        "invalid_count": len(invalid),
    }