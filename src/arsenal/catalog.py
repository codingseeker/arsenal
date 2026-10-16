"""Static catalog of Arsenal categories and planned commands.

The catalog is the single source of truth for `arsenal list`. Commands are
marked as implemented only when they are wired into the CLI; everything else
is a clearly labelled plan.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CommandInfo:
    """A single command or planned command."""

    name: str
    summary: str
    implemented: bool = False


@dataclass(frozen=True)
class Category:
    """A toolkit category grouping related commands."""

    key: str
    title: str
    description: str
    commands: tuple[CommandInfo, ...]


CORE_COMMANDS: tuple[CommandInfo, ...] = (
    CommandInfo("doctor", "Check the environment and installation health.", True),
    CommandInfo("list", "Show Arsenal categories and command status.", True),
    CommandInfo(
        "assess",
        "Run a unified, read-only security assessment.",
        True,
    ),
)

CATEGORIES: tuple[Category, ...] = (
    Category(
        key="recon",
        title="Bug Bounty Reconnaissance",
        description=(
            "Scoped reconnaissance helpers for authorized bug bounty targets."
        ),
        commands=(
            CommandInfo(
                "dns",
                "Resolve DNS records for a host.",
                True,
            ),
            CommandInfo(
                "headers",
                "Parse HTTP response header blocks from local input.",
                True,
            ),
            CommandInfo(
                "http",
                "Probe HTTP(S) targets within an authorized scope.",
                True,
            ),
            CommandInfo(
                "indicators",
                "Extract IPs, domains, URLs, and emails from text.",
                True,
            ),
            CommandInfo(
                "js",
                "Extract candidate endpoints from local JavaScript files.",
                True,
            ),
            CommandInfo(
                "normalize",
                "Canonicalize hostname lists.",
                True,
            ),
            CommandInfo(
                "scope",
                "Classify hostnames against a scope.",
                True,
            ),
            CommandInfo("subdomains", "Enumerate subdomains from public sources."),
            CommandInfo(
                "urlparts",
                "Analyze URLs and query strings without network access.",
                True,
            ),
            CommandInfo(
                "urls",
                "Normalize, filter, and deduplicate URL lists.",
                True,
            ),
        ),
    ),
    Category(
        key="ctf",
        title="CTF Utilities",
        description=(
            "Encoding, decoding, hashing, and analysis helpers for "
            "capture-the-flag work."
        ),
        commands=(
            CommandInfo(
                "decode",
                "Decode base64, URL, or hex input.",
                True,
            ),
            CommandInfo(
                "encode",
                "Encode data using base64, URL, or hex.",
                True,
            ),
            CommandInfo(
                "hash",
                "Compute cryptographic hashes for strings and files.",
                True,
            ),
            CommandInfo(
                "identify",
                "Heuristically guess hash formats and encodings.",
                True,
            ),
            CommandInfo(
                "xor",
                "Apply repeating-key XOR with a supplied key.",
                True,
            ),
        ),
    ),
    Category(
        key="fs",
        title="Filesystem Inspection",
        description="Read-only local file and directory inspection helpers.",
        commands=(
            CommandInfo(
                "info",
                "Show file and directory metadata.",
                True,
            ),
            CommandInfo(
                "tree",
                "Enumerate a directory tree within explicit limits.",
                True,
            ),
            CommandInfo(
                "type",
                "Inspect file signatures and basic content.",
                True,
            ),
        ),
    ),
    Category(
        key="forensics",
        title="Forensics and Reverse Engineering",
        description=(
            "Local binary inspection helpers for learning and CTF workflows."
        ),
        commands=(
            CommandInfo(
                "entropy",
                "Estimate byte entropy as a heuristic indicator.",
                True,
            ),
            CommandInfo(
                "hexdump",
                "Dump file bytes with configurable offset and limit.",
                True,
            ),
            CommandInfo(
                "strings",
                "Extract printable strings from files.",
                True,
            ),
        ),
    ),
    Category(
        key="linux",
        title="Everyday Linux Utilities",
        description="Read-only system inspection helpers for routine Linux tasks.",
        commands=(
            CommandInfo(
                "sysinfo",
                "Summarize host, kernel, and uptime details.",
                True,
            ),
            CommandInfo(
                "disk",
                "Report filesystem usage in a compact table.",
                True,
            ),
            CommandInfo(
                "listening",
                "List locally listening TCP and UDP sockets.",
                True,
            ),
        ),
    ),
    Category(
        key="archive",
        title="Archive Inspection",
        description=(
            "Metadata-only inspection of ZIP and TAR archives for unsafe "
            "or deceptive entries."
        ),
        commands=(
            CommandInfo(
                "inspect",
                "Inspect archive entries and suspicious indicators.",
                True,
            ),
        ),
    ),
    Category(
        key="secrets",
        title="Secret Detection",
        description=(
            "Local, read-only secret scanning for code and configuration."
        ),
        commands=(
            CommandInfo(
                "scan",
                "Scan files for likely secrets and high-entropy candidates.",
                True,
            ),
        ),
    ),
    Category(
        key="http",
        title="HTTP Security Analysis",
        description=(
            "Read-only analysis of HTTP response security headers, cookies, "
            "information disclosure, and redirect behaviour."
        ),
        commands=(
            CommandInfo(
                "security",
                "Analyze HTTP response security posture.",
                True,
            ),
        ),
    ),
    Category(
        key="tls",
        title="TLS Inspection",
        description=(
            "Read-only inspection of TLS certificates and negotiated "
            "connection parameters."
        ),
        commands=(
            CommandInfo(
                "inspect",
                "Inspect TLS certificate details for a host.",
                True,
            ),
        ),
    ),
    Category(
        key="surface",
        title="Local Attack Surface",
        description=(
            "Read-only inventory of locally observable network interfaces, "
            "addresses, routes, listeners, and services."
        ),
        commands=(
            CommandInfo(
                "scan",
                "Inventory the local attack surface.",
                True,
            ),
        ),
    ),
)


def categories() -> tuple[Category, ...]:
    """Return all Arsenal categories."""
    return CATEGORIES


def core_commands() -> tuple[CommandInfo, ...]:
    """Return the implemented core commands."""
    return CORE_COMMANDS
