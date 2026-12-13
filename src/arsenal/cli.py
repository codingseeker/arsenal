"""Command-line interface for Arsenal."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from arsenal import catalog
from arsenal.archive import inspect as archive_inspect
from arsenal.assess import report as assess_report
from arsenal.core import completions, sarif
from arsenal.core.config import Config, load_config, resolve_config_path
from arsenal.core.errors import (
    EXIT_CONFIG,
    EXIT_ERROR,
    EXIT_FINDINGS,
    EXIT_OK,
    EXIT_USAGE,
    ArsenalError,
    ConfigError,
    InputError,
    UsageError,
)
from arsenal.core.logging import configure_logging, get_logger
from arsenal.core.output import (
    JSON,
    PLAIN,
    SARIF,
    TERMINAL,
    emit,
    emit_bytes,
    emit_error,
    emit_text,
    format_kv,
    format_table,
    heading,
    human_size,
    normalize_format,
    set_color_enabled,
    status_marker,
    style,
    dim,
)
from arsenal.ctf import codecs as ctf_codecs
from arsenal.ctf import hashing as ctf_hashing
from arsenal.ctf import identify as ctf_identify
from arsenal.ctf import jwt as ctf_jwt
from arsenal.ctf import xor as ctf_xor
from arsenal.forensics import entropy as forensics_entropy
from arsenal.forensics import hexdump as forensics_hexdump
from arsenal.forensics import meta as forensics_meta
from arsenal.forensics import strings as forensics_strings
from arsenal.fs import filetype as fs_filetype
from arsenal.fs import info as fs_info
from arsenal.fs import timeline as fs_timeline
from arsenal.fs import tree as fs_tree
from arsenal.linux import disk as linux_disk
from arsenal.linux import listening as linux_listening
from arsenal.linux import perms as linux_perms
from arsenal.linux import sysinfo as linux_sysinfo
from arsenal.recon import cookies as recon_cookies
from arsenal.recon import headers as recon_headers
from arsenal.recon import http as recon_http
from arsenal.recon import indicators as recon_indicators
from arsenal.recon import js as recon_js
from arsenal.recon import normalize as recon_normalize
from arsenal.recon import resolve as recon_resolve
from arsenal.recon import scope as recon_scope
from arsenal.recon import subdomains as recon_subdomains
from arsenal.recon import urlparts as recon_urlparts
from arsenal.recon import urls as recon_urls
from arsenal.recon import well_known as recon_well_known
from arsenal.secrets import hook as secrets_hook
from arsenal.secrets import scan as secrets_scan
from arsenal.recon.http import (
    DEFAULT_DELAY as HTTP_DEFAULT_DELAY,
)
from arsenal.recon.http import MAX_DELAY as HTTP_MAX_DELAY
from arsenal.recon.http import MAX_LIMIT as HTTP_MAX_LIMIT
from arsenal.recon.http import MAX_TIMEOUT as HTTP_MAX_TIMEOUT
from arsenal.recon.http import STATUS_ORDER as HTTP_STATUS_ORDER
from arsenal.recon.input import read_file_text, read_lines
from arsenal.recon.resolve import (
    DEFAULT_TIMEOUT,
    MAX_TIMEOUT,
    STATUS_ORDER,
    STATUS_RESOLVED,
)
from arsenal.surface import inventory as surface_inventory
from arsenal.surface import risks as surface_risks
from arsenal.version import get_version
from arsenal.web import http_security
from arsenal.web import tls as tls_inspect

DISPLAY_NAME = "Arsenal"
PACKAGE_NAME = "arsenal"
MINIMUM_PYTHON = (3, 11)
EXPECTED_CATEGORY_COUNT = 10

_ERROR_TYPES = {
    UsageError: "usage",
    InputError: "input",
    ConfigError: "config",
}


def _add_output_flag(
    parser: argparse.ArgumentParser,
    *,
    suppress: bool = True,
    allow_sarif: bool = False,
) -> None:
    formats = "terminal, plain, json, or sarif" if allow_sarif else "terminal, plain, or json"
    parser.add_argument(
        "--output",
        "-o",
        "-f",
        "--format",
        dest="output_format",
        default=argparse.SUPPRESS if suppress else None,
        metavar="FORMAT",
        help=f"output format: {formats} (overrides configuration)",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the root argument parser with all registered subcommands."""
    parser = argparse.ArgumentParser(
        prog="arsenal",
        description=(
            "Modular security toolkit for authorized reconnaissance, CTF "
            "utilities, and everyday Linux tasks."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {get_version()}",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="count",
        default=0,
        help="increase log verbosity (repeat for more)",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        metavar="PATH",
        help="path to a configuration file",
    )
    parser.add_argument(
        "--no-color",
        dest="no_color",
        action="store_true",
        help="disable colored terminal output",
    )
    _add_output_flag(parser, suppress=False)

    subparsers = parser.add_subparsers(dest="command", metavar="command", required=True)

    doctor = subparsers.add_parser(
        "doctor",
        help="check the environment and installation health",
        description="Run read-only environment and installation checks.",
    )
    _add_output_flag(doctor)

    list_parser = subparsers.add_parser(
        "list",
        help="show Arsenal categories and command status",
        description="List Arsenal categories and which commands are implemented.",
    )
    _add_output_flag(list_parser)

    completions_parser = subparsers.add_parser(
        "completions",
        help="generate shell completion scripts",
        description=(
            "Generate a static shell completion script from the CLI parser "
            "tree for bash, zsh, or fish."
        ),
    )
    completions_parser.add_argument(
        "shell",
        metavar="SHELL",
        help="target shell: bash, zsh, or fish",
    )

    linux_parser = subparsers.add_parser(
        "linux",
        help="everyday Linux utilities",
        description="Read-only system inspection helpers for routine Linux tasks.",
    )
    linux_subparsers = linux_parser.add_subparsers(
        dest="linux_command", metavar="command", required=True
    )

    sysinfo_parser = linux_subparsers.add_parser(
        "sysinfo",
        help="summarize host, kernel, and uptime details",
        description="Report read-only system information for the local host.",
    )
    _add_output_flag(sysinfo_parser)

    disk_parser = linux_subparsers.add_parser(
        "disk",
        help="report filesystem usage",
        description="Report filesystem usage for detected mount points.",
    )
    disk_parser.add_argument(
        "--all",
        dest="all_fs",
        action="store_true",
        help="include non-device mounts such as tmpfs and pseudo filesystems",
    )
    disk_parser.add_argument(
        "--mount",
        dest="mounted_paths",
        action="append",
        default=[],
        metavar="PATH",
        help="also report usage for the given mount point (repeatable)",
    )
    _add_output_flag(disk_parser)

    listening_parser = linux_subparsers.add_parser(
        "listening",
        help="list locally listening TCP and UDP sockets",
        description=(
            "Report locally listening TCP and UDP sockets using iproute2's ss."
        ),
    )
    _add_output_flag(listening_parser)

    perms_parser = linux_subparsers.add_parser(
        "perms",
        help="run bounded privilege-escalation permission hygiene checks",
        description=(
            "Read-only checks for world-writable PATH directories, SUID/SGID "
            "binaries under bounded roots, and world-writable cron/systemd files."
        ),
    )
    perms_parser.add_argument(
        "--path",
        dest="path_dirs",
        action="append",
        type=Path,
        default=None,
        metavar="DIR",
        help="directory to check instead of $PATH (repeatable)",
    )
    perms_parser.add_argument(
        "--roots",
        dest="roots",
        nargs="+",
        type=Path,
        default=None,
        metavar="PATH",
        help="root directories to scan for SUID/SGID binaries (defaults to bounded system bin/opt dirs)",
    )
    perms_parser.add_argument(
        "--max-depth",
        type=int,
        default=linux_perms.DEFAULT_MAX_DEPTH,
        metavar="N",
        help=f"maximum directory depth (default {linux_perms.DEFAULT_MAX_DEPTH}, max {linux_perms.MAX_DEPTH_HARD_CAP})",
    )
    perms_parser.add_argument(
        "--max-entries",
        type=int,
        default=linux_perms.DEFAULT_MAX_ENTRIES,
        metavar="N",
        help=f"maximum entries per check group (default {linux_perms.DEFAULT_MAX_ENTRIES}, max {linux_perms.MAX_ENTRIES_HARD_CAP})",
    )
    _add_output_flag(perms_parser)

    recon_parser = subparsers.add_parser(
        "recon",
        help="bug bounty reconnaissance",
        description=(
            "Scoped reconnaissance helpers for authorized bug bounty targets."
        ),
    )
    recon_subparsers = recon_parser.add_subparsers(
        dest="recon_command", metavar="command", required=True
    )

    normalize_parser = recon_subparsers.add_parser(
        "normalize",
        help="canonicalize hostname lists",
        description="Lower-case hostnames, strip one trailing dot, sort, and dedupe.",
    )
    normalize_parser.add_argument(
        "--input",
        type=Path,
        default=None,
        metavar="FILE",
        help="read hostnames from FILE instead of stdin",
    )
    _add_output_flag(normalize_parser)

    scope_parser = recon_subparsers.add_parser(
        "scope",
        help="classify hostnames against a scope",
        description="Classify each input hostname as in scope or out of scope.",
    )
    scope_parser.add_argument(
        "--scope",
        type=Path,
        required=True,
        metavar="FILE",
        help="scope file with one authorized hostname per line",
    )
    scope_parser.add_argument(
        "--input",
        type=Path,
        default=None,
        metavar="FILE",
        help="read hostnames from FILE instead of stdin",
    )
    _add_output_flag(scope_parser)

    dns_parser = recon_subparsers.add_parser(
        "dns",
        help="resolve DNS records for a host",
        description="Resolve addresses for hosts within an authorized scope.",
    )
    dns_parser.add_argument(
        "--scope",
        type=Path,
        required=True,
        metavar="FILE",
        help="scope file with one authorized hostname per line",
    )
    dns_parser.add_argument(
        "--input",
        type=Path,
        default=None,
        metavar="FILE",
        help="read hostnames from FILE instead of stdin",
    )
    dns_parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help=(
            f"per-host lookup timeout "
            f"(default {DEFAULT_TIMEOUT:g}, max {MAX_TIMEOUT:g})"
        ),
    )
    dns_parser.add_argument(
        "hosts",
        nargs="*",
        metavar="HOST",
        help="hostnames to resolve (with --input or via stdin otherwise)",
    )
    _add_output_flag(dns_parser)

    http_parser = recon_subparsers.add_parser(
        "http",
        help="probe HTTP(S) targets within a scope",
        description=(
            "Probe authorized HTTP(S) targets read-only with bounded timeouts. "
            "Out-of-scope hosts are never contacted and redirects are not "
            "followed automatically."
        ),
    )
    http_parser.add_argument(
        "--scope",
        type=Path,
        required=True,
        metavar="FILE",
        help="scope file with one authorized hostname per line",
    )
    http_parser.add_argument(
        "--input",
        type=Path,
        default=None,
        metavar="FILE",
        help="read targets from FILE instead of stdin",
    )
    http_parser.add_argument(
        "--scheme",
        dest="schemes",
        action="append",
        choices=list(recon_http.SUPPORTED_SCHEMES),
        default=None,
        metavar="SCHEME",
        help="scheme for bare hostnames (default https; repeatable)",
    )
    http_parser.add_argument(
        "--timeout",
        type=float,
        default=recon_http.DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help=(
            f"per-request timeout "
            f"(default {recon_http.DEFAULT_TIMEOUT:g}, max {recon_http.MAX_TIMEOUT:g})"
        ),
    )
    http_parser.add_argument(
        "--limit",
        type=int,
        default=recon_http.DEFAULT_LIMIT,
        metavar="COUNT",
        help=(
            f"maximum number of requests per run "
            f"(default {recon_http.DEFAULT_LIMIT}, max {recon_http.MAX_LIMIT})"
        ),
    )
    http_parser.add_argument(
        "--delay",
        type=float,
        default=recon_http.DEFAULT_DELAY,
        metavar="SECONDS",
        help=(
            f"delay between requests "
            f"(default {recon_http.DEFAULT_DELAY:g}, max {recon_http.MAX_DELAY:g})"
        ),
    )
    http_parser.add_argument(
        "targets",
        nargs="*",
        metavar="TARGET",
        help="hostname or HTTP(S) URL to probe (with --input or stdin otherwise)",
    )
    _add_output_flag(http_parser)

    urls_parser = recon_subparsers.add_parser(
        "urls",
        help="normalize and filter HTTP(S) URLs",
        description=(
            "Normalize, deduplicate, and filter HTTP(S) URL lists without "
            "contacting any URL."
        ),
    )
    urls_parser.add_argument(
        "--input",
        type=Path,
        default=None,
        metavar="FILE",
        help="read URLs from FILE instead of stdin",
    )
    urls_parser.add_argument(
        "--filter-host",
        dest="filter_hosts",
        action="append",
        default=[],
        metavar="HOST",
        help="keep URLs whose hostname equals HOST or is a subdomain (repeatable)",
    )
    urls_parser.add_argument(
        "--filter-extension",
        dest="filter_extensions",
        action="append",
        default=[],
        metavar="EXT",
        help="keep URLs whose path ends with .EXT (repeatable)",
    )
    urls_parser.add_argument(
        "--with-query",
        action="store_true",
        help="keep only URLs that have query parameters",
    )
    _add_output_flag(urls_parser)

    js_parser = recon_subparsers.add_parser(
        "js",
        help="extract candidates from JavaScript files",
        description=(
            "Extract candidate absolute URLs, root-relative paths, and API "
            "endpoints from local JavaScript files without executing them."
        ),
    )
    js_parser.add_argument(
        "paths",
        nargs="+",
        type=Path,
        metavar="PATH",
        help="local JavaScript file to analyze",
    )
    _add_output_flag(js_parser)

    urlparts_parser = recon_subparsers.add_parser(
        "urlparts",
        help="analyze URLs and query strings",
        description=(
            "Decompose HTTP(S) URLs into components and query parameters "
            "without any network activity."
        ),
    )
    urlparts_parser.add_argument(
        "--input",
        type=Path,
        default=None,
        metavar="FILE",
        help="read URLs from FILE instead of stdin",
    )
    urlparts_parser.add_argument(
        "urls",
        nargs="*",
        metavar="URL",
        help="HTTP(S) URL to analyze (with --input or stdin otherwise)",
    )
    _add_output_flag(urlparts_parser)

    headers_parser = recon_subparsers.add_parser(
        "headers",
        help="parse HTTP header blocks from input",
        description=(
            "Parse a raw HTTP response dump (status line plus headers) or "
            "bare header lines from local input. Offline; nothing is fetched."
        ),
    )
    headers_parser.add_argument(
        "--input",
        type=Path,
        default=None,
        metavar="FILE",
        help="read the header block from FILE instead of stdin",
    )
    headers_parser.add_argument(
        "block",
        nargs="*",
        metavar="LINE",
        help="header lines to parse (with --input or stdin otherwise)",
    )
    _add_output_flag(headers_parser)

    cookies_parser = recon_subparsers.add_parser(
        "cookies",
        help="parse Cookie and Set-Cookie headers",
        description=(
            "Parse Cookie/Set-Cookie headers or bare cookie strings from "
            "local input. Offline; nothing is fetched."
        ),
    )
    cookies_parser.add_argument(
        "--show-values",
        dest="show_values",
        action="store_true",
        help="display cookie values (hidden and redacted by default)",
    )
    cookies_parser.add_argument(
        "--input",
        type=Path,
        default=None,
        metavar="FILE",
        help="read cookie input from FILE instead of stdin",
    )
    cookies_parser.add_argument(
        "block",
        nargs="*",
        metavar="LINE",
        help="cookie input to parse (with --input or stdin otherwise)",
    )
    _add_output_flag(cookies_parser)

    indicators_parser = recon_subparsers.add_parser(
        "indicators",
        help="extract IPs, domains, URLs, and emails",
        description=(
            "Extract IPv4 addresses, domains, HTTP(S) URLs, and email "
            "addresses from local text. Offline; nothing is fetched."
        ),
    )
    indicators_parser.add_argument(
        "--input",
        type=Path,
        default=None,
        metavar="FILE",
        help="read text from FILE instead of stdin",
    )
    indicators_parser.add_argument(
        "texts",
        nargs="*",
        metavar="TEXT",
        help="text to analyze (with --input or stdin otherwise)",
    )
    _add_output_flag(indicators_parser)

    subdomains_parser = recon_subparsers.add_parser(
        "subdomains",
        help="enumerate subdomains via CT logs or DNS wordlists",
        description=(
            "Enumerate subdomains for a target domain using passive "
            "Certificate Transparency logs (--passive) and/or bounded active "
            "DNS wordlist resolution (--wordlist)."
        ),
    )
    subdomains_parser.add_argument(
        "domain",
        metavar="DOMAIN",
        help="target domain to enumerate",
    )
    subdomains_parser.add_argument(
        "--passive",
        action="store_true",
        default=False,
        help="query Certificate Transparency logs (crt.sh)",
    )
    subdomains_parser.add_argument(
        "--wordlist",
        type=Path,
        default=None,
        metavar="FILE",
        help="resolve subdomain labels from FILE concurrently",
    )
    subdomains_parser.add_argument(
        "--scope",
        type=Path,
        default=None,
        metavar="FILE",
        help="optional scope file to filter discovered hostnames",
    )
    subdomains_parser.add_argument(
        "--timeout",
        type=float,
        default=recon_subdomains.DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help=(
            f"request/lookup timeout (default {recon_subdomains.DEFAULT_TIMEOUT:g}, "
            f"max {recon_subdomains.MAX_TIMEOUT:g})"
        ),
    )
    subdomains_parser.add_argument(
        "--workers",
        type=int,
        default=recon_subdomains.DEFAULT_WORKERS,
        metavar="N",
        help=(
            f"concurrent DNS workers for --wordlist "
            f"(default {recon_subdomains.DEFAULT_WORKERS}, max {recon_subdomains.MAX_WORKERS})"
        ),
    )
    subdomains_parser.add_argument(
        "--limit",
        type=int,
        default=recon_subdomains.DEFAULT_LIMIT,
        metavar="N",
        help=(
            f"maximum candidates/results "
            f"(default {recon_subdomains.DEFAULT_LIMIT}, max {recon_subdomains.MAX_LIMIT})"
        ),
    )
    _add_output_flag(subdomains_parser)

    well_known_parser = recon_subparsers.add_parser(
        "well-known",
        help="fetch and parse robots.txt, sitemap.xml, and security.txt",
        description=(
            "Fetch and parse /robots.txt, /sitemap.xml, and "
            "/.well-known/security.txt with strict timeouts, bounded reads, "
            "and no cross-host redirects by default."
        ),
    )
    well_known_parser.add_argument(
        "target",
        metavar="TARGET",
        help="target URL or hostname",
    )
    well_known_parser.add_argument(
        "--scheme",
        choices=("http", "https"),
        default="https",
        help="scheme to use when TARGET is a bare hostname (default https)",
    )
    well_known_parser.add_argument(
        "--timeout",
        type=float,
        default=recon_well_known.DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help=(
            f"per-request timeout (default {recon_well_known.DEFAULT_TIMEOUT:g}, "
            f"max {recon_well_known.MAX_TIMEOUT:g})"
        ),
    )
    well_known_parser.add_argument(
        "--max-bytes",
        type=int,
        default=recon_well_known.DEFAULT_MAX_BYTES,
        metavar="BYTES",
        help=(
            f"maximum response size per file "
            f"(default {recon_well_known.DEFAULT_MAX_BYTES}, max {recon_well_known.MAX_MAX_BYTES})"
        ),
    )
    well_known_parser.add_argument(
        "--follow-cross-host",
        action="store_true",
        default=False,
        help="follow redirects onto another hostname (off by default)",
    )
    _add_output_flag(well_known_parser)

    ctf_parser = subparsers.add_parser(
        "ctf",
        help="CTF utilities",
        description="Encoding, decoding, hashing, and analysis helpers for CTF work.",
    )
    ctf_subparsers = ctf_parser.add_subparsers(
        dest="ctf_command", metavar="command", required=True
    )

    encode_parser = ctf_subparsers.add_parser(
        "encode",
        help="encode data using a selected scheme",
        description=(
            "Encode input with base64, URL, or hex encoding. Input is UTF-8 "
            "text from arguments, FILE, or stdin."
        ),
    )
    encode_parser.add_argument(
        "--scheme",
        required=True,
        metavar="SCHEME",
        help="encoding scheme: base64, url, or hex",
    )
    encode_parser.add_argument(
        "--input",
        type=Path,
        default=None,
        metavar="FILE",
        help="read data from FILE instead of stdin",
    )
    encode_parser.add_argument(
        "data",
        nargs="*",
        metavar="DATA",
        help="text to encode (with --input or stdin otherwise)",
    )
    _add_output_flag(encode_parser)

    decode_parser = ctf_subparsers.add_parser(
        "decode",
        help="decode data using a selected scheme",
        description=(
            "Decode base64, URL, or hex input strictly. Malformed input is "
            "reported as an error, never silently altered."
        ),
    )
    decode_parser.add_argument(
        "--scheme",
        required=True,
        metavar="SCHEME",
        help="decoding scheme: base64, url, or hex",
    )
    decode_parser.add_argument(
        "--input",
        type=Path,
        default=None,
        metavar="FILE",
        help="read data from FILE instead of stdin",
    )
    decode_parser.add_argument(
        "data",
        nargs="*",
        metavar="DATA",
        help="encoded data to decode (with --input or stdin otherwise)",
    )
    _add_output_flag(decode_parser)

    hash_parser = ctf_subparsers.add_parser(
        "hash",
        help="compute hashes for strings and files",
        description=(
            "Compute cryptographic hashes for files (streamed) or one text "
            "string using standard-library algorithms."
        ),
    )
    hash_parser.add_argument(
        "--algorithm",
        "-a",
        required=True,
        metavar="NAME",
        help="hash algorithm (e.g. sha256, sha512, blake2b, md5)",
    )
    hash_parser.add_argument(
        "--text",
        default=None,
        metavar="STRING",
        help="hash STRING instead of files or stdin",
    )
    hash_parser.add_argument(
        "files",
        nargs="*",
        type=Path,
        metavar="FILE",
        help="file to hash (with --text excluded, or stdin when omitted)",
    )
    _add_output_flag(hash_parser)

    xor_parser = ctf_subparsers.add_parser(
        "xor",
        help="apply repeating-key XOR or single-byte brute-force",
        description=(
            "Apply a repeating XOR key to supplied data, or brute-force all "
            "256 single-byte keys with --bruteforce. XOR is not encryption: "
            "applying the same key again restores the original data."
        ),
    )
    xor_mode = xor_parser.add_mutually_exclusive_group()
    xor_mode.add_argument(
        "--key",
        default=None,
        metavar="KEY",
        help="repeating XOR key (required unless --bruteforce is set)",
    )
    xor_mode.add_argument(
        "--bruteforce",
        action="store_true",
        default=False,
        help="try all 256 single-byte keys and rank readable candidates",
    )
    xor_parser.add_argument(
        "--top",
        type=int,
        default=ctf_xor.DEFAULT_TOP,
        metavar="N",
        help=f"maximum brute-force candidates to show (default {ctf_xor.DEFAULT_TOP}, max {ctf_xor.MAX_TOP})",
    )
    xor_parser.add_argument(
        "--key-hex",
        action="store_true",
        help="interpret --key as hexadecimal",
    )
    xor_parser.add_argument(
        "--hex",
        dest="hex_input",
        action="store_true",
        help="interpret the input data as hexadecimal",
    )
    xor_parser.add_argument(
        "--input",
        type=Path,
        default=None,
        metavar="FILE",
        help="read data from FILE instead of stdin",
    )
    xor_parser.add_argument(
        "data",
        nargs="*",
        metavar="DATA",
        help="data to XOR (with --input or stdin otherwise)",
    )
    _add_output_flag(xor_parser)

    jwt_parser = ctf_subparsers.add_parser(
        "jwt",
        help="decode and inspect a JWT offline",
        description=(
            "Decode a JWT's Base64URL header and payload offline, format "
            "timestamp claims in UTC, and flag structural weaknesses. Never "
            "verifies signatures or fetches remote header URLs."
        ),
    )
    jwt_parser.add_argument(
        "--input",
        type=Path,
        default=None,
        metavar="FILE",
        help="read JWT from FILE instead of stdin",
    )
    jwt_parser.add_argument(
        "token",
        nargs="?",
        default=None,
        metavar="TOKEN",
        help="JWT string to inspect (with --input or stdin otherwise)",
    )
    _add_output_flag(jwt_parser)

    identify_parser = ctf_subparsers.add_parser(
        "identify",
        help="guess hash formats, encodings, and file signatures",
        description=(
            "Heuristically guess hash formats, encodings, and, for "
            "--file inputs, recognizable file signatures. Every guess is "
            "labelled a candidate; identification is never definitive."
        ),
    )
    identify_parser.add_argument(
        "--file",
        dest="files",
        action="append",
        type=Path,
        default=[],
        metavar="PATH",
        help="local file to inspect for signature candidates (repeatable)",
    )
    identify_parser.add_argument(
        "inputs",
        nargs="*",
        metavar="INPUT",
        help="input to identify (stdin when omitted)",
    )
    _add_output_flag(identify_parser)

    fs_parser = subparsers.add_parser(
        "fs",
        help="filesystem inspection",
        description="Read-only local file and directory inspection helpers.",
    )
    fs_subparsers = fs_parser.add_subparsers(
        dest="fs_command", metavar="command", required=True
    )

    fs_info_parser = fs_subparsers.add_parser(
        "info",
        help="show file and directory metadata",
        description="Show read-only metadata for files and directories.",
    )
    fs_info_parser.add_argument(
        "paths",
        nargs="+",
        type=Path,
        metavar="PATH",
        help="file or directory to inspect",
    )
    _add_output_flag(fs_info_parser)

    fs_type_parser = fs_subparsers.add_parser(
        "type",
        help="inspect file signatures and content",
        description=(
            "Report file signatures and basic content type. Files are never "
            "executed; unmatched content is reported as unknown."
        ),
    )
    fs_type_parser.add_argument(
        "paths",
        nargs="+",
        type=Path,
        metavar="PATH",
        help="file to inspect",
    )
    _add_output_flag(fs_type_parser)

    fs_tree_parser = fs_subparsers.add_parser(
        "tree",
        help="enumerate a directory tree within limits",
        description=(
            "Enumerate a directory tree with explicit depth and entry "
            "limits. Symlinks are never followed."
        ),
    )
    fs_tree_parser.add_argument(
        "path",
        type=Path,
        metavar="PATH",
        help="directory to enumerate",
    )
    fs_tree_parser.add_argument(
        "--max-depth",
        type=int,
        default=fs_tree.DEFAULT_MAX_DEPTH,
        metavar="N",
        help=f"maximum directory depth (default {fs_tree.DEFAULT_MAX_DEPTH})",
    )
    fs_tree_parser.add_argument(
        "--max-entries",
        type=int,
        default=fs_tree.MAX_ENTRIES,
        metavar="N",
        help=f"maximum entries to visit (default {fs_tree.MAX_ENTRIES})",
    )
    _add_output_flag(fs_tree_parser)

    fs_timeline_parser = fs_subparsers.add_parser(
        "timeline",
        help="list recently modified or changed files within limits",
        description=(
            "Walk a directory without following symlinks and list entries "
            "whose mtime or ctime falls within --since, sorted newest-first."
        ),
    )
    fs_timeline_parser.add_argument(
        "path",
        type=Path,
        metavar="PATH",
        help="directory to inspect",
    )
    fs_timeline_parser.add_argument(
        "--since",
        default=fs_timeline.DEFAULT_SINCE,
        metavar="DURATION",
        help=f"time window such as 30m, 24h, or 7d (default {fs_timeline.DEFAULT_SINCE})",
    )
    fs_timeline_parser.add_argument(
        "--sort",
        dest="sort_by",
        choices=fs_timeline.SUPPORTED_SORTS,
        default=fs_timeline.DEFAULT_SORT,
        help=f"timestamp field to filter and sort by (default {fs_timeline.DEFAULT_SORT})",
    )
    fs_timeline_parser.add_argument(
        "--max-depth",
        type=int,
        default=fs_timeline.DEFAULT_MAX_DEPTH,
        metavar="N",
        help=f"maximum directory depth (default {fs_timeline.DEFAULT_MAX_DEPTH}, max {fs_timeline.MAX_DEPTH_HARD_CAP})",
    )
    fs_timeline_parser.add_argument(
        "--max-entries",
        type=int,
        default=fs_timeline.DEFAULT_MAX_ENTRIES,
        metavar="N",
        help=f"maximum entries to visit (default {fs_timeline.DEFAULT_MAX_ENTRIES}, max {fs_timeline.MAX_ENTRIES_HARD_CAP})",
    )
    _add_output_flag(fs_timeline_parser)

    forensics_parser = subparsers.add_parser(
        "forensics",
        help="forensics and reverse engineering",
        description=(
            "Local binary inspection helpers for learning and CTF workflows. "
            "Inputs are treated as untrusted data and never executed."
        ),
    )
    forensics_subparsers = forensics_parser.add_subparsers(
        dest="forensics_command", metavar="command", required=True
    )

    hexdump_parser = forensics_subparsers.add_parser(
        "hexdump",
        help="dump file bytes at an offset",
        description=(
            "Dump file bytes in hex and ASCII with configurable offset and "
            "limit. Bounded; large dumps are rejected, not truncated silently."
        ),
    )
    hexdump_parser.add_argument(
        "path",
        type=Path,
        metavar="FILE",
        help="file to dump",
    )
    hexdump_parser.add_argument(
        "--offset",
        type=int,
        default=0,
        metavar="N",
        help="byte offset to start at (default 0)",
    )
    hexdump_parser.add_argument(
        "--length",
        type=int,
        default=forensics_hexdump.DEFAULT_LIMIT,
        metavar="N",
        help=f"maximum bytes to dump (default {forensics_hexdump.DEFAULT_LIMIT})",
    )
    _add_output_flag(hexdump_parser)

    strings_parser = forensics_subparsers.add_parser(
        "strings",
        help="extract printable strings from files",
        description=(
            "Extract printable ASCII runs of at least MIN-LENGTH from a "
            "file, bounded by an explicit string-count limit."
        ),
    )
    strings_parser.add_argument(
        "path",
        type=Path,
        metavar="FILE",
        help="file to scan",
    )
    strings_parser.add_argument(
        "--min-length",
        type=int,
        default=forensics_strings.DEFAULT_MIN_LENGTH,
        metavar="N",
        help=f"minimum string length (default {forensics_strings.DEFAULT_MIN_LENGTH})",
    )
    strings_parser.add_argument(
        "--max-strings",
        type=int,
        default=forensics_strings.MAX_STRINGS,
        metavar="N",
        help=f"maximum strings to report (default {forensics_strings.MAX_STRINGS})",
    )
    _add_output_flag(strings_parser)

    entropy_parser = forensics_subparsers.add_parser(
        "entropy",
        help="estimate byte entropy heuristically",
        description=(
            "Estimate Shannon entropy per file as a heuristic indicator. "
            "High entropy does not prove encryption or malware."
        ),
    )
    entropy_parser.add_argument(
        "paths",
        nargs="+",
        type=Path,
        metavar="FILE",
        help="file to analyze",
    )
    _add_output_flag(entropy_parser)

    meta_parser = forensics_subparsers.add_parser(
        "meta",
        help="inspect PNG, JPEG, and PDF metadata",
        description=(
            "Read-only inspection of PNG text chunks, JPEG comments/EXIF "
            "tags, and PDF Info dictionary fields using bounded reads."
        ),
    )
    meta_parser.add_argument(
        "path",
        type=Path,
        metavar="FILE",
        help="file to inspect",
    )
    _add_output_flag(meta_parser)

    secrets_parser = subparsers.add_parser(
        "secrets",
        help="detect likely secrets in files",
        description=(
            "Local, read-only secret scanning for code and configuration. "
            "Values that trigger findings are redacted in every output mode."
        ),
    )
    secrets_subparsers = secrets_parser.add_subparsers(
        dest="secrets_command", metavar="command", required=True
    )
    scan_parser = secrets_subparsers.add_parser(
        "scan",
        help="scan a file, directory, or Git diff for likely secrets",
        description=(
            "Scan a file, directory tree, or Git diff additions for confirmed "
            "secret patterns and high-entropy candidates. Findings are labelled "
            "confirmed or candidate; matched values never appear in output."
        ),
    )
    scan_parser.add_argument(
        "target",
        nargs="?",
        type=Path,
        default=None,
        metavar="PATH",
        help="file or directory to scan (omit when using --staged or --diff)",
    )
    git_group = scan_parser.add_mutually_exclusive_group()
    git_group.add_argument(
        "--staged",
        action="store_true",
        default=False,
        help="scan staged Git additions via git diff --cached",
    )
    git_group.add_argument(
        "--diff",
        dest="diff_ref",
        default=None,
        metavar="REF",
        help="scan additions against a Git ref or range via git diff REF",
    )
    scan_parser.add_argument(
        "--exclude",
        dest="excludes",
        action="append",
        default=[],
        metavar="PATTERN",
        help="skip directories whose name or fnmatch pattern matches (repeatable)",
    )
    scan_parser.add_argument(
        "--max-size",
        type=int,
        default=secrets_scan.DEFAULT_MAX_FILE_SIZE,
        metavar="BYTES",
        help=f"skip files larger than BYTES (default {secrets_scan.DEFAULT_MAX_FILE_SIZE})",
    )
    scan_parser.add_argument(
        "--max-results",
        type=int,
        default=secrets_scan.DEFAULT_MAX_RESULTS,
        metavar="N",
        help=f"stop after N findings (default {secrets_scan.DEFAULT_MAX_RESULTS})",
    )
    scan_parser.add_argument(
        "--min-severity",
        choices=secrets_scan.SEVERITY_ORDER,
        default=secrets_scan.DEFAULT_MIN_SEVERITY,
        metavar="LEVEL",
        help=(
            f"report only findings at or above LEVEL "
            f"(default {secrets_scan.DEFAULT_MIN_SEVERITY})"
        ),
    )
    scan_parser.add_argument(
        "--fail-on",
        choices=("none",) + secrets_scan.SEVERITY_ORDER,
        default=secrets_scan.DEFAULT_FAIL_ON,
        metavar="LEVEL",
        help=(
            f"exit with code {EXIT_FINDINGS} when a finding is at or above "
            f"LEVEL; none never fails (default {secrets_scan.DEFAULT_FAIL_ON})"
        ),
    )
    baseline_group = scan_parser.add_mutually_exclusive_group()
    baseline_group.add_argument(
        "--baseline",
        type=Path,
        default=None,
        metavar="PATH",
        help=(
            "compare against a baseline of known findings; only new, "
            "non-allowlisted findings are reported and drive the exit code"
        ),
    )
    baseline_group.add_argument(
        "--update-baseline",
        type=Path,
        default=None,
        metavar="PATH",
        help=(
            "write the current findings to a baseline file and report them "
            "normally (atomic write; use either --baseline or --update-baseline)"
        ),
    )
    scan_parser.add_argument(
        "--allowlist",
        type=Path,
        default=None,
        metavar="PATH",
        help=(
            "suppress matching findings using a versioned allowlist; "
            "suppressed findings stay visible as suppressed"
        ),
    )
    _add_output_flag(scan_parser, allow_sarif=True)

    install_hook_parser = secrets_subparsers.add_parser(
        "install-hook",
        help="install a Git pre-commit hook for staged secret scanning",
        description=(
            "Install or uninstall a local Git pre-commit hook that runs "
            "`arsenal secrets scan --staged`."
        ),
    )
    hook_mode_group = install_hook_parser.add_mutually_exclusive_group()
    hook_mode_group.add_argument(
        "--force",
        action="store_true",
        default=False,
        help="overwrite an existing non-Arsenal pre-commit hook",
    )
    hook_mode_group.add_argument(
        "--uninstall",
        action="store_true",
        default=False,
        help="remove the Arsenal pre-commit hook if present",
    )
    install_hook_parser.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="report the planned hook path and action without modifying files",
    )
    _add_output_flag(install_hook_parser)

    archive_parser = subparsers.add_parser(
        "archive",
        help="inspect archive contents safely",
        description=(
            "Metadata-only inspection of ZIP and TAR archives. Entries are "
            "never extracted, executed, decompressed, or followed."
        ),
    )
    archive_subparsers = archive_parser.add_subparsers(
        dest="archive_command", metavar="command", required=True
    )
    inspect_parser = archive_subparsers.add_parser(
        "inspect",
        help="list archive entries and suspicious indicators",
        description=(
            "List ZIP or TAR entry metadata and flag indicators such as "
            "absolute paths, traversal components, duplicate names, and "
            "extreme compression ratios. Indicators are observations, not "
            "proof of malicious intent."
        ),
    )
    inspect_parser.add_argument(
        "path",
        type=Path,
        metavar="ARCHIVE",
        help="ZIP or TAR archive to inspect",
    )
    inspect_parser.add_argument(
        "--max-entries",
        type=int,
        default=archive_inspect.DEFAULT_MAX_ENTRIES,
        metavar="N",
        help=f"stop listing after N entries (default {archive_inspect.DEFAULT_MAX_ENTRIES})",
    )
    inspect_parser.add_argument(
        "--max-total-size",
        type=int,
        default=archive_inspect.DEFAULT_MAX_TOTAL_SIZE,
        metavar="BYTES",
        help=f"stop listing after total declared size exceeds BYTES (default {archive_inspect.DEFAULT_MAX_TOTAL_SIZE})",
    )
    inspect_parser.add_argument(
        "--max-entry-size",
        type=int,
        default=archive_inspect.DEFAULT_MAX_ENTRY_SIZE,
        metavar="BYTES",
        help=f"flag entries whose declared size exceeds BYTES (default {archive_inspect.DEFAULT_MAX_ENTRY_SIZE})",
    )
    inspect_parser.add_argument(
        "--recursive",
        action="store_true",
        help="inspect nested ZIP and TAR archives found inside entries",
    )
    inspect_parser.add_argument(
        "--max-depth",
        type=int,
        default=archive_inspect.DEFAULT_MAX_DEPTH,
        metavar="N",
        help=(
            "maximum nested archive depth (default "
            f"{archive_inspect.DEFAULT_MAX_DEPTH}, max "
            f"{archive_inspect.MAX_DEPTH_HARD_CAP})"
        ),
    )
    inspect_parser.add_argument(
        "--max-nested-archives",
        type=int,
        default=archive_inspect.DEFAULT_MAX_NESTED_ARCHIVES,
        metavar="N",
        help=(
            "maximum number of nested archives inspected "
            f"(default {archive_inspect.DEFAULT_MAX_NESTED_ARCHIVES})"
        ),
    )
    _add_output_flag(inspect_parser)

    http_parser = subparsers.add_parser(
        "http",
        help="HTTP security analysis",
        description=(
            "Read-only analysis of HTTP response security: security headers, "
            "cookie attributes, information disclosure, and redirect behaviour."
        ),
    )
    http_subparsers = http_parser.add_subparsers(
        dest="http_command", metavar="command", required=True
    )
    security_parser = http_subparsers.add_parser(
        "security",
        help="analyze HTTP response security",
        description=(
            "Fetch one URL read-only and report security header, cookie, "
            "disclosure, and redirect findings. Missing headers are "
            "indicators, not proof of a vulnerability."
        ),
    )
    security_parser.add_argument(
        "url",
        metavar="URL",
        help="HTTP(S) URL to analyze",
    )
    security_parser.add_argument(
        "--timeout",
        type=float,
        default=http_security.DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help=(
            f"per-request timeout "
            f"(default {http_security.DEFAULT_TIMEOUT:g}, "
            f"max {http_security.MAX_TIMEOUT:g})"
        ),
    )
    security_parser.add_argument(
        "--max-redirects",
        type=int,
        default=http_security.DEFAULT_MAX_REDIRECTS,
        metavar="N",
        help=(
            f"maximum redirects to follow "
            f"(default {http_security.DEFAULT_MAX_REDIRECTS}, "
            f"max {http_security.MAX_MAX_REDIRECTS})"
        ),
    )
    security_parser.add_argument(
        "--max-size",
        type=int,
        default=http_security.DEFAULT_MAX_SIZE,
        metavar="BYTES",
        help=(
            f"maximum response body bytes to read "
            f"(default {http_security.DEFAULT_MAX_SIZE}, "
            f"max {http_security.MAX_MAX_SIZE})"
        ),
    )
    security_parser.add_argument(
        "--follow-cross-host",
        action="store_true",
        help=(
            "explicitly authorize following redirects to other hosts "
            "(off by default)"
        ),
    )
    _add_output_flag(security_parser)

    tls_parser = subparsers.add_parser(
        "tls",
        help="TLS certificate inspection",
        description=(
            "Read-only inspection of a host's TLS certificate, negotiated "
            "protocol, and verification status."
        ),
    )
    tls_subparsers = tls_parser.add_subparsers(
        dest="tls_command", metavar="command", required=True
    )
    tls_inspect_parser = tls_subparsers.add_parser(
        "inspect",
        help="inspect a TLS certificate",
        description=(
            "Connect to a host, verify its certificate by default, and report "
            "certificate details and any validation failures."
        ),
    )
    tls_inspect_parser.add_argument(
        "hostname",
        metavar="HOSTNAME",
        help="hostname to inspect (an IP address is not accepted)",
    )
    tls_inspect_parser.add_argument(
        "--port",
        type=int,
        default=tls_inspect.DEFAULT_PORT,
        metavar="PORT",
        help=f"TLS port (default {tls_inspect.DEFAULT_PORT})",
    )
    tls_inspect_parser.add_argument(
        "--timeout",
        type=float,
        default=tls_inspect.DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help=(
            f"connection timeout "
            f"(default {tls_inspect.DEFAULT_TIMEOUT:g}, "
            f"max {tls_inspect.MAX_TIMEOUT:g})"
        ),
    )
    _add_output_flag(tls_inspect_parser)

    surface_parser = subparsers.add_parser(
        "surface",
        help="local attack-surface inventory",
        description=(
            "Read-only inventory of locally observable network interfaces, "
            "addresses, routes, listening sockets, and services."
        ),
    )
    surface_subparsers = surface_parser.add_subparsers(
        dest="surface_command", metavar="command", required=True
    )
    surface_scan_parser = surface_subparsers.add_parser(
        "scan",
        help="inventory the local attack surface",
        description=(
            "Collect the local attack surface from system interfaces only: no "
            "network probes are sent and no remote hosts are scanned."
        ),
    )
    surface_scan_parser.add_argument(
        "--timeout",
        type=float,
        default=surface_inventory.SUBPROCESS_TIMEOUT_SECONDS,
        metavar="SECONDS",
        help=(
            "bound for helper subprocesses such as systemctl "
            f"(default {surface_inventory.SUBPROCESS_TIMEOUT_SECONDS:g})"
        ),
    )
    surface_scan_parser.add_argument(
        "--no-services",
        dest="include_services",
        action="store_false",
        help="skip best-effort running-service enumeration",
    )
    _add_output_flag(surface_scan_parser)

    assess_parser = subparsers.add_parser(
        "assess",
        help="run a unified, read-only security assessment",
        description=(
            "Aggregate findings from selected Arsenal checks and previously "
            "collected results into one normalized, deduplicated report. Only "
            "the checks you select are run; nothing is executed or modified."
        ),
    )
    assess_parser.add_argument(
        "--secrets",
        dest="secrets_paths",
        action="append",
        default=[],
        type=Path,
        metavar="PATH",
        help="scan a file or directory for secrets (repeatable)",
    )
    assess_parser.add_argument(
        "--archive",
        dest="archive_paths",
        action="append",
        default=[],
        type=Path,
        metavar="PATH",
        help="inspect an archive, including nested archives (repeatable)",
    )
    assess_parser.add_argument(
        "--fs",
        dest="fs_paths",
        action="append",
        default=[],
        type=Path,
        metavar="PATH",
        help="inspect filesystem metadata for risky permissions (repeatable)",
    )
    assess_parser.add_argument(
        "--file-type",
        dest="file_type_paths",
        action="append",
        default=[],
        type=Path,
        metavar="PATH",
        help="inspect file-type signatures for executable content (repeatable)",
    )
    assess_parser.add_argument(
        "--http",
        dest="http_urls",
        action="append",
        default=[],
        metavar="URL",
        help="run an HTTP security analysis against an explicit URL (repeatable)",
    )
    assess_parser.add_argument(
        "--tls",
        dest="tls_targets",
        action="append",
        default=[],
        metavar="HOST[:PORT]",
        help="inspect a TLS certificate for an explicit host (repeatable)",
    )
    assess_parser.add_argument(
        "--surface",
        action="store_true",
        help="include the local attack-surface inventory",
    )
    assess_parser.add_argument(
        "--perms",
        dest="include_perms",
        action="store_true",
        help="include local privilege-escalation hygiene checks (linux perms)",
    )
    assess_parser.add_argument(
        "--from",
        dest="from_paths",
        action="append",
        default=[],
        type=Path,
        metavar="JSON",
        help=(
            "import findings from a saved JSON result produced by a supported "
            "subcommand or a previous assessment (repeatable)"
        ),
    )
    assess_parser.add_argument(
        "--fail-on",
        dest="fail_on",
        choices=(*assess_report.schema.SEVERITY_ORDER, "none"),
        default=assess_report.DEFAULT_FAIL_ON,
        metavar="SEVERITY",
        help=(
            "exit with a findings code when a finding is at or above SEVERITY "
            f"(default {assess_report.DEFAULT_FAIL_ON}; one of "
            f"{', '.join(assess_report.schema.SEVERITY_ORDER)}, none)"
        ),
    )
    assess_parser.add_argument(
        "--min-severity",
        dest="min_severity",
        choices=assess_report.schema.SEVERITY_ORDER,
        default=assess_report.DEFAULT_MIN_SEVERITY,
        metavar="SEVERITY",
        help=(
            "exclude findings below SEVERITY from output and counts "
            f"(default {assess_report.DEFAULT_MIN_SEVERITY})"
        ),
    )
    assess_parser.add_argument(
        "--timeout",
        type=float,
        default=assess_report.DEFAULT_TIMEOUT,
        metavar="SECONDS",
        help=(
            "timeout for network-aware checks "
            f"(default {assess_report.DEFAULT_TIMEOUT:g})"
        ),
    )
    _add_output_flag(assess_parser, allow_sarif=True)

    return parser


def _resolve_verbosity(verbose: int, config: Config | None) -> int:
    if verbose > 0:
        return verbose
    if config is not None and config.log_level == "info":
        return 1
    if config is not None and config.log_level == "debug":
        return 2
    return 0


def _supports_sarif(args: argparse.Namespace) -> bool:
    if args.command == "assess":
        return True
    if args.command == "secrets":
        return getattr(args, "secrets_command", None) == "scan"
    return False


def _resolve_output_format(
    raw: str | None,
    config: Config | None,
    *,
    allow_sarif: bool = False,
) -> str:
    candidate = raw if raw else (config.output_format if config else TERMINAL)
    if isinstance(candidate, str) and candidate.strip().lower() == SARIF:
        if allow_sarif:
            return SARIF
        raise UsageError(
            "output format 'sarif' is only supported for 'secrets scan' and 'assess'"
        )
    try:
        return normalize_format(candidate)
    except ValueError as exc:
        raise UsageError(str(exc)) from None


def _make_check(name: str, ok: bool, detail: str) -> dict[str, object]:
    return {"name": name, "ok": ok, "detail": detail}


def _catalog_is_valid() -> bool:
    categories = catalog.categories()
    if len(categories) != EXPECTED_CATEGORY_COUNT:
        return False
    if not all(category.commands for category in categories):
        return False
    return len(catalog.core_commands()) > 0


def _render_doctor_text(payload: dict[str, object]) -> str:
    lines = [heading(f"{DISPLAY_NAME} doctor"), f"version: {payload['version']}"]
    for check in payload["checks"]:
        marker = status_marker(bool(check["ok"]))
        lines.append(f"  [{marker:>6}] {check['name']}: {check['detail']}")
    result = "All checks passed." if payload["ok"] else "One or more checks failed."
    lines.append(result)
    return "\n".join(lines)


def _run_doctor(args: argparse.Namespace, config_error: ConfigError | None) -> int:
    checks = []
    version_info = sys.version_info
    checks.append(
        _make_check(
            "python_version",
            version_info >= MINIMUM_PYTHON,
            f"{version_info.major}.{version_info.minor}.{version_info.micro} "
            f"(requires >= {MINIMUM_PYTHON[0]}.{MINIMUM_PYTHON[1]})",
        )
    )

    version = get_version()
    checks.append(_make_check("package_version", bool(version), version))

    effective_config = Config()
    if config_error is not None:
        checks.append(_make_check("configuration", False, config_error.message))
    else:
        resolved = resolve_config_path(args.config)
        if resolved.exists():
            effective_config = load_config(args.config)
            detail = f"loaded {resolved}"
        else:
            detail = f"defaults; no file at {resolved}"
        checks.append(_make_check("configuration", True, detail))

    planned = sum(
        1
        for category in catalog.categories()
        for command in category.commands
        if not command.implemented
    )
    checks.append(
        _make_check(
            "catalog",
            _catalog_is_valid(),
            f"{len(catalog.categories())} categories, {planned} planned commands",
        )
    )

    ok = all(check["ok"] for check in checks)
    payload = {"package": DISPLAY_NAME, "version": version, "ok": ok, "checks": checks}

    output_format = _resolve_output_format(args.output_format, effective_config)
    emit(payload, _render_doctor_text(payload), output_format)
    return EXIT_OK if ok else EXIT_ERROR


def _render_list_text() -> str:
    lines = [heading("Implemented commands")]
    writable = max(len(command.name) for command in catalog.core_commands())
    for command in catalog.core_commands():
        lines.append(f"  {command.name:<{writable}}  {command.summary}")

    lines.append("")
    lines.append(heading("Toolkit categories"))
    for category in catalog.categories():
        implemented = any(command.implemented for command in category.commands)
        status = "implemented" if implemented else "planned"
        lines.append(f"{category.title} ({category.key}) [{status}]")
        lines.append(f"  {category.description}")
        width = max(len(command.name) for command in category.commands)
        for command in category.commands:
            marker = "implemented" if command.implemented else "planned"
            lines.append(f"    {command.name:<{width}}  {command.summary} [{marker}]")
        lines.append("")
    return "\n".join(lines).rstrip()


def _run_list(args: argparse.Namespace, config: Config) -> int:
    output_format = _resolve_output_format(args.output_format, config)
    payload = {
        "core": [
            {
                "name": command.name,
                "summary": command.summary,
                "implemented": command.implemented,
            }
            for command in catalog.core_commands()
        ],
        "categories": [
            {
                "key": category.key,
                "title": category.title,
                "description": category.description,
                "commands": [
                    {
                        "name": command.name,
                        "summary": command.summary,
                        "implemented": command.implemented,
                    }
                    for command in category.commands
                ],
            }
            for category in catalog.categories()
        ],
    }
    emit(payload, _render_list_text(), output_format)
    return EXIT_OK


def _display(value: object) -> str:
    """Render a value for text output, marking unavailable data explicitly."""
    return "unavailable" if value is None else str(value)


def _emit(payload: dict[str, object], text: str, output_format: str) -> int:
    """Print JSON or text output and return the success exit code."""
    emit(payload, text, output_format)
    return EXIT_OK


def _render_sysinfo_text(payload: dict[str, object]) -> str:
    os_info = payload["os"]
    os_parts = [_display(os_info["system"])]
    if os_info["release"]:
        os_parts.append(str(os_info["release"]))
    if os_info["version"]:
        os_parts.append(str(os_info["version"]))
    rows = [
        ("hostname", _display(payload["hostname"])),
        ("os", " ".join(os_parts)),
        ("machine", _display(os_info["machine"])),
        ("python version", _display(payload["python"]["version"])),
        ("uptime", linux_sysinfo.format_uptime(payload["uptime_seconds"])),
    ]
    return format_kv(rows)


def _render_disk_text(payload: dict[str, object]) -> str:
    entries = payload["mounts"]
    if not entries:
        return "No filesystem usage data available."
    rows = []
    failures = []
    for entry in entries:
        if entry["error"] is not None:
            failures.append(f"{entry['mountpoint']}: {entry['error']}")
        percent = (
            "-"
            if entry["used_percent"] is None
            else f"{entry['used_percent']:.1f}%"
        )
        rows.append(
            (
                _display(entry["source"]),
                str(entry["mountpoint"]),
                human_size(entry["total"]),
                human_size(entry["used"]),
                human_size(entry["available"]),
                percent,
            )
        )
    headers = ("Filesystem", "Mount point", "Size", "Used", "Avail", "Use%")
    lines = [format_table(headers, rows)]
    if failures:
        lines.append("")
        lines.append("The following mount points could not be read:")
        lines.extend(f"  {failure}" for failure in failures)
    return "\n".join(lines)


def _render_listening_text(payload: dict[str, object]) -> str:
    if not payload["ok"]:
        return f"error: {payload['error']}"
    sockets = payload["sockets"]
    if not sockets:
        return "No locally listening TCP or UDP sockets found."
    rows = []
    for entry in sockets:
        local = entry["local"]
        process = entry["process"]
        process_text = (
            f"{process['name']} ({process['pid']})"
            if process is not None
            else "unavailable"
        )
        rows.append(
            (
                str(entry["protocol"]),
                str(local["address"]),
                _display(local["port"]),
                process_text,
            )
        )
    return format_table(("Protocol", "Local address", "Port", "Process"), rows)


def _run_sysinfo(args: argparse.Namespace, output_format: str) -> int:
    payload = linux_sysinfo.collect()
    return _emit(payload, _render_sysinfo_text(payload), output_format)


def _run_disk(args: argparse.Namespace, output_format: str) -> int:
    payload = {
        "mounts": linux_disk.collect(
            include_all=args.all_fs,
            requested=args.mounted_paths,
        )
    }
    return _emit(payload, _render_disk_text(payload), output_format)


def _run_listening(args: argparse.Namespace, output_format: str) -> int:
    payload = linux_listening.collect()
    if not payload["ok"]:
        get_logger().warning("socket collection failed: %s", payload["error"])
    _emit(payload, _render_listening_text(payload), output_format)
    return EXIT_OK if payload["ok"] else EXIT_ERROR


def _render_linux_perms_text(payload: dict[str, object]) -> str:
    lines = [heading("Linux permission hygiene")]
    findings = payload["findings"]
    if findings:
        rows = [
            (
                str(item["severity"]).upper(),
                str(item["id"]),
                str(item["mode"]),
                str(item["target"]),
            )
            for item in findings
        ]
        lines.append(format_table(("Severity", "Check", "Mode", "Target"), rows))
    else:
        lines.append("No permission hygiene issues found within checked locations.")
    checked = payload["checked"]
    lines.append(
        f"checked: {checked['path_dirs']} PATH dirs, "
        f"{checked['roots_entries']} root entries, "
        f"{checked['cron_entries']} cron entries, "
        f"{checked['systemd_entries']} systemd entries; "
        f"findings: {payload['finding_count']}"
    )
    if payload["errors"]:
        lines.append(dim(f"unreadable entries skipped: {payload['error_count']}"))
    if payload["truncated"]:
        lines.append(dim("scan truncated at configured depth or entry limits"))
    lines.append(dim(str(payload["note"])))
    return "\n".join(lines)


def _run_linux_perms(args: argparse.Namespace, output_format: str) -> int:
    payload = linux_perms.collect(
        path_dirs=args.path_dirs,
        roots=args.roots,
        max_depth=args.max_depth,
        max_entries=args.max_entries,
    )
    for err in payload["errors"]:
        get_logger().warning("cannot inspect %s: %s", err["path"], err["message"])
    return _emit(payload, _render_linux_perms_text(payload), output_format)


def _run_linux(args: argparse.Namespace, config: Config) -> int:
    output_format = _resolve_output_format(args.output_format, config)
    if args.linux_command == "sysinfo":
        return _run_sysinfo(args, output_format)
    if args.linux_command == "disk":
        return _run_disk(args, output_format)
    if args.linux_command == "listening":
        return _run_listening(args, output_format)
    if args.linux_command == "perms":
        return _run_linux_perms(args, output_format)
    print(f"error: unknown linux command: {args.linux_command}", file=sys.stderr)
    return EXIT_USAGE


def _read_input(
    args: argparse.Namespace, positional: bool, attribute: str = "hosts"
) -> tuple[list[str], str]:
    """Return (input lines, source label) from args, an input file, or stdin."""
    items = getattr(args, attribute, [])
    if positional and items and args.input is not None:
        raise UsageError(
            f"provide {attribute} as arguments or via --input, not both"
        )
    if args.input is not None:
        return read_lines(read_file_text(args.input)), "file"
    if positional and items:
        return list(items), "args"
    return read_lines(sys.stdin.read()), "stdin"


def _read_input_text(args: argparse.Namespace, attribute: str) -> tuple[str, str]:
    """Return (input text, source label) from args, an input file, or stdin."""
    items = getattr(args, attribute, [])
    if items and args.input is not None:
        raise UsageError(
            f"provide {attribute} as arguments or via --input, not both"
        )
    if args.input is not None:
        return read_file_text(args.input), "file"
    if items:
        return "\n".join(items), "args"
    return sys.stdin.read(), "stdin"


def _render_scope_text(payload: dict[str, object]) -> str:
    lines = []
    in_scope = payload["in_scope"]
    out_of_scope = payload["out_of_scope"]
    if in_scope:
        lines.append(style(f"In scope ({len(in_scope)}):", "strong"))
        lines.extend(f"  {hostname}" for hostname in in_scope)
    if out_of_scope:
        lines.append(style(f"Out of scope ({len(out_of_scope)}):", "strong"))
        lines.extend(f"  {hostname}" for hostname in out_of_scope)
    if not in_scope and not out_of_scope:
        lines.append("No hostnames matched the scope.")
    return "\n".join(lines)


def _render_dns_text(payload: dict[str, object]) -> str:
    results = payload["results"]
    if not results:
        return "No hostnames to resolve."
    rows = []
    for result in results:
        status = str(result["status"])
        detail = result["detail"]
        if status == STATUS_RESOLVED:
            detail = ", ".join(str(address) for address in result["addresses"])
        rows.append((str(result["hostname"]), status, str(detail or "-")))
    lines = [format_table(("Hostname", "Status", "Detail"), rows)]
    counts = payload["counts"]
    summary = ", ".join(
        f"{status}: {counts[status]}"
        for status in STATUS_ORDER
        if counts[str(status)]
    )
    lines.append(f"total: {payload['total']} ({summary})")
    return "\n".join(lines)


def _run_recon_normalize(args: argparse.Namespace, output_format: str) -> int:
    hostnames, source = _read_input(args, positional=False)
    payload = recon_normalize.collect(hostnames, source)
    if output_format == JSON:
        return _emit(payload, "", output_format)
    for entry in payload["invalid"]:
        get_logger().warning("%s: %s", entry["input"], entry["reason"])
    return _emit(payload, "\n".join(payload["canonical"]), output_format)


def _run_recon_scope(args: argparse.Namespace, output_format: str) -> int:
    scope = recon_scope.read_scope(args.scope)
    hostnames, source = _read_input(args, positional=False)
    payload = recon_scope.collect(scope, hostnames, source)
    payload = {"scope": list(scope.rules), **payload}
    if output_format == JSON:
        return _emit(payload, "", output_format)
    for entry in payload["invalid"]:
        get_logger().warning("%s: %s", entry["input"], entry["reason"])
    return _emit(payload, _render_scope_text(payload), output_format)


def _run_recon_dns(args: argparse.Namespace, output_format: str) -> int:
    timeout = args.timeout
    if timeout <= 0 or timeout > MAX_TIMEOUT:
        raise UsageError(
            f"timeout must be greater than 0 and at most {MAX_TIMEOUT:g} seconds"
        )
    scope = recon_scope.read_scope(args.scope)
    hostnames, source = _read_input(args, positional=True)
    payload = recon_resolve.collect(hostnames, timeout, scope)
    payload["source"] = source
    payload["scope"] = list(scope.rules)
    payload["timeout"] = timeout
    return _emit(payload, _render_dns_text(payload), output_format)


def _render_http_text(payload: dict[str, object]) -> str:
    results = payload["results"]
    if not results:
        return "No targets to probe."
    rows = []
    header_lines = []
    for result in results:
        status = str(result["status"])
        http_status = _display(result["http_status"])
        duration = result["duration"]
        duration_text = "-" if duration is None else f"{float(duration):.3f}s"
        redirect = "-"
        redirect_to = result["redirect_to"]
        if redirect_to:
            in_scope = result["redirect_in_scope"]
            label = "?" if in_scope is None else ("yes" if in_scope else "no")
            redirect = f"{redirect_to} (in scope: {label})"
        target = _display(result["url"] or result["input"])
        rows.append((target, status, http_status, duration_text, redirect))
        for key, value in sorted(result["headers"].items()):
            header_lines.append(f"  {target}: {key}: {value}")
    lines = [format_table(("Target", "Status", "HTTP", "Time", "Redirect"), rows)]
    if header_lines:
        lines.append("")
        lines.extend(header_lines)
    counts = payload["counts"]
    summary = ", ".join(
        f"{status}: {counts[status]}"
        for status in HTTP_STATUS_ORDER
        if counts[status]
    )
    lines.append(f"total: {payload['total']} ({summary})")
    return "\n".join(lines)


def _run_recon_http(args: argparse.Namespace, output_format: str) -> int:
    timeout = args.timeout
    if timeout <= 0 or timeout > HTTP_MAX_TIMEOUT:
        raise UsageError(
            f"timeout must be greater than 0 and at most {HTTP_MAX_TIMEOUT:g} seconds"
        )
    limit = args.limit
    if limit <= 0 or limit > HTTP_MAX_LIMIT:
        raise UsageError(
            f"limit must be at least 1 and at most {HTTP_MAX_LIMIT}"
        )
    delay = args.delay
    if delay < 0 or delay > HTTP_MAX_DELAY:
        raise UsageError(
            f"delay must be at least 0 and at most {HTTP_MAX_DELAY:g} seconds"
        )
    scope = recon_scope.read_scope(args.scope)
    targets, source = _read_input(args, positional=True, attribute="targets")
    payload = recon_http.collect(
        targets,
        scope,
        schemes=list(args.schemes or ("https",)),
        timeout=timeout,
        limit=limit,
        delay=delay,
    )
    payload["source"] = source
    payload["scope"] = list(scope.rules)
    return _emit(payload, _render_http_text(payload), output_format)


def _run_recon_urls(args: argparse.Namespace, output_format: str) -> int:
    urls, source = _read_input(args, positional=False, attribute="urls")
    payload = recon_urls.collect(
        urls,
        source,
        hosts=args.filter_hosts,
        extensions=args.filter_extensions,
        with_query=args.with_query,
    )
    if output_format == JSON:
        return _emit(payload, "", output_format)
    for entry in payload["invalid"]:
        get_logger().warning("%s: %s", entry["input"], entry["reason"])
    return _emit(payload, "\n".join(payload["urls"]), output_format)


def _render_js_text(payload: dict[str, object]) -> str:
    sections = []
    urls = payload["urls"]
    paths = payload["paths"]
    endpoints = payload["endpoints"]
    if urls:
        sections.append(
            style(f"URLs ({len(urls)}):", "strong")
            + "\n"
            + "\n".join(f"  {u}" for u in urls)
        )
    if paths:
        sections.append(
            style(f"Root-relative paths ({len(paths)}):", "strong")
            + "\n"
            + "\n".join(f"  {p}" for p in paths)
        )
    if endpoints:
        sections.append(
            style(f"API endpoint candidates ({len(endpoints)}):", "strong")
            + "\n"
            + "\n".join(f"  {e}" for e in endpoints)
        )
    if not sections:
        return "No candidates found."
    return "\n\n".join(sections)


def _run_recon_js(args: argparse.Namespace, output_format: str) -> int:
    payload = recon_js.collect(args.paths)
    return _emit(payload, _render_js_text(payload), output_format)


def _render_urlparts_text(payload: dict[str, object]) -> str:
    sections = []
    for entry in payload["results"]:
        if not entry["valid"]:
            sections.append(f"{entry['input']}\n  error: {entry['error']}")
            continue
        rows = [
            ("scheme", str(entry["scheme"])),
            ("hostname", str(entry["hostname"])),
            ("port", f"{entry['port']} {'(default)' if entry['default_port'] else ''}".strip()),
            ("path", str(entry["path"])),
            ("path depth", str(entry["path_depth"])),
            ("query", str(entry["query"]) or "(none)"),
            ("fragment", str(entry["fragment"]) or "(none)"),
        ]
        block = [style(str(entry["input"]), "info"), format_kv(rows)]
        params = entry["params"]
        if params:
            block.append(f"  parameters ({len(params)}):")
            block.extend(
                f"    {param['name']}={param['value']}" for param in params
            )
        sections.append("\n".join(block))
    return "\n\n".join(sections)


def _run_recon_urlparts(args: argparse.Namespace, output_format: str) -> int:
    urls, source = _read_input(args, positional=True, attribute="urls")
    payload = recon_urlparts.collect(urls, source)
    if output_format == JSON:
        return _emit(payload, "", output_format)
    for entry in payload["results"]:
        if not entry["valid"]:
            get_logger().warning("%s: %s", entry["input"], entry["error"])
    return _emit(payload, _render_urlparts_text(payload), output_format)


def _render_headers_text(payload: dict[str, object]) -> str:
    lines = []
    status_line = payload["status_line"]
    if status_line:
        lines.append(f"status line: {status_line}")
    headers = payload["headers"]
    if headers:
        rows = [
            (
                str(header["name"]),
                str(header["value"]),
            )
            for header in headers
        ]
        lines.append(format_table(("Header", "Value"), rows))
    lines.append(f"total: {payload['count']} header(s)")
    for entry in payload["invalid"]:
        get_logger().warning("invalid header line: %s", entry["line"])
    return "\n".join(lines)


def _run_recon_headers(args: argparse.Namespace, output_format: str) -> int:
    text, source = _read_input_text(args, attribute="block")
    payload = recon_headers.collect(text, source)
    return _emit(payload, _render_headers_text(payload), output_format)


def _redact_cookie_values(payload: dict[str, object]) -> dict[str, object]:
    """Return a copy with cookie values masked unless --show-values is used."""
    cookies = [
        {**cookie, "value": "<redacted>"}
        for cookie in payload["cookies"]
        if isinstance(cookie, dict)
    ]
    return {**payload, "cookies": cookies, "redacted": True}


def _render_cookies_text(payload: dict[str, object]) -> str:
    cookies = payload["cookies"]
    if not cookies:
        return "No cookies found."
    rows = []
    for cookie in cookies:
        attributes = ", ".join(
            f"{attribute['name']}={attribute['value']}"
            if attribute["value"] is not None
            else str(attribute["name"])
            for attribute in cookie.get("attributes", [])
        )
        rows.append(
            (
                str(cookie.get("kind", "cookie")),
                str(cookie["name"]),
                str(cookie["value"]),
                attributes or "-",
            )
        )
    lines = [format_table(("Kind", "Name", "Value", "Attributes"), rows)]
    if payload.get("redacted"):
        lines.append(dim("cookie values redacted (use --show-values to display)"))
    lines.append(f"total: {payload['count']} cookie(s)")
    for entry in payload["errors"]:
        get_logger().warning("invalid cookie line: %s", entry["line"])
    return "\n".join(lines)


def _run_recon_cookies(args: argparse.Namespace, output_format: str) -> int:
    text, source = _read_input_text(args, attribute="block")
    payload = recon_cookies.collect(text, source)
    if not getattr(args, "show_values", False):
        payload = _redact_cookie_values(payload)
    return _emit(payload, _render_cookies_text(payload), output_format)


def _render_indicators_text(payload: dict[str, object]) -> str:
    sections = []
    for key, label in (
        ("ipv4", "IPv4 addresses"),
        ("domains", "Domains"),
        ("urls", "URLs"),
        ("emails", "Email addresses"),
    ):
        values = payload["indicators"][key]
        if not values:
            continue
        sections.append(
            style(f"{label} ({len(values)}):", "strong")
            + "\n"
            + "\n".join(f"  {value}" for value in values)
        )
    if not sections:
        return "No indicators found."
    return "\n\n".join(sections)


def _run_recon_indicators(args: argparse.Namespace, output_format: str) -> int:
    text, source = _read_input_text(args, attribute="texts")
    payload = recon_indicators.collect(text, source)
    return _emit(payload, _render_indicators_text(payload), output_format)


def _run_recon_subdomains(args: argparse.Namespace, output_format: str) -> int:
    scope = recon_scope.read_scope(args.scope) if args.scope is not None else None
    payload = recon_subdomains.collect(
        args.domain,
        passive=bool(args.passive),
        wordlist=args.wordlist,
        scope=scope,
        timeout=args.timeout,
        workers=args.workers,
        limit=args.limit,
    )
    if output_format == JSON:
        return _emit(payload, "", output_format)
    return _emit(payload, "\n".join(payload["subdomains"]), output_format)


def _run_recon_well_known(args: argparse.Namespace, output_format: str) -> int:
    payload = recon_well_known.collect(
        args.target,
        scheme=args.scheme,
        timeout=args.timeout,
        max_bytes=args.max_bytes,
        follow_cross_host=bool(args.follow_cross_host),
    )
    if output_format == JSON:
        return _emit(payload, "", output_format)
    for warning in payload["warnings"]:
        get_logger().warning("%s", warning)
    return _emit(payload, "\n".join(payload["urls"]), output_format)


def _run_recon(args: argparse.Namespace, config: Config) -> int:
    output_format = _resolve_output_format(args.output_format, config)
    if args.recon_command == "normalize":
        return _run_recon_normalize(args, output_format)
    if args.recon_command == "scope":
        return _run_recon_scope(args, output_format)
    if args.recon_command == "dns":
        return _run_recon_dns(args, output_format)
    if args.recon_command == "http":
        return _run_recon_http(args, output_format)
    if args.recon_command == "urls":
        return _run_recon_urls(args, output_format)
    if args.recon_command == "js":
        return _run_recon_js(args, output_format)
    if args.recon_command == "urlparts":
        return _run_recon_urlparts(args, output_format)
    if args.recon_command == "headers":
        return _run_recon_headers(args, output_format)
    if args.recon_command == "cookies":
        return _run_recon_cookies(args, output_format)
    if args.recon_command == "indicators":
        return _run_recon_indicators(args, output_format)
    if args.recon_command == "subdomains":
        return _run_recon_subdomains(args, output_format)
    if args.recon_command == "well-known":
        return _run_recon_well_known(args, output_format)
    print(f"error: unknown recon command: {args.recon_command}", file=sys.stderr)
    return EXIT_USAGE


def _render_ctf_hash_text(payload: dict[str, object]) -> str:
    algorithm = payload["algorithm"]
    lines = [
        f"{result['digest']}  {result['input']}" for result in payload["results"]
    ]
    lines.append(dim(f"algorithm: {algorithm}"))
    return "\n".join(lines)


def _run_ctf_hash(args: argparse.Namespace, output_format: str) -> int:
    if args.text is not None and args.files:
        raise UsageError("use --text or file inputs, not both")
    if args.text is not None:
        payload = ctf_hashing.collect(args.algorithm, text=args.text)
    elif args.files:
        payload = ctf_hashing.collect(args.algorithm, files=args.files)
    else:
        data = sys.stdin.buffer.read()
        payload = ctf_hashing.collect(args.algorithm, text=data.decode("utf-8", errors="replace"))
    return _emit(payload, _render_ctf_hash_text(payload), output_format)


def _render_ctf_xor_text(payload: dict[str, object]) -> str:
    lines = []
    for result in payload["results"]:
        if result.get("error") is not None:
            lines.append(f"{result['input']}\n  error: {result['error']}")
            continue
        output = str(result["output_hex"])
        lines.append(output)
        preview = str(result["output_text"])
        if preview.isprintable() and preview:
            lines.append(dim(f"  text: {preview}"))
    if not lines:
        lines.append("No data to XOR.")
    lines.append(dim(str(payload["note"])))
    return "\n".join(lines)


def _render_ctf_xor_bruteforce_text(payload: dict[str, object]) -> str:
    lines = []
    for result in payload["results"]:
        if result.get("error") is not None:
            lines.append(f"error: {result['error']}")
            continue
        lines.append(
            heading(
                f"Single-byte XOR candidates ({result['input_bytes']} bytes, top {payload['top']})"
            )
        )
        rows = [
            (
                f"0x{cand['key_hex']}",
                cand["key_char"] if cand["key_char"] is not None else "-",
                f"{cand['score']:.2f}",
                f"{cand['printable_ratio']:.2f}",
                str(cand["preview"]),
            )
            for cand in result["candidates"]
        ]
        lines.append(format_table(("Key", "Char", "Score", "Print", "Preview"), rows))
        lines.append("")
    if not lines:
        lines.append("No data to XOR.")
    lines.append(dim(str(payload["note"])))
    return "\n".join(lines).rstrip()


def _run_ctf_xor(args: argparse.Namespace, output_format: str) -> int:
    if args.bruteforce and args.key_hex:
        raise UsageError("cannot combine --bruteforce with --key-hex")
    if not args.bruteforce and args.key is None:
        raise UsageError("provide --key KEY or --bruteforce")
    data, source = _read_input(args, positional=True, attribute="data")
    if not data:
        raise InputError("input is empty; provide data to XOR")
    if args.bruteforce:
        payload = ctf_xor.collect_bruteforce(
            data,
            hex_input=bool(args.hex_input),
            top=args.top,
            source=source,
        )
        if output_format == JSON:
            return _emit(payload, "", output_format)
        for result in payload["results"]:
            if result.get("error") is not None:
                get_logger().warning("%s: %s", result["input"], result["error"])
        _emit(payload, _render_ctf_xor_bruteforce_text(payload), output_format)
        return EXIT_OK if payload["error_count"] == 0 else EXIT_ERROR
    key = ctf_xor.normalize_key(args.key, bool(args.key_hex))
    payload = ctf_xor.collect(data, key, hex_input=bool(args.hex_input), source=source)
    if output_format == JSON:
        return _emit(payload, "", output_format)
    for result in payload["results"]:
        if result.get("error") is not None:
            get_logger().warning("%s: %s", result["input"], result["error"])
    _emit(payload, _render_ctf_xor_text(payload), output_format)
    return EXIT_OK if payload["error_count"] == 0 else EXIT_ERROR


def _render_ctf_jwt_text(payload: dict[str, object]) -> str:
    lines = [
        heading("JWT inspection (offline)"),
        format_kv(
            [
                ("status", str(payload["status"])),
                ("signature", "present" if payload["signature_present"] else "empty"),
                ("verified", "no (offline)"),
            ]
        ),
        "",
        heading("Header"),
        json.dumps(payload["header"], indent=2, sort_keys=True),
        "",
        heading("Payload"),
        json.dumps(payload["payload"], indent=2, sort_keys=True),
    ]
    timestamps = payload["timestamps"]
    if timestamps:
        lines.append("")
        lines.append(heading("Timestamps (UTC)"))
        ts_rows = [
            (
                claim,
                str(info["raw"]),
                str(info["utc"] or "invalid"),
            )
            for claim, info in timestamps.items()
        ]
        lines.append(format_table(("Claim", "Raw", "UTC"), ts_rows))
    warnings = payload["warnings"]
    if warnings:
        lines.append("")
        lines.append(heading(f"Warnings ({len(warnings)})"))
        for warn in warnings:
            lines.append(f"  [{warn['severity']}] {warn['code']}: {warn['message']}")
    lines.append("")
    lines.append(dim(str(payload["note"])))
    return "\n".join(lines)


def _run_ctf_jwt(args: argparse.Namespace, output_format: str) -> int:
    if args.token is not None and args.input is not None:
        raise UsageError("provide TOKEN as an argument or via --input, not both")
    if args.input is not None:
        raw_token = read_file_text(args.input)
        source = "file"
    elif args.token is not None:
        raw_token = args.token
        source = "args"
    else:
        raw_token = sys.stdin.read()
        source = "stdin"
    payload = ctf_jwt.inspect_token(raw_token, source=source)
    return _emit(payload, _render_ctf_jwt_text(payload), output_format)


def _render_ctf_identify_text(payload: dict[str, object]) -> str:
    lines = []
    for entry in payload["results"]:
        lines.append(style(str(entry["input"]), "info"))
        hash_candidates = entry.get("hash_candidates")
        encoding_candidates = entry.get("encoding_candidates")
        if hash_candidates:
            lines.append(f"  hash candidates: {', '.join(hash_candidates)}")
        if encoding_candidates:
            lines.append(f"  encoding candidates: {', '.join(encoding_candidates)}")
        if not hash_candidates and not encoding_candidates:
            lines.append(f"  {entry['note']}")
        lines.append("")
    for file_entry in payload["files"]:
        lines.append(style(str(file_entry["path"]), "info"))
        if file_entry["error"] is not None:
            lines.append(f"  error: {file_entry['error']}")
        else:
            lines.append(
                "  signature candidates: "
                + ", ".join(str(candidate) for candidate in file_entry["signature_candidates"])
            )
            if file_entry.get("magic_hex"):
                lines.append(f"  magic: {file_entry['magic_hex']}")
        lines.append("")
    lines.append(dim(str(payload["note"])))
    return "\n".join(lines).rstrip()


def _run_ctf_identify(args: argparse.Namespace, output_format: str) -> int:
    if args.inputs:
        payload = ctf_identify.collect(
            list(args.inputs), files=list(args.files or ())
        )
    else:
        text = sys.stdin.read().strip()
        payload = ctf_identify.collect(
            [text] if text else [], files=list(args.files or ())
        )
    return _emit(payload, _render_ctf_identify_text(payload), output_format)


def _run_ctf_encode(args: argparse.Namespace, output_format: str) -> int:
    texts, source = _read_input(args, positional=True, attribute="data")
    payload = ctf_codecs.collect_encode(args.scheme, texts)
    payload["source"] = source
    if output_format == JSON:
        return _emit(payload, "", output_format)
    return _emit(
        payload,
        "\n".join(result["output"] for result in payload["results"]),
        output_format,
    )


def _run_ctf_decode(args: argparse.Namespace, output_format: str) -> int:
    texts, source = _read_input(args, positional=True, attribute="data")
    payload = ctf_codecs.collect_decode(args.scheme, texts)
    payload["source"] = source
    if output_format == JSON:
        payload = {
            **payload,
            "results": [
                {key: value for key, value in result.items() if key != "decoded_bytes"}
                for result in payload["results"]
            ],
        }
        _emit(payload, "", output_format)
    else:
        if payload["error_count"]:
            for error in payload["errors"]:
                get_logger().warning("%s: %s", error["input"], error["reason"])
        for result in payload["results"]:
            emit_bytes(result["decoded_bytes"])
    return EXIT_OK if payload["error_count"] == 0 else EXIT_ERROR


def _run_ctf(args: argparse.Namespace, config: Config) -> int:
    output_format = _resolve_output_format(args.output_format, config)
    if args.ctf_command == "encode":
        return _run_ctf_encode(args, output_format)
    if args.ctf_command == "decode":
        return _run_ctf_decode(args, output_format)
    if args.ctf_command == "hash":
        return _run_ctf_hash(args, output_format)
    if args.ctf_command == "xor":
        return _run_ctf_xor(args, output_format)
    if args.ctf_command == "jwt":
        return _run_ctf_jwt(args, output_format)
    if args.ctf_command == "identify":
        return _run_ctf_identify(args, output_format)
    print(f"error: unknown ctf command: {args.ctf_command}", file=sys.stderr)
    return EXIT_USAGE


def _render_fs_info_text(payload: dict[str, object]) -> str:
    blocks = []
    for entry in payload["entries"]:
        if entry["error"] is not None:
            blocks.append(f"{entry['path']}\n  error: {entry['error']}")
            continue
        rows = [
            ("type", str(entry["type"])),
            ("size", human_size(entry["size"])),
            ("mode", str(entry["mode"])),
            ("owner", _display(entry["owner"])),
            ("group", _display(entry["group"])),
            ("modified", _display(entry["modified"])),
            ("accessed", _display(entry["accessed"])),
            ("changed", _display(entry["changed"])),
            ("inode", str(entry["inode"])),
            ("links", str(entry["nlink"])),
        ]
        if entry.get("symlink_target") is not None:
            rows.append(("symlink target", str(entry["symlink_target"])))
        blocks.append(
            style(str(entry["path"]), "info") + "\n" + format_kv(rows, indent=2)
        )
    return "\n\n".join(blocks)


def _run_fs_info(args: argparse.Namespace, output_format: str) -> int:
    payload = fs_info.collect(args.paths)
    _emit(payload, _render_fs_info_text(payload), output_format)
    return EXIT_OK if payload["ok"] else EXIT_ERROR


def _render_fs_type_text(payload: dict[str, object]) -> str:
    rows = []
    for entry in payload["entries"]:
        if entry["error"] is not None:
            rows.append((str(entry["path"]), "-", f"error: {entry['error']}", "-"))
            continue
        rows.append(
            (
                str(entry["path"]),
                human_size(entry["size"]),
                str(entry["detected"]),
                str(entry["mime"]),
            )
        )
    return format_table(("Path", "Size", "Detected", "MIME"), rows)


def _run_fs_type(args: argparse.Namespace, output_format: str) -> int:
    payload = fs_filetype.collect(args.paths)
    _emit(payload, _render_fs_type_text(payload), output_format)
    return EXIT_OK if payload["ok"] else EXIT_ERROR


def _render_fs_tree_text(payload: dict[str, object]) -> str:
    lines = list(payload["lines"])
    summary = payload["summary"]
    lines.append("")
    lines.append(
        style("Summary:", "strong")
        + f" {summary['files']} file(s), {summary['directories']} dir(s), "
        f"{summary['total_human']} total"
    )
    extensions = summary["extensions"]
    if extensions:
        breakdown = ", ".join(
            f"{name}: {count}" for name, count in extensions.items()
        )
        lines.append(f"  extensions: {breakdown}")
    if payload["truncated"]:
        limits = payload["limits"]
        lines.append(
            dim(
                f"  truncated at entry limit {limits['max_entries']} "
                f"(depth limit {limits['max_depth']})"
            )
        )
    for error in payload["errors"]:
        lines.append(dim(f"  {error}"))
    return "\n".join(lines)


def _run_fs_tree(args: argparse.Namespace, output_format: str) -> int:
    payload = fs_tree.collect(
        args.path,
        max_depth=args.max_depth,
        max_entries=args.max_entries,
    )
    return _emit(payload, _render_fs_tree_text(payload), output_format)


def _render_fs_timeline_text(payload: dict[str, object]) -> str:
    lines = [
        heading(
            f"Timeline: {payload['root']} (since {payload['since']}, sort {payload['sort']})"
        )
    ]
    entries = payload["entries"]
    if entries:
        ts_key = "mtime" if payload["sort"] == "mtime" else "ctime"
        rows = [
            (
                str(entry[ts_key]),
                str(entry["type"]),
                str(entry["mode"]),
                str(entry["size_human"]),
                str(entry["path"]),
            )
            for entry in entries
        ]
        lines.append(format_table(("Timestamp", "Type", "Mode", "Size", "Path"), rows))
    else:
        lines.append("No matching entries in the requested time window.")
    lines.append(
        f"matched: {payload['count']}, scanned: {payload['scanned_entries']}"
    )
    if payload["truncated"]:
        lines.append(
            dim(f"stopped early at {payload['limits']['max_entries']} entries")
        )
    if payload["errors"]:
        lines.append(dim(f"errors: {payload['error_count']}"))
    lines.append(dim(str(payload["note"])))
    return "\n".join(lines)


def _run_fs_timeline(args: argparse.Namespace, output_format: str) -> int:
    payload = fs_timeline.collect(
        args.path,
        since=args.since,
        sort_by=args.sort_by,
        max_depth=args.max_depth,
        max_entries=args.max_entries,
    )
    for err in payload["errors"]:
        get_logger().warning("%s", err)
    return _emit(payload, _render_fs_timeline_text(payload), output_format)


def _run_fs(args: argparse.Namespace, config: Config) -> int:
    output_format = _resolve_output_format(args.output_format, config)
    if args.fs_command == "info":
        return _run_fs_info(args, output_format)
    if args.fs_command == "type":
        return _run_fs_type(args, output_format)
    if args.fs_command == "tree":
        return _run_fs_tree(args, output_format)
    if args.fs_command == "timeline":
        return _run_fs_timeline(args, output_format)
    print(f"error: unknown fs command: {args.fs_command}", file=sys.stderr)
    return EXIT_USAGE


def _render_hexdump_text(payload: dict[str, object]) -> str:
    lines = [
        f"{line['offset']:08x}  {line['hex']}  |{line['ascii']}|"
        for line in payload["lines"]
    ]
    if payload.get("note"):
        lines.append(dim(str(payload["note"])))
    return "\n".join(lines)


def _run_forensics_hexdump(args: argparse.Namespace, output_format: str) -> int:
    payload = forensics_hexdump.collect(args.path, offset=args.offset, length=args.length)
    return _emit(payload, _render_hexdump_text(payload), output_format)


def _render_strings_text(payload: dict[str, object]) -> str:
    lines = [
        f"{entry['offset']:<8}  {entry['value']}" for entry in payload["strings"]
    ]
    if payload["truncated"]:
        lines.append(dim(f"truncated at {len(payload['strings'])} strings"))
    if not lines:
        return "No strings found."
    return "\n".join(lines)


def _run_forensics_strings(args: argparse.Namespace, output_format: str) -> int:
    payload = forensics_strings.collect(
        args.path,
        min_length=args.min_length,
        max_strings=args.max_strings,
    )
    return _emit(payload, _render_strings_text(payload), output_format)


def _render_entropy_text(payload: dict[str, object]) -> str:
    rows = [
        (
            str(result["path"]),
            human_size(result["bytes"]),
            f"{result['entropy']:.3f}",
            str(result["assessment"]),
        )
        for result in payload["results"]
    ]
    lines = [format_table(("Path", "Size", "Entropy", "Assessment"), rows)]
    lines.append(dim(str(payload["note"])))
    return "\n".join(lines)


def _run_forensics_entropy(args: argparse.Namespace, output_format: str) -> int:
    payload = forensics_entropy.collect(args.paths)
    _emit(payload, _render_entropy_text(payload), output_format)
    return EXIT_OK if payload["ok"] else EXIT_ERROR


def _render_forensics_meta_text(payload: dict[str, object]) -> str:
    lines = [
        heading(f"Metadata: {payload['path']}"),
        format_kv(
            [
                ("format", str(payload["format"])),
                ("size", human_size(payload["size"])),
                ("supported", "yes" if payload["supported"] else "no"),
                ("truncated", "yes" if payload["truncated"] else "no"),
            ]
        ),
    ]
    metadata = payload["metadata"]
    if isinstance(metadata, dict):
        text_chunks = metadata.get("text_chunks")
        if text_chunks:
            lines.append("")
            lines.append(heading("PNG text chunks"))
            rows = [
                (str(c["chunk"]), str(c["keyword"]), str(c["text"]))
                for c in text_chunks
            ]
            lines.append(format_table(("Chunk", "Keyword", "Text"), rows))
        comments = metadata.get("comments")
        if comments:
            lines.append("")
            lines.append(heading("JPEG comments"))
            for item in comments:
                lines.append(f"  {item}")
        exif = metadata.get("exif")
        if exif:
            lines.append("")
            lines.append(heading("EXIF tags"))
            lines.append(
                format_kv([(str(k), str(v)) for k, v in sorted(exif.items())], indent=2)
            )
        info = metadata.get("info")
        if info:
            lines.append("")
            lines.append(heading("PDF Info"))
            lines.append(
                format_kv([(str(k), str(v)) for k, v in info.items()], indent=2)
            )
    warnings = payload["warnings"]
    if warnings:
        lines.append("")
        lines.append(heading("Warnings"))
        for warn in warnings:
            lines.append(f"  {warn}")
    lines.append("")
    lines.append(dim(str(payload["note"])))
    return "\n".join(lines)


def _run_forensics_meta(args: argparse.Namespace, output_format: str) -> int:
    payload = forensics_meta.collect(args.path)
    return _emit(payload, _render_forensics_meta_text(payload), output_format)


def _run_forensics(args: argparse.Namespace, config: Config) -> int:
    output_format = _resolve_output_format(args.output_format, config)
    if args.forensics_command == "hexdump":
        return _run_forensics_hexdump(args, output_format)
    if args.forensics_command == "strings":
        return _run_forensics_strings(args, output_format)
    if args.forensics_command == "entropy":
        return _run_forensics_entropy(args, output_format)
    if args.forensics_command == "meta":
        return _run_forensics_meta(args, output_format)
    print(f"error: unknown forensics command: {args.forensics_command}", file=sys.stderr)
    return EXIT_USAGE


def _render_secrets_scan_text(payload: dict) -> str:
    lines: list[str] = []
    for entry in payload["findings"]:
        lines.append(
            f"{entry['path']}:{entry['line']}  "
            f"{entry['severity']}  {entry['rule']}  ({entry['category']})"
        )
        lines.append(f"    {entry['description']}")
        lines.append(f"    {entry['snippet']}")
        lines.append("")
    if not payload["findings"]:
        lines.append("No new findings.")
    lines.append(
        f"files scanned: {payload['files_scanned']}, "
        f"detected: {payload['finding_count']} "
        f"(new {payload['new_count']}, known {payload['known_count']}, "
        f"allowlisted {payload['allowlisted_count']})"
    )
    lines.append(
        dim(
            f"shown {len(payload['findings'])} "
            f"(confirmed {payload['confirmed_count']}, "
            f"candidates {payload['candidate_count']})"
        )
    )
    if payload["filtered_count"]:
        lines.append(
            dim(f"findings hidden by --min-severity: {payload['filtered_count']}")
        )
    if payload["known_count"]:
        lines.append(
            heading(f"Baseline-known: {payload['known_count']} occurrences")
        )
        for entry in payload["known"]:
            lines.append(f"  {entry['path']}  {entry['rule']}")
    if payload["resolved_count"]:
        lines.append(
            heading(f"Baseline-resolved: {payload['resolved_count']} occurrences")
        )
        for entry in payload["resolved"]:
            lines.append(f"  {entry['path']}  {entry['rule']}")
    if payload["allowlisted"]:
        lines.append(
            heading(f"Allowlisted (suppressed): {payload['allowlisted_count']}")
        )
        for entry in payload["allowlisted"]:
            where = f"{entry['path']}:{entry['line']}" if entry["line"] else entry["path"]
            lines.append(f"  {where}  {entry['rule']} — {entry['reason']}")
    if payload["limits"]["baseline"]:
        lines.append(dim(f"baseline: {payload['limits']['baseline']}"))
    if payload["baseline_written"] is not None:
        lines.append(
            dim(
                f"baseline written: {payload['baseline_written']} "
                f"({payload['baseline_entry_count']} entries)"
            )
        )
    if payload["errors"]:
        lines.append(dim(f"files with read errors: {payload['error_count']}"))
    if payload["truncated"]:
        lines.append(
            dim(f"stopped early at {payload['limits']['max_results']} findings")
        )
    lines.append(dim(str(payload["note"])))
    return "\n".join(lines).rstrip()


def _run_secrets_scan(args: argparse.Namespace, output_format: str) -> int:
    if args.staged or args.diff_ref is not None:
        if args.target is not None:
            raise UsageError("cannot combine PATH target with --staged or --diff")
        payload = secrets_scan.collect_git_diff(
            staged=args.staged,
            diff_ref=args.diff_ref,
            excludes=tuple(args.excludes or ()),
            max_size=args.max_size,
            max_results=args.max_results,
            min_severity=args.min_severity,
            fail_on=args.fail_on,
            baseline=args.baseline,
            update_baseline=args.update_baseline,
            allowlist=args.allowlist,
        )
    else:
        if args.target is None:
            raise UsageError("provide a PATH target, --staged, or --diff REF")
        payload = secrets_scan.collect(
            args.target,
            excludes=tuple(args.excludes or ()),
            max_size=args.max_size,
            max_results=args.max_results,
            min_severity=args.min_severity,
            fail_on=args.fail_on,
            baseline=args.baseline,
            update_baseline=args.update_baseline,
            allowlist=args.allowlist,
        )
    for error in payload["errors"]:
        get_logger().warning(
            "unable to scan %s: %s", error["path"], error["message"]
        )
    if payload["baseline_written"] is not None:
        get_logger().info(
            "baseline written to %s (%d entries)",
            payload["baseline_written"],
            payload["baseline_entry_count"],
        )
    if output_format == SARIF:
        emit_text(sarif.render(sarif.from_secrets_scan(payload, get_version())))
    else:
        _emit(payload, _render_secrets_scan_text(payload), output_format)
    return EXIT_FINDINGS if payload["failed"] else EXIT_OK


def _render_secrets_install_hook_text(payload: dict[str, object]) -> str:
    lines = [
        heading("Git pre-commit hook"),
        format_kv(
            [
                ("action", str(payload["action"])),
                ("status", str(payload["status"])),
                ("path", str(payload["path"])),
                ("dry_run", str(bool(payload["dry_run"])).lower()),
                ("changed", str(bool(payload["changed"])).lower()),
            ]
        ),
        dim(str(payload["note"])),
    ]
    return "\n".join(lines)


def _run_secrets_install_hook(args: argparse.Namespace, output_format: str) -> int:
    payload = secrets_hook.manage_hook(
        force=args.force,
        dry_run=args.dry_run,
        uninstall=args.uninstall,
    )
    _emit(payload, _render_secrets_install_hook_text(payload), output_format)
    return EXIT_OK


def _run_secrets(args: argparse.Namespace, config: Config) -> int:
    output_format = _resolve_output_format(
        args.output_format,
        config,
        allow_sarif=(args.secrets_command == "scan"),
    )
    if args.secrets_command == "scan":
        return _run_secrets_scan(args, output_format)
    if args.secrets_command == "install-hook":
        return _run_secrets_install_hook(args, output_format)
    print(f"error: unknown secrets command: {args.secrets_command}", file=sys.stderr)
    return EXIT_USAGE


def _render_archive_inspect_text(payload: dict) -> str:
    lines: list[str] = []
    lines.append(style(f"Archive: {payload['path']}", "info"))
    ratio = payload["overall_ratio"]
    rows = [
        ("format", payload["format"]),
        ("compression", payload["compression"]),
        (
            "entries",
            f"{payload['entry_count']} "
            f"({payload['file_count']} files, {payload['directory_count']} dirs, "
            f"{payload['link_count']} links, {payload['special_count']} special)",
        ),
        ("total declared size", human_size(payload["total_declared_size"])),
        ("archive size", human_size(payload["archive_size"])),
        ("overall ratio", f"{ratio:.2f}" if ratio is not None else "n/a"),
    ]
    if payload["recursive"]:
        rows.append(
            (
                "nested archives",
                f"{len(payload['nested_archives'])} "
                f"(max depth {payload['limits']['max_depth']})",
            )
        )
    lines.append(format_kv(rows))
    if payload["truncated"]:
        lines.append(
            dim(
                f"stopped early: {payload['limit_reached']} "
                f"(limits {payload['limits']})"
            )
        )
    if payload["nested_errors"]:
        lines.append(heading("Nested archive errors"))
        for error in payload["nested_errors"]:
            lines.append(f"  {error['path']} ({error['message']})")
    if payload["nested_archives"]:
        lines.append(heading("Nested archives"))
        for nested in payload["nested_archives"]:
            lines.append(
                f"  {nested['path']}  {nested['format']}  depth {nested['depth']}"
            )
    if payload["issues"]:
        lines.append(heading("Suspicious indicators"))
        for issue in payload["issues"]:
            lines.append(f"  {issue['issue']}: {issue['name']} ({issue['detail']})")
    lines.append("")
    recursive_table = payload["recursive"]
    rows = []
    for entry in payload["entries"]:
        row = [entry["name"]]
        if recursive_table:
            row.append(str(entry["depth"]))
        row.extend(
            [
                entry["type"],
                human_size(entry["size"]),
                f"{entry['ratio']:.2f}" if entry["ratio"] is not None else "-",
                ",".join(entry["flags"]) if entry["flags"] else "-",
            ]
        )
        rows.append(row)
    headers = ["Name", "Type", "Size", "Ratio", "Flags"]
    if recursive_table:
        headers = ["Name", "Depth", "Type", "Size", "Ratio", "Flags"]
    if rows:
        lines.append(format_table(headers, rows))
    else:
        lines.append("(no entries)")
    lines.append("")
    lines.append(dim(str(payload["note"])))
    return "\n".join(lines).rstrip()


def _run_archive_inspect(args: argparse.Namespace, output_format: str) -> int:
    payload = archive_inspect.collect(
        args.path,
        max_entries=args.max_entries,
        max_total_size=args.max_total_size,
        max_entry_size=args.max_entry_size,
        recursive=args.recursive,
        max_depth=args.max_depth,
        max_nested_archives=args.max_nested_archives,
    )
    _emit(payload, _render_archive_inspect_text(payload), output_format)
    return EXIT_OK


def _run_archive(args: argparse.Namespace, config: Config) -> int:
    output_format = _resolve_output_format(args.output_format, config)
    if args.archive_command == "inspect":
        return _run_archive_inspect(args, output_format)
    print(f"error: unknown archive command: {args.archive_command}", file=sys.stderr)
    return EXIT_USAGE


def _render_http_security_text(payload: dict) -> str:
    lines: list[str] = []
    target = str(payload["final_url"] or payload["url"])
    lines.append(style(f"Target: {target}", "info"))
    lines.append(
        format_kv(
            [
                ("status", _display(payload["status"])),
                ("scheme", _display(payload["final_scheme"] or payload["scheme"])),
                ("redirects", str(payload["redirect_count"])),
                ("assessment", str(payload["assessment"])),
            ]
        )
    )
    findings = payload["findings"]
    if findings:
        lines.append("")
        lines.append(heading("Findings"))
        for finding in findings:
            lines.append(
                f"  [{str(finding['severity']).upper()}] {finding['title']} "
                f"({finding['confidence']})"
            )
            lines.append(f"         {finding['detail']}")
            lines.append(f"         fix: {finding['remediation']}")
    else:
        lines.append("")
        lines.append("No findings from the observed response.")
    lines.append("")
    lines.append(dim(str(payload["note"])))
    return "\n".join(lines).rstrip()


def _run_http_security(args: argparse.Namespace, output_format: str) -> int:
    timeout = args.timeout
    if timeout <= 0 or timeout > http_security.MAX_TIMEOUT:
        raise UsageError(
            f"timeout must be greater than 0 and at most "
            f"{http_security.MAX_TIMEOUT:g} seconds"
        )
    max_redirects = args.max_redirects
    if max_redirects < 0 or max_redirects > http_security.MAX_MAX_REDIRECTS:
        raise UsageError(
            f"max-redirects must be at least 0 and at most "
            f"{http_security.MAX_MAX_REDIRECTS}"
        )
    max_size = args.max_size
    if max_size <= 0 or max_size > http_security.MAX_MAX_SIZE:
        raise UsageError(
            f"max-size must be at least 1 and at most "
            f"{http_security.MAX_MAX_SIZE} bytes"
        )
    payload = http_security.analyze(
        args.url,
        timeout=timeout,
        max_redirects=max_redirects,
        max_size=max_size,
        follow_cross_host=bool(args.follow_cross_host),
    )
    if not payload["ok"]:
        emit_error(
            f"could not analyze {payload['url']}: {payload['error']}",
            output_format,
            "error",
        )
        return EXIT_ERROR
    return _emit(payload, _render_http_security_text(payload), output_format)


def _run_http(args: argparse.Namespace, config: Config) -> int:
    output_format = _resolve_output_format(args.output_format, config)
    if args.http_command == "security":
        return _run_http_security(args, output_format)
    print(f"error: unknown http command: {args.http_command}", file=sys.stderr)
    return EXIT_USAGE


def _render_tls_inspect_text(payload: dict) -> str:
    lines: list[str] = []
    lines.append(style(f"Host: {payload['host']}:{payload['port']}", "info"))
    tls_info = payload["tls"] or {}
    certificate = payload["certificate"] or {}
    rows = [
        ("verification", "verified" if payload["verified"] else "failed"),
        ("verify error", _display(payload["verify_error"])),
        ("hostname match", _display(payload["hostname_matches"])),
        ("tls version", _display(tls_info.get("version"))),
        ("cipher", _display((tls_info.get("cipher") or {}).get("name"))),
        ("subject", _format_name(certificate.get("subject"))),
        ("issuer", _format_name(certificate.get("issuer"))),
        ("valid from", _display(certificate.get("not_before"))),
        ("valid until", _display(certificate.get("not_after"))),
        ("days remaining", _display(payload["days_remaining"])),
    ]
    lines.append(format_kv(rows))
    san_dns = certificate.get("san_dns") or []
    san_ip = certificate.get("san_ip") or []
    if san_dns or san_ip:
        lines.append(f"  san: {', '.join([*san_dns, *san_ip])}")
    findings = payload["findings"]
    if findings:
        lines.append("")
        lines.append(heading("Findings"))
        for finding in findings:
            lines.append(
                f"  [{str(finding['severity']).upper()}] {finding['title']} "
                f"({finding['confidence']})"
            )
            lines.append(f"         {finding['detail']}")
            lines.append(f"         fix: {finding['remediation']}")
    lines.append("")
    lines.append(dim(str(payload["note"])))
    return "\n".join(lines).rstrip()


def _format_name(name: object) -> str:
    if not isinstance(name, dict) or not name:
        return "unavailable"
    preferred = name.get("commonName")
    if preferred:
        return str(preferred)
    key = sorted(name)[0]
    return f"{key}={name[key]}"


def _run_tls_inspect(args: argparse.Namespace, output_format: str) -> int:
    timeout = args.timeout
    if timeout <= 0 or timeout > tls_inspect.MAX_TIMEOUT:
        raise UsageError(
            f"timeout must be greater than 0 and at most "
            f"{tls_inspect.MAX_TIMEOUT:g} seconds"
        )
    port = args.port
    if port < 1 or port > 65535:
        raise UsageError("port must be between 1 and 65535")
    payload = tls_inspect.inspect(args.hostname, port, timeout)
    if not payload["ok"]:
        emit_error(
            f"could not inspect {payload['host']}:{port}: {payload['error']}",
            output_format,
            "error",
        )
        return EXIT_ERROR
    return _emit(payload, _render_tls_inspect_text(payload), output_format)


def _run_tls(args: argparse.Namespace, config: Config) -> int:
    output_format = _resolve_output_format(args.output_format, config)
    if args.tls_command == "inspect":
        return _run_tls_inspect(args, output_format)
    print(f"error: unknown tls command: {args.tls_command}", file=sys.stderr)
    return EXIT_USAGE


def _render_surface_scan_text(payload: dict) -> str:
    if not payload.get("ok"):
        return f"error: {payload.get('error')}"
    platform_info = payload.get("platform") or {}
    lines = [heading("Local attack surface")]
    lines.append(
        format_kv(
            [
                ("hostname", _display(payload.get("hostname"))),
                ("platform", _display(platform_info.get("system"))),
                ("release", _display(platform_info.get("release"))),
                ("interfaces", str(len(payload.get("interfaces") or []))),
                ("routes", str(len(payload.get("routes") or []))),
                ("risk assessment", str(payload.get("risk_assessment") or "none")),
            ]
        )
    )
    interfaces = payload.get("interfaces") or []
    if interfaces:
        lines.append("")
        lines.append(heading("Interfaces"))
        rows = []
        for interface in interfaces:
            addresses = [
                f"{address.get('address')}/{address.get('prefixlen')} "
                f"({address.get('class')})"
                for address in interface.get("addresses") or []
            ]
            rows.append(
                (
                    str(interface.get("name")),
                    "up" if interface.get("up") else "down",
                    ", ".join(addresses) if addresses else "-",
                )
            )
        lines.append(format_table(("Interface", "State", "Addresses"), rows))
    routes = payload.get("routes") or []
    if routes:
        lines.append("")
        lines.append(heading("Routes"))
        rows = []
        for route in routes:
            prefix = route.get("prefixlen")
            destination = str(route.get("destination"))
            cidr = f"{destination}/{prefix}" if prefix is not None else destination
            rows.append(
                (
                    str(route.get("family")),
                    cidr,
                    _display(route.get("gateway")),
                    str(route.get("interface")),
                    "default" if route.get("default") else "",
                )
            )
        lines.append(
            format_table(("Family", "Destination", "Gateway", "Interface", ""), rows)
        )
    listeners = payload.get("listeners") or {}
    sockets = listeners.get("sockets") or []
    lines.append("")
    lines.append(heading("Listening sockets"))
    if not listeners.get("ok"):
        lines.append(dim(f"unavailable: {listeners.get('error')}"))
    elif not sockets:
        lines.append("No listening TCP or UDP sockets found.")
    else:
        rows = []
        for entry in sockets:
            local = entry.get("local") or {}
            process = entry.get("process")
            process_text = (
                f"{process['name']} ({process['pid']})"
                if isinstance(process, dict)
                else "unavailable"
            )
            rows.append(
                (
                    str(entry.get("protocol")),
                    str(local.get("address")),
                    str(local.get("port")),
                    str(entry.get("exposure")),
                    _display(entry.get("service")),
                    process_text,
                )
            )
        lines.append(
            format_table(
                ("Protocol", "Address", "Port", "Exposure", "Service", "Process"),
                rows,
            )
        )
    services = payload.get("services") or {}
    lines.append("")
    lines.append(heading("Services"))
    if not services.get("ok"):
        lines.append(dim(f"unavailable: {services.get('error')}"))
    else:
        units = services.get("services") or []
        if not units:
            lines.append("No running service units reported.")
        for unit in units:
            endpoints = unit.get("endpoints") or []
            endpoint_text = ""
            if endpoints:
                endpoint_text = f"  [{', '.join(str(item) for item in endpoints)}]"
            lines.append(
                f"  {unit.get('unit')}  {unit.get('active')}/{unit.get('sub')}  "
                f"{unit.get('description') or ''}{endpoint_text}"
            )
    risks = payload.get("risks") or []
    if risks:
        lines.append("")
        lines.append(heading("Risk observations"))
        for finding in risks:
            lines.append(
                f"  [{str(finding['severity']).upper()}] {finding['title']} "
                f"({finding['confidence']})"
            )
            lines.append(f"         {finding['detail']}")
            lines.append(f"         fix: {finding['remediation']}")
    warnings = payload.get("warnings") or []
    if warnings:
        lines.append("")
        for warning in warnings:
            lines.append(dim(f"warning: {warning}"))
    lines.append("")
    lines.append(dim(str(payload.get("note"))))
    return "\n".join(lines).rstrip()


def _run_surface_scan(args: argparse.Namespace, output_format: str) -> int:
    timeout = args.timeout
    if timeout <= 0:
        raise UsageError("timeout must be greater than 0")
    inventory = surface_inventory.collect(
        include_services=args.include_services, timeout=timeout
    )
    payload: dict = dict(inventory)
    if inventory.get("ok"):
        risks = surface_risks.assess(inventory)
        payload["risks"] = risks["findings"]
        payload["risk_counts"] = risks["counts"]
        payload["risk_assessment"] = risks["assessment"]
    if not payload.get("ok"):
        emit_error(
            f"could not inventory the attack surface: {payload.get('error')}",
            output_format,
            "error",
        )
        return EXIT_ERROR
    return _emit(payload, _render_surface_scan_text(payload), output_format)


def _run_surface(args: argparse.Namespace, config: Config) -> int:
    output_format = _resolve_output_format(args.output_format, config)
    if args.surface_command == "scan":
        return _run_surface_scan(args, output_format)
    print(f"error: unknown surface command: {args.surface_command}", file=sys.stderr)
    return EXIT_USAGE


def _render_assess_text(payload: dict) -> str:
    severities = assess_report.schema.SEVERITY_ORDER
    lines = [heading("Security assessment")]
    lines.append(
        format_kv(
            [
                ("overall", str(payload["overall"])),
                ("findings", str(payload["finding_count"])),
                ("failed", "yes" if payload["failed"] else "no"),
                ("complete", "yes" if payload["complete"] else "no"),
                ("fail-on", str(payload["fail_on"])),
            ]
        )
    )
    lines.append("")
    lines.append(heading("Checks"))
    if payload["checks"]:
        rows = [
            (
                str(check["status"]),
                str(check["source"]),
                str(check["name"]),
                str(check["finding_count"]),
                str(check["detail"]),
            )
            for check in payload["checks"]
        ]
        lines.append(format_table(("Status", "Source", "Check", "Findings", "Detail"), rows))
    else:
        lines.append("No checks selected.")
    counts = payload["severity_counts"]
    lines.append("")
    lines.append(heading("Severity counts"))
    lines.append(format_kv([(severity, str(counts.get(severity, 0))) for severity in severities]))
    if payload["sources"]:
        lines.append("")
        lines.append(heading("Sources"))
        for source in payload["sources"]:
            source_counts = source["severity_counts"]
            summary = ", ".join(
                f"{severity} {source_counts.get(severity, 0)}"
                for severity in severities
            )
            lines.append(
                f"  {source['source']}: {source['finding_count']} findings "
                f"({summary})"
            )
    findings = payload["findings"]
    if findings:
        lines.append("")
        lines.append(heading("Findings"))
        for finding in findings:
            lines.append(
                f"  [{str(finding['severity']).upper()}] {finding['title']} "
                f"({finding['confidence']}, {finding['source']})"
            )
            if finding.get("target"):
                target = str(finding["target"])
                if finding.get("location"):
                    target = f"{target} :: {finding['location']}"
                lines.append(f"         target: {target}")
            lines.append(f"         {finding['description']}")
            for evidence in finding.get("evidence") or []:
                lines.append(f"         evidence: {evidence}")
            if finding.get("remediation"):
                lines.append(f"         fix: {finding['remediation']}")
            origins = ", ".join(str(origin) for origin in finding.get("origins") or [])
            lines.append(f"         origins: {origins}")
    else:
        lines.append("")
        lines.append("No findings from the selected checks.")
    if not payload["complete"]:
        lines.append("")
        lines.append(
            dim(
                "Assessment incomplete: at least one selected check failed or "
                "was unavailable."
            )
        )
    if payload["filtered_count"]:
        lines.append(
            dim(
                f"{payload['filtered_count']} finding(s) below "
                f"min-severity {payload['min_severity']} hidden."
            )
        )
    lines.append("")
    lines.append(dim(str(payload["note"])))
    return "\n".join(lines).rstrip()


def _run_assess(args: argparse.Namespace, config: Config) -> int:
    output_format = _resolve_output_format(
        args.output_format, config, allow_sarif=True
    )
    if not args.surface and not args.include_perms and not any(
        (
            args.secrets_paths,
            args.archive_paths,
            args.fs_paths,
            args.file_type_paths,
            args.http_urls,
            args.tls_targets,
            args.from_paths,
        )
    ):
        raise UsageError(
            "no checks selected; pass at least one of --secrets, --archive, "
            "--fs, --file-type, --http, --tls, --surface, --perms, or --from"
        )
    timeout = args.timeout
    if timeout <= 0 or timeout > http_security.MAX_TIMEOUT:
        raise UsageError(
            f"timeout must be greater than 0 and at most "
            f"{http_security.MAX_TIMEOUT:g} seconds"
        )
    checks = assess_report.run_checks(
        secrets_paths=[str(path) for path in args.secrets_paths],
        archive_paths=[str(path) for path in args.archive_paths],
        fs_paths=[str(path) for path in args.fs_paths],
        file_type_paths=[str(path) for path in args.file_type_paths],
        http_urls=list(args.http_urls),
        tls_targets=list(args.tls_targets),
        surface=bool(args.surface),
        include_perms=bool(args.include_perms),
        from_paths=[str(path) for path in args.from_paths],
        timeout=args.timeout,
    )
    payload = assess_report.build(
        checks, fail_on=args.fail_on, min_severity=args.min_severity
    )
    if output_format == SARIF:
        emit_text(sarif.render(sarif.from_assess(payload, get_version())))
    else:
        _emit(payload, _render_assess_text(payload), output_format)
    return EXIT_FINDINGS if payload["failed"] else EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    config: Config | None = None
    config_error: ConfigError | None = None
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        if args.command != "doctor":
            print(f"error: {exc.message}", file=sys.stderr)
            return exc.exit_code
        config_error = exc

    configure_logging(_resolve_verbosity(args.verbose, config))
    if args.no_color:
        set_color_enabled(False)

    output_format = TERMINAL
    if args.command != "doctor":
        try:
            output_format = _resolve_output_format(
                args.output_format, config, allow_sarif=_supports_sarif(args)
            )
        except UsageError as exc:
            print(f"error: {exc.message}", file=sys.stderr)
            return exc.exit_code

    try:
        if args.command == "doctor":
            return _run_doctor(args, config_error)
        if args.command == "list":
            if config is None:
                print("error: configuration could not be loaded", file=sys.stderr)
                return EXIT_CONFIG
            return _run_list(args, config)
        if args.command == "completions":
            sys.stdout.write(completions.generate(parser, args.shell))
            return EXIT_OK
        if args.command == "linux":
            if config is None:
                print("error: configuration could not be loaded", file=sys.stderr)
                return EXIT_CONFIG
            return _run_linux(args, config)
        if args.command == "recon":
            if config is None:
                print("error: configuration could not be loaded", file=sys.stderr)
                return EXIT_CONFIG
            return _run_recon(args, config)
        if args.command == "ctf":
            if config is None:
                print("error: configuration could not be loaded", file=sys.stderr)
                return EXIT_CONFIG
            return _run_ctf(args, config)
        if args.command == "fs":
            if config is None:
                print("error: configuration could not be loaded", file=sys.stderr)
                return EXIT_CONFIG
            return _run_fs(args, config)
        if args.command == "forensics":
            if config is None:
                print("error: configuration could not be loaded", file=sys.stderr)
                return EXIT_CONFIG
            return _run_forensics(args, config)
        if args.command == "secrets":
            if config is None:
                print("error: configuration could not be loaded", file=sys.stderr)
                return EXIT_CONFIG
            return _run_secrets(args, config)
        if args.command == "archive":
            if config is None:
                print("error: configuration could not be loaded", file=sys.stderr)
                return EXIT_CONFIG
            return _run_archive(args, config)
        if args.command == "http":
            if config is None:
                print("error: configuration could not be loaded", file=sys.stderr)
                return EXIT_CONFIG
            return _run_http(args, config)
        if args.command == "tls":
            if config is None:
                print("error: configuration could not be loaded", file=sys.stderr)
                return EXIT_CONFIG
            return _run_tls(args, config)
        if args.command == "surface":
            if config is None:
                print("error: configuration could not be loaded", file=sys.stderr)
                return EXIT_CONFIG
            return _run_surface(args, config)
        if args.command == "assess":
            if config is None:
                print("error: configuration could not be loaded", file=sys.stderr)
                return EXIT_CONFIG
            return _run_assess(args, config)
        print(f"error: unknown command: {args.command}", file=sys.stderr)
        return EXIT_USAGE
    except ArsenalError as exc:
        emit_error(exc.message, output_format, _ERROR_TYPES.get(type(exc), "error"))
        return exc.exit_code
    except KeyboardInterrupt:
        print("aborted", file=sys.stderr)
        return 130
