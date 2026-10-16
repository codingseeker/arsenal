"""Listening socket reporting for `arsenal linux listening`.

Uses iproute2's `ss` located on PATH and invoked with an explicit argument
list, never through a shell. Requires no privileges; process details may be
hidden for sockets owned by other users.
"""

from __future__ import annotations

import re
import shutil
import subprocess

from arsenal.core.logging import get_logger

SS_ARGUMENTS = ("-tulnp",)
SS_DEFAULT_TIMEOUT_SECONDS = 15.0
_PROCESS_RE = re.compile(r'\("([^"]+)",pid=(\d+),fd=\d+\)')

logger = get_logger("linux.listening")


def find_ss() -> str | None:
    """Locate the ss executable on PATH, or return None."""
    return shutil.which("ss")


def run_ss(
    ss_binary: str,
    timeout: float = SS_DEFAULT_TIMEOUT_SECONDS,
) -> subprocess.CompletedProcess[str]:
    """Run ss with a fixed argument list and return its completed result."""
    return subprocess.run(
        [ss_binary, *SS_ARGUMENTS],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def split_local(value: str) -> tuple[str | None, str | None]:
    """Split a local address column into address and port."""
    if ":" not in value:
        return None, None
    address, port = value.rsplit(":", 1)
    if address.startswith("[") and address.endswith("]"):
        address = address[1:-1]
    return address or None, port or None


def parse_process(field: str) -> dict[str, object] | None:
    """Extract the first process from an ss process column, or None."""
    if not field:
        return None
    match = _PROCESS_RE.search(field)
    if match is None:
        return None
    return {"name": match.group(1), "pid": int(match.group(2))}


def parse_ss_output(text: str) -> list[dict[str, object]]:
    """Parse ss -tulnp output into structured socket entries.

    Malformed lines are skipped with a warning rather than crashing the
    collection. A socket without process information yields process None,
    which is distinct from an empty collection result.
    """
    sockets: list[dict[str, object]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("Netid"):
            continue
        fields = line.split()
        if len(fields) < 6:
            logger.warning("skipping malformed ss line: %r", line)
            continue
        address, port = split_local(fields[4])
        if address is None:
            logger.warning("skipping ss line with unparsable address: %r", line)
            continue
        process = parse_process(fields[6]) if len(fields) > 6 else None
        sockets.append(
            {
                "protocol": fields[0],
                "local": {"address": address, "port": port},
                "process": process,
            }
        )
    sockets.sort(key=lambda entry: (entry["protocol"], entry["local"]["address"]))
    return sockets


def collect(
    ss_binary: str | None = None,
    timeout: float = SS_DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, object]:
    """Collect locally listening TCP and UDP sockets.

    Returns ok:false with an explicit error when ss is missing or fails, so an
    empty socket list is never mistaken for a failed collection. Process
    information is null when ss could not attribute a socket to a process.
    """
    binary = ss_binary if ss_binary is not None else find_ss()
    if binary is None:
        return {
            "ok": False,
            "error": (
                "ss executable not found on PATH; install iproute2 to list "
                "listening sockets"
            ),
        }
    try:
        completed = run_ss(binary, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"ss did not respond within {timeout:g}s"}
    except OSError as exc:
        return {"ok": False, "error": f"ss failed: {exc}"}
    if completed.returncode != 0:
        detail = completed.stderr.strip() or f"exit code {completed.returncode}"
        return {"ok": False, "error": f"ss failed: {detail}"}
    if completed.stderr.strip():
        logger.warning("ss emitted diagnostics: %s", completed.stderr.strip())
    return {"ok": True, "sockets": parse_ss_output(completed.stdout)}