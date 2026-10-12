"""Bounded DNS resolution for `arsenal recon dns`."""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
from collections.abc import Sequence
from socket import AF_INET, AF_INET6, gaierror, getaddrinfo

from arsenal.core.errors import InputError
from arsenal.recon.hostname import parse_hostname
from arsenal.recon.scope import Scope

STATUS_RESOLVED = "resolved"
STATUS_NO_RECORDS = "no_records"
STATUS_TIMEOUT = "timeout"
STATUS_ERROR = "error"
STATUS_INVALID = "invalid"
STATUS_OUT_OF_SCOPE = "out_of_scope"

STATUS_ORDER = (
    STATUS_RESOLVED,
    STATUS_NO_RECORDS,
    STATUS_TIMEOUT,
    STATUS_ERROR,
    STATUS_INVALID,
    STATUS_OUT_OF_SCOPE,
)

DEFAULT_TIMEOUT = 5.0
MAX_TIMEOUT = 60.0

_NO_RECORD_GAIS = {socket.EAI_NONAME}
for _attr in ("EAI_NODATA", "EAI_ADDRFAMILY"):
    if hasattr(socket, _attr):
        _NO_RECORD_GAIS.add(getattr(socket, _attr))


def _lookup(hostname: str) -> list[str]:
    """Resolve a hostname to a de-duplicated list of address strings."""
    addresses: list[str] = []
    for family, _, _, _, sockaddr in getaddrinfo(hostname, None):
        address = sockaddr[0]
        if family == AF_INET6:
            address = address.split("%", 1)[0]
        if address not in addresses:
            addresses.append(address)
    return addresses


def _classify_family(addresses: Sequence[str]) -> str | None:
    """Classify resolved addresses as ipv4, ipv6, mixed, or None."""
    families = set()
    for address in addresses:
        try:
            families.add(ipaddress.ip_address(address).version)
        except ValueError:
            continue
    versions = {4: "ipv4", 6: "ipv6"}
    labels = {versions[version] for version in families if version in versions}
    if len(labels) > 1:
        return "mixed"
    return next(iter(labels), None)


def resolve_hostname(hostname: str, timeout: float) -> dict[str, object]:
    """Resolve one hostname on a daemon thread with a bounded wait."""
    state: dict[str, object] = {
        "addresses": [],
        "status": STATUS_RESOLVED,
        "detail": None,
    }

    def _query() -> None:
        try:
            state["addresses"] = _lookup(hostname)
        except gaierror as exc:
            if exc.errno in _NO_RECORD_GAIS:
                state["status"] = STATUS_NO_RECORDS
            else:
                state["status"] = STATUS_ERROR
            state["detail"] = str(exc)
        except OSError as exc:
            state["status"] = STATUS_ERROR
            state["detail"] = str(exc)

    thread = threading.Thread(target=_query, daemon=True)
    started = time.monotonic()
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        return {
            "hostname": hostname,
            "status": STATUS_TIMEOUT,
            "addresses": [],
            "family": None,
            "detail": f"lookup exceeded {timeout:g} seconds",
            "duration": time.monotonic() - started,
        }

    status = state["status"]
    addresses = state["addresses"]
    detail = state["detail"]
    if status == STATUS_RESOLVED and not addresses:
        status = STATUS_NO_RECORDS
        detail = "lookup returned no addresses"
    return {
        "hostname": hostname,
        "status": status,
        "addresses": addresses,
        "family": _classify_family(addresses) if status == STATUS_RESOLVED else None,
        "detail": detail if status != STATUS_RESOLVED else None,
        "duration": time.monotonic() - started,
    }


def collect(
    hostnames: Sequence[str],
    timeout: float,
    scope: Scope | None = None,
) -> dict[str, object]:
    """Resolve hostname input, applying scope filtering before lookup."""
    results: list[dict[str, object]] = []
    seen: set[str] = set()
    for raw in hostnames:
        try:
            hostname = parse_hostname(raw)
        except InputError as exc:
            identity = raw.strip().lower()
            if identity in seen:
                continue
            seen.add(identity)
            results.append(
                {
                    "hostname": raw,
                    "status": STATUS_INVALID,
                    "addresses": [],
                    "family": None,
                    "detail": exc.message,
                    "duration": None,
                }
            )
            continue
        if hostname.canonical in seen:
            continue
        seen.add(hostname.canonical)
        if scope is not None and not scope.contains(hostname.canonical):
            results.append(
                {
                    "hostname": hostname.canonical,
                    "status": STATUS_OUT_OF_SCOPE,
                    "addresses": [],
                    "family": None,
                    "detail": None,
                    "duration": None,
                }
            )
            continue
        results.append(resolve_hostname(hostname.canonical, timeout))

    results.sort(key=lambda result: result["hostname"])
    counts = {status: 0 for status in STATUS_ORDER}
    for result in results:
        counts[str(result["status"])] += 1
    return {"results": results, "counts": counts, "total": len(results)}