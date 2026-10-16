"""Local attack-surface inventory collection for `arsenal surface scan`.

Read-only collection of locally observable attack-surface facts: hostname,
network interfaces, assigned addresses, routes, listening sockets, and
best-effort service information. Never sends network probes, scans remote
hosts, or modifies system configuration.

Collection only. Heuristic risk assessment lives in
:mod:`arsenal.surface.risks`; this module makes no risk judgements.
"""

from __future__ import annotations

import ipaddress
import os
import platform
import shutil
import socket
import struct
import subprocess
from pathlib import Path

from arsenal.core.logging import get_logger
from arsenal.linux import listening as linux_listening

try:  # pragma: no cover - platform dependent
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX hosts
    fcntl = None  # type: ignore[assignment]

logger = get_logger("surface.inventory")

PROC_ROOT = Path("/proc")
SUBPROCESS_TIMEOUT_SECONDS = 10.0
SUPPORTED_SYSTEMS = ("Linux",)

_SIOCGIFADDR = 0x8915
_SIOCGIFNETMASK = 0x891B
_SIOCGIFFLAGS = 0x8913

_IFF_FLAGS = (
    ("up", 0x1),
    ("broadcast", 0x2),
    ("loopback", 0x8),
    ("pointopoint", 0x10),
    ("running", 0x40),
    ("noarp", 0x80),
    ("promisc", 0x100),
    ("allmulti", 0x200),
    ("multicast", 0x1000),
    ("dynamic", 0x4000),
    ("lower_up", 0x10000),
)


def classify_address(address: str) -> str:
    """Classify an address as loopback, private, public, or another scope.

    Explicitly distinguishes loopback, private, and publicly routable space so
    callers never have to infer scope from the raw string. The wildcard forms
    emitted by socket tooling (``*``) are treated as the unspecified address,
    and a trailing IPv6/tooling zone suffix (``%eth0``, ``%lo``) is stripped
    before parsing so scoped loopback and link-local addresses classify
    correctly.
    """
    if not isinstance(address, str):
        return "unknown"
    if address == "*":
        return "unspecified"
    candidate = address.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError:
        return "unknown"
    if ip.is_loopback:
        return "loopback"
    if ip.is_unspecified:
        return "unspecified"
    if ip.is_link_local:
        return "link-local"
    if ip.is_multicast:
        return "multicast"
    if ip.is_private:
        return "private"
    if ip.is_global:
        return "public"
    return "reserved"


def exposure_of(address: str) -> str:
    """Return how broadly a bind address is exposed: any, loopback, or interface."""
    scope = classify_address(address)
    if scope == "unspecified":
        return "any"
    if scope == "loopback":
        return "loopback"
    return "interface"


def describe_flags(flags: int | None) -> list[str]:
    """Decode an interface flag bitmask into a list of names."""
    if flags is None:
        return []
    return [name for name, bit in _IFF_FLAGS if flags & bit]


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        logger.warning("unable to read %s: %s", path, exc)
        return None


def _ipv4_from_hex(value: str) -> str | None:
    try:
        return socket.inet_ntoa(struct.pack("<L", int(value, 16)))
    except (TypeError, ValueError, OSError, struct.error):
        return None


def _ipv6_from_hex(value: str) -> str | None:
    try:
        return socket.inet_ntop(socket.AF_INET6, bytes.fromhex(value))
    except (TypeError, ValueError, OSError):
        return None


def _prefixlen_from_mask(mask: str | None) -> int | None:
    if not mask:
        return None
    try:
        return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
    except ValueError:
        return None


def _hex_int(value: str) -> int | None:
    try:
        return int(value, 16)
    except (TypeError, ValueError):
        return None


def _to_int(value: str) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse_if_inet6(text: str) -> list[dict[str, object]]:
    """Parse /proc/net/if_inet6 into assigned IPv6 address entries."""
    entries: list[dict[str, object]] = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 6:
            continue
        address = _ipv6_from_hex(fields[0])
        if address is None:
            logger.warning("skipping malformed if_inet6 line: %r", line)
            continue
        entries.append(
            {
                "name": fields[5],
                "address": address,
                "index": _hex_int(fields[1]),
                "prefixlen": _hex_int(fields[2]),
                "scope_id": _hex_int(fields[3]),
                "flags": _hex_int(fields[4]),
                "class": classify_address(address),
            }
        )
    return entries


def parse_ipv4_route(text: str) -> list[dict[str, object]]:
    """Parse /proc/net/route into IPv4 route entries."""
    routes: list[dict[str, object]] = []
    for index, line in enumerate(text.splitlines()):
        if index == 0 or not line.strip():
            continue
        fields = line.split()
        if len(fields) < 11:
            logger.warning("skipping malformed route line: %r", line)
            continue
        destination = _ipv4_from_hex(fields[1])
        netmask = _ipv4_from_hex(fields[7])
        if destination is None or netmask is None:
            logger.warning("skipping unparsable route line: %r", line)
            continue
        routes.append(
            {
                "family": "inet",
                "interface": fields[0],
                "destination": destination,
                "gateway": _ipv4_from_hex(fields[2]),
                "netmask": netmask,
                "prefixlen": _prefixlen_from_mask(netmask),
                "metric": _to_int(fields[6]),
                "scope": classify_address(destination),
                "default": destination == "0.0.0.0" and netmask == "0.0.0.0",
            }
        )
    return routes


def parse_ipv6_route(text: str) -> list[dict[str, object]]:
    """Parse /proc/net/ipv6_route into IPv6 route entries."""
    routes: list[dict[str, object]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        fields = stripped.split()
        if len(fields) < 10:
            logger.warning("skipping malformed ipv6 route line: %r", stripped)
            continue
        destination = _ipv6_from_hex(fields[0])
        if destination is None:
            continue
        routes.append(
            {
                "family": "inet6",
                "interface": fields[9],
                "destination": destination,
                "gateway": _ipv6_from_hex(fields[4]),
                "netmask": None,
                "prefixlen": _hex_int(fields[1]),
                "metric": _hex_int(fields[5]),
                "scope": classify_address(destination),
                "default": destination == "::" and _hex_int(fields[1]) == 0,
            }
        )
    return routes


def _ifreq(name: str, request: int) -> bytes | None:
    if fcntl is None:
        return None
    encoded = name.encode("ascii", "ignore")[:15]
    if not encoded:
        return None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            packed = struct.pack("256s", encoded)
            return fcntl.ioctl(sock.fileno(), request, packed)
    except OSError as exc:
        logger.debug("ioctl %s failed for %s: %s", request, name, exc)
        return None


def _ifreq_address(name: str, request: int) -> str | None:
    result = _ifreq(name, request)
    if result is None or len(result) < 24:
        return None
    try:
        return socket.inet_ntoa(result[20:24])
    except OSError:  # pragma: no cover - defensive
        return None


def _interface_flags(name: str) -> int | None:
    result = _ifreq(name, _SIOCGIFFLAGS)
    if result is None or len(result) < 18:
        return None
    return struct.unpack_from("H", result, 16)[0]


def _service_name(port: object, protocol: object) -> str | None:
    name = str(protocol)
    if name.endswith("6"):
        name = name[:-1]
    if name not in ("tcp", "udp"):
        return None
    try:
        return socket.getservbyport(int(str(port)), name)
    except (OSError, ValueError, TypeError):
        return None


def _interface_map() -> dict[str, dict[str, object]]:
    """Enumerate interfaces with IPv4 addresses, keyed by name."""
    interfaces: dict[str, dict[str, object]] = {}
    try:
        names = socket.if_nameindex()
    except (AttributeError, OSError) as exc:
        logger.warning("interface enumeration unavailable: %s", exc)
        names = []
    for index, name in sorted(names, key=lambda item: item[0]):
        flags = _interface_flags(name)
        entry: dict[str, object] = {
            "index": index,
            "name": name,
            "up": bool(flags & 0x1) if flags is not None else None,
            "loopback": bool(flags & 0x8) if flags is not None else None,
            "flags": describe_flags(flags),
            "addresses": [],
        }
        ipv4 = _ifreq_address(name, _SIOCGIFADDR)
        if ipv4 and ipv4 != "0.0.0.0":
            netmask = _ifreq_address(name, _SIOCGIFNETMASK)
            addresses = entry["addresses"]
            assert isinstance(addresses, list)
            addresses.append(
                {
                    "family": "inet",
                    "address": ipv4,
                    "netmask": netmask,
                    "prefixlen": _prefixlen_from_mask(netmask),
                    "class": classify_address(ipv4),
                }
            )
        interfaces[name] = entry
    return interfaces


def collect_interfaces(proc_root: Path = PROC_ROOT) -> list[dict[str, object]]:
    """Collect interfaces with their assigned addresses, including IPv6."""
    interfaces = _interface_map()
    text = _read_text(proc_root / "net" / "if_inet6")
    if text:
        for record in parse_if_inet6(text):
            name = str(record.pop("name"))
            entry = interfaces.get(name)
            if entry is None:
                entry = {
                    "index": record.get("index"),
                    "name": name,
                    "up": None,
                    "loopback": None,
                    "flags": [],
                    "addresses": [],
                }
                interfaces[name] = entry
            addresses = entry["addresses"]
            assert isinstance(addresses, list)
            addresses.append({"family": "inet6", **record})
    return [interfaces[name] for name in sorted(interfaces)]


def collect_routes(proc_root: Path = PROC_ROOT) -> list[dict[str, object]]:
    """Collect IPv4 and IPv6 routes from /proc."""
    routes: list[dict[str, object]] = []
    v4 = _read_text(proc_root / "net" / "route")
    if v4:
        routes.extend(parse_ipv4_route(v4))
    v6 = _read_text(proc_root / "net" / "ipv6_route")
    if v6:
        routes.extend(parse_ipv6_route(v6))
    return routes


def collect_listeners(timeout: float = SUBPROCESS_TIMEOUT_SECONDS) -> dict[str, object]:
    """Collect listening sockets and decorate them with scope information."""
    raw = linux_listening.collect(timeout=timeout)
    if not raw.get("ok"):
        return {"ok": False, "error": raw.get("error"), "sockets": []}
    sockets = raw["sockets"]
    assert isinstance(sockets, list)
    for socket_entry in sockets:
        local = socket_entry["local"]
        address = str(local["address"])
        socket_entry["address_class"] = classify_address(address)
        socket_entry["exposure"] = exposure_of(address)
        socket_entry["service"] = _service_name(local["port"], socket_entry["protocol"])
    return {"ok": True, "error": None, "sockets": sockets}


def run_systemctl(
    binary: str, timeout: float = SUBPROCESS_TIMEOUT_SECONDS
) -> subprocess.CompletedProcess[str]:
    """Run systemctl with a fixed argument list and return its completed result."""
    return subprocess.run(
        [
            binary,
            "list-units",
            "--type=service",
            "--state=running",
            "--no-legend",
            "--no-pager",
            "--plain",
        ],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def parse_systemctl_units(text: str) -> list[dict[str, object]]:
    """Parse `systemctl list-units` rows into service records."""
    services: list[dict[str, object]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("UNIT"):
            continue
        fields = stripped.split(None, 4)
        if len(fields) < 4:
            continue
        services.append(
            {
                "unit": fields[0],
                "load": fields[1],
                "active": fields[2],
                "sub": fields[3],
                "description": fields[4] if len(fields) > 4 else None,
            }
        )
    services.sort(key=lambda service: service["unit"])
    return services


def collect_services(
    *, include_services: bool = True, timeout: float = SUBPROCESS_TIMEOUT_SECONDS
) -> dict[str, object]:
    """Best-effort enumeration of running service units.

    Returns ok:false with an explicit reason when systemd is not present, so a
    missing service list is never mistaken for a successful, empty one.
    """
    if not include_services:
        return {"ok": False, "error": "service enumeration disabled", "services": []}
    binary = shutil.which("systemctl")
    if binary is None:
        return {
            "ok": False,
            "error": "systemctl not found on PATH; service list unavailable",
            "services": [],
        }
    try:
        completed = run_systemctl(binary, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "error": f"systemctl did not respond within {timeout:g}s",
            "services": [],
        }
    except OSError as exc:
        return {"ok": False, "error": f"systemctl failed: {exc}", "services": []}
    if completed.returncode != 0:
        detail = completed.stderr.strip() or f"exit code {completed.returncode}"
        return {"ok": False, "error": f"systemctl failed: {detail}", "services": []}
    return {"ok": True, "error": None, "services": parse_systemctl_units(completed.stdout)}


def _service_process_name(unit: object) -> str | None:
    """Derive the likely process name of a systemd service unit."""
    name = str(unit or "")
    if not name:
        return None
    name = name.split("@", 1)[0]
    if name.endswith(".service"):
        name = name[: -len(".service")]
    return name or None


def correlate_service_endpoints(
    services: list[dict[str, object]], sockets: list[dict[str, object]]
) -> None:
    """Attach matching listener endpoints to each service, in place.

    Best-effort only: a service is linked to a socket when the service's
    derived process name matches the process that owns the listener. When
    process attribution is unavailable (for example without privileges) no
    endpoints are attached; absence of endpoints is a limitation, never proof
    that the service is not listening.
    """
    endpoints_by_process: dict[str, set[str]] = {}
    for socket_entry in sockets:
        process = socket_entry.get("process")
        local = socket_entry.get("local")
        if not isinstance(process, dict) or not isinstance(local, dict):
            continue
        name = str(process.get("name") or "")
        if not name:
            continue
        endpoints_by_process.setdefault(name, set()).add(
            f"{socket_entry.get('protocol')}://{local.get('address')}:{local.get('port')}"
        )
    for service in services:
        name = _service_process_name(service.get("unit"))
        service["endpoints"] = sorted(endpoints_by_process.get(name or "", set()))


def _is_root() -> bool:
    try:
        return os.geteuid() == 0
    except AttributeError:  # pragma: no cover - non-Windows only
        return False


def collect(
    *,
    proc_root: Path = PROC_ROOT,
    include_services: bool = True,
    timeout: float = SUBPROCESS_TIMEOUT_SECONDS,
) -> dict[str, object]:
    """Collect the local attack-surface inventory.

    Returns ok:false, with an explicit reason, on unsupported platforms; no
    partial inventory is presented as a complete one. Missing permissions
    degrade individual fields to null and are recorded under ``permissions``.
    """
    system = platform.system() or None
    supported = system in SUPPORTED_SYSTEMS
    warnings: list[str] = []
    root = _is_root()
    payload: dict[str, object] = {
        "ok": False,
        "command": "surface scan",
        "supported": supported,
        "hostname": socket.gethostname() or platform.node() or None,
        "platform": {
            "system": system,
            "release": platform.release() or None,
            "machine": platform.machine() or None,
        },
        "interfaces": [],
        "routes": [],
        "listeners": {"ok": False, "error": None, "sockets": []},
        "services": {"ok": False, "error": None, "services": []},
        "permissions": {"root": root, "process_attribution": root},
        "warnings": warnings,
        "limits": {"timeout": timeout, "include_services": include_services},
        "note": (
            "Inventory of locally observable facts only. No network probes are "
            "sent, no remote hosts are scanned, and the system is never "
            "modified. Absence of a listener does not prove a service is absent "
            "when permissions prevent collection."
        ),
    }

    if not supported:
        error = (
            f"unsupported platform {system!r}; the local attack-surface "
            "inventory currently supports Linux only"
        )
        payload["error"] = error
        warnings.append(error)
        return payload

    if not root:
        warnings.append(
            "not running as root; process attribution for sockets owned by "
            "other users may be unavailable"
        )
    if fcntl is None:
        warnings.append("fcntl unavailable; interface address details are limited")

    payload["interfaces"] = collect_interfaces(proc_root)
    payload["routes"] = collect_routes(proc_root)
    payload["listeners"] = collect_listeners(timeout)
    if not payload["listeners"]["ok"]:
        warnings.append(str(payload["listeners"]["error"]))
    payload["services"] = collect_services(
        include_services=include_services, timeout=timeout
    )
    if not payload["services"]["ok"]:
        warnings.append(str(payload["services"]["error"]))
    if payload["services"]["ok"]:
        sockets = payload["listeners"]["sockets"]
        correlate_service_endpoints(payload["services"]["services"], sockets)
    payload["ok"] = True
    return payload
