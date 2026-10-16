"""Heuristic attack-surface risk assessment for `arsenal surface scan`.

Consumes the collection produced by :mod:`arsenal.surface.inventory` and emits
observations only. Every finding is heuristic: a listener reachable from a
network is an indicator to review, never proof of a vulnerability.
"""

from __future__ import annotations

from arsenal.surface.inventory import classify_address, exposure_of
from arsenal.web.findings import assemble, make_finding

REMOTE_ACCESS_PORTS = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    3389: "rdp",
    5900: "vnc",
    5901: "vnc",
    5902: "vnc",
    6000: "x11",
}

REMOTE_ACCESS_SERVICES = frozenset(
    {
        "ftp",
        "ftp-data",
        "ssh",
        "telnet",
        "rlogin",
        "rsh",
        "vnc",
        "x11",
        "rdp",
        "ms-wbt-server",
    }
)

SENSITIVE_PORTS = frozenset(
    {
        1433,
        1521,
        2375,
        2376,
        3306,
        5432,
        5984,
        6379,
        6443,
        9200,
        9300,
        11211,
        15672,
        27017,
    }
)

NOTE = (
    "Risk findings are heuristic indicators derived from listener exposure; "
    "they are not proof of a vulnerability. A listener bound to loopback only "
    "is reported without an exposure finding."
)


def _address_of(socket_entry: dict[str, object]) -> str:
    local = socket_entry.get("local")
    if isinstance(local, dict):
        return str(local.get("address") or "")
    return ""


def _port_of(socket_entry: dict[str, object]) -> int | None:
    local = socket_entry.get("local")
    if not isinstance(local, dict):
        return None
    try:
        return int(str(local.get("port")))
    except (TypeError, ValueError):
        return None


def _exposure(socket_entry: dict[str, object]) -> str:
    value = socket_entry.get("exposure")
    if isinstance(value, str) and value:
        return value
    return exposure_of(_address_of(socket_entry))


def _address_class(socket_entry: dict[str, object]) -> str:
    value = socket_entry.get("address_class")
    if isinstance(value, str) and value:
        return value
    return classify_address(_address_of(socket_entry))


def _service(socket_entry: dict[str, object]) -> str:
    return str(socket_entry.get("service") or "").lower()


def _exposure_findings(socket_entry: dict[str, object], target: str) -> list[dict[str, str]]:
    exposure = _exposure(socket_entry)
    if exposure == "loopback":
        return []
    if exposure == "any":
        return [
            make_finding(
                "listener-all-interfaces",
                "medium",
                "Service listening on all interfaces",
                f"{target} accepts connections on every interface.",
                "heuristic",
                "Bind the service to loopback or a specific address unless remote "
                "access is intended.",
            )
        ]
    if _address_class(socket_entry) == "public":
        return [
            make_finding(
                "listener-public-address",
                "high",
                "Listener bound to a public address",
                f"{target} is bound to a publicly routable address.",
                "heuristic",
                "Confirm the service is intended to be internet-reachable and "
                "hardened; otherwise bind it to a private address.",
            )
        ]
    return [
        make_finding(
            "listener-network-address",
            "low",
            "Listener reachable from the local network",
            f"{target} is bound to a non-loopback address.",
            "heuristic",
            "Restrict the bind address if the service is not meant to be "
            "reachable from the local network.",
        )
    ]


def _service_findings(socket_entry: dict[str, object], target: str) -> list[dict[str, str]]:
    if _exposure(socket_entry) == "loopback":
        return []
    port = _port_of(socket_entry)
    service = _service(socket_entry)
    findings: list[dict[str, str]] = []
    if service in REMOTE_ACCESS_SERVICES or (port in REMOTE_ACCESS_PORTS):
        findings.append(
            make_finding(
                "remote-access-exposed",
                "high",
                "Remote-access service exposed",
                (
                    f"{target} looks like a remote-access service reachable "
                    "beyond loopback."
                ),
                "heuristic",
                "Restrict remote access to trusted networks, require strong "
                "authentication and keys, and disable it if unused.",
            )
        )
    if port in SENSITIVE_PORTS:
        findings.append(
            make_finding(
                "sensitive-service-exposed",
                "high",
                "Data-store or broker service exposed",
                (
                    f"{target} looks like a database, cache, or broker reachable "
                    "beyond loopback."
                ),
                "heuristic",
                "Bind the service to loopback or a private management network and "
                "require authentication.",
            )
        )
    return findings


def _ownership_findings(
    socket_entry: dict[str, object], target: str
) -> list[dict[str, str]]:
    if _exposure(socket_entry) == "loopback":
        return []
    if socket_entry.get("process") is not None:
        return []
    return [
        make_finding(
            "unattributed-listener",
            "low",
            "Listener without an attributable process",
            (
                f"{target} could not be attributed to a process (permissions or "
                "missing tooling)."
            ),
            "heuristic",
            "Identify the owning process with elevated privileges and confirm the "
            "listener is expected.",
        )
    ]


def assess(inventory: dict[str, object]) -> dict[str, object]:
    """Assess a collected inventory payload and return heuristic findings."""
    listeners = inventory.get("listeners")
    sockets: list[dict[str, object]] = []
    if isinstance(listeners, dict):
        raw = listeners.get("sockets")
        if isinstance(raw, list):
            sockets = raw

    findings: list[dict[str, str]] = []
    for socket_entry in sockets:
        address = _address_of(socket_entry)
        port = _port_of(socket_entry)
        protocol = str(socket_entry.get("protocol") or "socket")
        target = f"{protocol}://{address}:{port}"
        socket_findings = [
            *_exposure_findings(socket_entry, target),
            *_service_findings(socket_entry, target),
            *_ownership_findings(socket_entry, target),
        ]
        for finding in socket_findings:
            finding["target"] = target
        findings.extend(socket_findings)

    ordered, counts, assessment = assemble(findings)
    return {
        "findings": ordered,
        "counts": counts,
        "assessment": assessment,
        "note": NOTE,
    }
