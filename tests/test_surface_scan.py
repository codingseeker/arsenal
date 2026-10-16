"""Tests for `arsenal surface scan`: collection, parsing, and risk heuristics."""

from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from arsenal.core.errors import EXIT_ERROR, EXIT_OK, EXIT_USAGE
from arsenal.surface import inventory, risks
from tests.support import run_cli

IF_INET6 = (
    "26064700000000000000000000000001 02 40 00 80 eth0\n"
    "00000000000000000000000000000001 01 80 10 80 lo\n"
    "garbage line\n"
)

IPV4_ROUTE = (
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
    "eth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
    "eth0\t0000A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
    "broken\n"
)

IPV6_ROUTE = (
    "00000000000000000000000000000000 00 "
    "00000000000000000000000000000000 00 "
    "00000000000000000000000000000000 00000064 00000000 00000000 "
    "00000001 eth0\n"
)

SYSTEMCTL = (
    "  ssh.service      loaded active running OpenBSD Secure Shell server\n"
    "  dbus.service     loaded active running D-Bus System Message Bus\n"
    "garbage\n"
)


def fake_completed(
    returncode: int = 0, stdout: str = "", stderr: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=["systemctl"], returncode=returncode, stdout=stdout, stderr=stderr
    )


def socket_entry(
    address: str,
    port: int,
    *,
    protocol: str = "tcp",
    service: str | None = None,
    process: dict[str, object] | None = None,
) -> dict[str, object]:
    """Build a listener entry shaped like `inventory.collect_listeners`."""
    return {
        "protocol": protocol,
        "local": {"address": address, "port": port},
        "address_class": inventory.classify_address(address),
        "exposure": inventory.exposure_of(address),
        "service": service,
        "process": process,
    }


def inventory_payload(**overrides: object) -> dict[str, object]:
    """Return a minimal but complete surface-scan payload for CLI tests."""
    payload: dict[str, object] = {
        "ok": True,
        "command": "surface scan",
        "supported": True,
        "hostname": "test-host",
        "platform": {"system": "Linux", "release": "6.9", "machine": "x86_64"},
        "interfaces": [],
        "routes": [],
        "listeners": {"ok": True, "error": None, "sockets": []},
        "services": {"ok": True, "error": None, "services": []},
        "permissions": {"root": False, "process_attribution": False},
        "warnings": [],
        "limits": {"timeout": 5.0, "include_services": True},
        "note": "inventory note",
    }
    payload.update(overrides)
    return payload


class ClassificationTests(unittest.TestCase):
    def test_classify_address(self) -> None:
        self.assertEqual(inventory.classify_address("127.0.0.1"), "loopback")
        self.assertEqual(inventory.classify_address("::1"), "loopback")
        self.assertEqual(inventory.classify_address("10.0.0.5"), "private")
        self.assertEqual(inventory.classify_address("192.168.1.9"), "private")
        self.assertEqual(inventory.classify_address("172.16.4.1"), "private")
        self.assertEqual(inventory.classify_address("8.8.8.8"), "public")
        self.assertEqual(inventory.classify_address("0.0.0.0"), "unspecified")
        self.assertEqual(inventory.classify_address("169.254.1.2"), "link-local")
        self.assertEqual(inventory.classify_address("224.0.0.1"), "multicast")
        self.assertEqual(inventory.classify_address("not-an-ip"), "unknown")
        self.assertEqual(inventory.classify_address("*"), "unspecified")
        self.assertEqual(inventory.classify_address("127.0.0.53%lo"), "loopback")
        self.assertEqual(inventory.classify_address("fe80::1%eth0"), "link-local")

    def test_exposure_of(self) -> None:
        self.assertEqual(inventory.exposure_of("0.0.0.0"), "any")
        self.assertEqual(inventory.exposure_of("::"), "any")
        self.assertEqual(inventory.exposure_of("*"), "any")
        self.assertEqual(inventory.exposure_of("127.0.0.1"), "loopback")
        self.assertEqual(inventory.exposure_of("127.0.0.53%lo"), "loopback")
        self.assertEqual(inventory.exposure_of("10.0.0.1"), "interface")
        self.assertEqual(inventory.exposure_of("8.8.8.8"), "interface")

    def test_describe_flags(self) -> None:
        self.assertEqual(inventory.describe_flags(None), [])
        names = inventory.describe_flags(0x1 | 0x8)
        self.assertIn("up", names)
        self.assertIn("loopback", names)


class ProcParsingTests(unittest.TestCase):
    def test_parse_if_inet6(self) -> None:
        entries = inventory.parse_if_inet6(IF_INET6)
        self.assertEqual(len(entries), 2)
        by_name = {entry["name"]: entry for entry in entries}
        self.assertEqual(by_name["eth0"]["address"], "2606:4700::1")
        self.assertEqual(by_name["eth0"]["prefixlen"], 64)
        self.assertEqual(by_name["eth0"]["class"], "public")
        self.assertEqual(by_name["lo"]["address"], "::1")
        self.assertEqual(by_name["lo"]["class"], "loopback")

    def test_parse_ipv4_route(self) -> None:
        routes = inventory.parse_ipv4_route(IPV4_ROUTE)
        self.assertEqual(len(routes), 2)
        default = routes[0]
        self.assertTrue(default["default"])
        self.assertEqual(default["gateway"], "192.168.2.1")
        self.assertEqual(default["interface"], "eth0")
        self.assertEqual(default["metric"], 100)
        network = routes[1]
        self.assertFalse(network["default"])
        self.assertEqual(network["destination"], "192.168.0.0")
        self.assertEqual(network["prefixlen"], 24)
        self.assertEqual(network["scope"], "private")

    def test_parse_ipv6_route(self) -> None:
        routes = inventory.parse_ipv6_route(IPV6_ROUTE)
        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0]["family"], "inet6")
        self.assertEqual(routes[0]["destination"], "::")
        self.assertEqual(routes[0]["prefixlen"], 0)
        self.assertTrue(routes[0]["default"])
        self.assertEqual(routes[0]["interface"], "eth0")

    def test_parse_systemctl_units(self) -> None:
        units = inventory.parse_systemctl_units(SYSTEMCTL)
        self.assertEqual(
            [unit["unit"] for unit in units], ["dbus.service", "ssh.service"]
        )
        self.assertEqual(units[0]["active"], "active")
        self.assertIn("Message Bus", units[0]["description"])


class CollectInterfaceTests(unittest.TestCase):
    def test_collect_interfaces_merges_proc(self) -> None:
        existing = {
            "lo": {
                "index": 1,
                "name": "lo",
                "up": True,
                "loopback": True,
                "flags": ["up", "loopback"],
                "addresses": [
                    {
                        "family": "inet",
                        "address": "127.0.0.1",
                        "netmask": "255.0.0.0",
                        "prefixlen": 8,
                        "class": "loopback",
                    }
                ],
            }
        }
        with mock.patch.object(inventory, "_interface_map", return_value=existing):
            with mock.patch.object(inventory, "_read_text", return_value=IF_INET6):
                interfaces = inventory.collect_interfaces()
        names = [entry["name"] for entry in interfaces]
        self.assertEqual(names, ["eth0", "lo"])
        lo = next(entry for entry in interfaces if entry["name"] == "lo")
        families = sorted(address["family"] for address in lo["addresses"])
        self.assertEqual(families, ["inet", "inet6"])

    def test_collect_routes_reads_both_files(self) -> None:
        texts = {"route": IPV4_ROUTE, "ipv6_route": IPV6_ROUTE}

        def fake_read(path: Path) -> str | None:
            return texts.get(path.name)

        with mock.patch.object(inventory, "_read_text", side_effect=fake_read):
            routes = inventory.collect_routes()
        families = {route["family"] for route in routes}
        self.assertEqual(families, {"inet", "inet6"})
        self.assertEqual(len(routes), 3)


class CollectListenerTests(unittest.TestCase):
    def test_decorates_with_scope_and_service(self) -> None:
        raw_sockets = [
            {
                "protocol": "tcp",
                "state": "LISTEN",
                "local": {"address": "0.0.0.0", "port": 22},
                "peer": {"address": "0.0.0.0", "port": None},
                "process": {"name": "sshd", "pid": 9},
            },
            {
                "protocol": "tcp",
                "state": "LISTEN",
                "local": {"address": "127.0.0.1", "port": 25},
                "peer": {"address": "0.0.0.0", "port": None},
                "process": None,
            },
        ]
        with mock.patch.object(
            inventory.linux_listening,
            "collect",
            return_value={"ok": True, "sockets": raw_sockets},
        ):
            payload = inventory.collect_listeners()
        self.assertTrue(payload["ok"])
        first, second = payload["sockets"]
        self.assertEqual(first["exposure"], "any")
        self.assertEqual(first["address_class"], "unspecified")
        self.assertEqual(second["exposure"], "loopback")
        self.assertEqual(first["service"], "ssh")

    def test_missing_ss_is_reported(self) -> None:
        with mock.patch.object(
            inventory.linux_listening,
            "collect",
            return_value={"ok": False, "error": "ss not found"},
        ):
            payload = inventory.collect_listeners()
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["sockets"], [])
        self.assertIn("ss not found", payload["error"])


class CollectServiceTests(unittest.TestCase):
    def test_disabled(self) -> None:
        payload = inventory.collect_services(include_services=False)
        self.assertFalse(payload["ok"])
        self.assertIn("disabled", payload["error"])

    def test_systemctl_absent(self) -> None:
        with mock.patch.object(inventory.shutil, "which", return_value=None):
            payload = inventory.collect_services()
        self.assertFalse(payload["ok"])
        self.assertIn("systemctl not found", payload["error"])

    def test_success(self) -> None:
        with mock.patch.object(
            inventory.shutil, "which", return_value="/bin/systemctl"
        ):
            with mock.patch.object(
                inventory,
                "run_systemctl",
                return_value=fake_completed(stdout=SYSTEMCTL),
            ):
                payload = inventory.collect_services()
        self.assertTrue(payload["ok"])
        self.assertEqual(len(payload["services"]), 2)

    def test_failure_is_reported(self) -> None:
        with mock.patch.object(
            inventory.shutil, "which", return_value="/bin/systemctl"
        ):
            with mock.patch.object(
                inventory,
                "run_systemctl",
                return_value=fake_completed(returncode=1, stderr="nope"),
            ):
                payload = inventory.collect_services()
        self.assertFalse(payload["ok"])
        self.assertIn("nope", payload["error"])

    def test_timeout_is_reported(self) -> None:
        with mock.patch.object(
            inventory.shutil, "which", return_value="/bin/systemctl"
        ):
            with mock.patch.object(
                inventory,
                "run_systemctl",
                side_effect=subprocess.TimeoutExpired("systemctl", 5),
            ):
                payload = inventory.collect_services(timeout=5)
        self.assertFalse(payload["ok"])
        self.assertIn("did not respond", payload["error"])

    def test_invoked_with_explicit_arguments(self) -> None:
        with mock.patch.object(
            inventory.subprocess, "run", return_value=fake_completed()
        ) as run:
            inventory.run_systemctl("/bin/systemctl", timeout=3)
        args, kwargs = run.call_args
        self.assertEqual(args[0][0], "/bin/systemctl")
        self.assertIn("list-units", args[0])
        self.assertFalse(kwargs.get("shell", False))

    def test_correlates_endpoints_by_process_name(self) -> None:
        services = [{"unit": "sshd.service", "active": "active", "sub": "running"}]
        sockets = [
            {
                "protocol": "tcp",
                "local": {"address": "0.0.0.0", "port": 22},
                "process": {"name": "sshd", "pid": 1},
            },
            {
                "protocol": "tcp",
                "local": {"address": "127.0.0.1", "port": 9},
                "process": {"name": "unrelated", "pid": 2},
            },
        ]
        inventory.correlate_service_endpoints(services, sockets)
        self.assertEqual(services[0]["endpoints"], ["tcp://0.0.0.0:22"])

    def test_no_endpoints_without_process_attribution(self) -> None:
        services = [{"unit": "sshd.service"}]
        sockets = [
            {
                "protocol": "tcp",
                "local": {"address": "0.0.0.0", "port": 22},
                "process": None,
            }
        ]
        inventory.correlate_service_endpoints(services, sockets)
        self.assertEqual(services[0]["endpoints"], [])


class CollectTests(unittest.TestCase):
    def test_unsupported_platform(self) -> None:
        with mock.patch.object(inventory.platform, "system", return_value="Windows"):
            payload = inventory.collect()
        self.assertFalse(payload["ok"])
        self.assertFalse(payload["supported"])
        self.assertIn("Windows", payload["error"])

    def test_supported_platform_collects_and_flags(self) -> None:
        with mock.patch.object(inventory.platform, "system", return_value="Linux"):
            with mock.patch.object(inventory, "_is_root", return_value=False):
                with mock.patch.object(inventory, "collect_interfaces", return_value=[]):
                    with mock.patch.object(inventory, "collect_routes", return_value=[]):
                        with mock.patch.object(
                            inventory,
                            "collect_listeners",
                            return_value={"ok": True, "error": None, "sockets": []},
                        ):
                            with mock.patch.object(
                                inventory,
                                "collect_services",
                                return_value={
                                    "ok": True,
                                    "error": None,
                                    "services": [],
                                },
                            ):
                                payload = inventory.collect()
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["supported"])
        self.assertFalse(payload["permissions"]["root"])
        self.assertTrue(payload["warnings"])


class RisksTests(unittest.TestCase):
    def _inventory(self, *sockets: dict[str, object]) -> dict[str, object]:
        return {"listeners": {"ok": True, "sockets": list(sockets)}}

    def test_all_interfaces_is_medium(self) -> None:
        result = risks.assess(self._inventory(socket_entry("0.0.0.0", 8080)))
        findings = {finding["id"]: finding for finding in result["findings"]}
        self.assertIn("listener-all-interfaces", findings)
        self.assertEqual(findings["listener-all-interfaces"]["severity"], "medium")
        self.assertEqual(
            findings["listener-all-interfaces"]["target"], "tcp://0.0.0.0:8080"
        )

    def test_public_address_is_high(self) -> None:
        result = risks.assess(self._inventory(socket_entry("8.8.8.8", 9000)))
        self.assertEqual(result["assessment"], "high")
        self.assertIn(
            "listener-public-address",
            {finding["id"] for finding in result["findings"]},
        )

    def test_loopback_listener_has_no_finding(self) -> None:
        result = risks.assess(self._inventory(socket_entry("127.0.0.1", 5432)))
        self.assertEqual(result["findings"], [])

    def test_remote_access_and_sensitive_services(self) -> None:
        ssh = socket_entry("0.0.0.0", 22, service="ssh")
        redis = socket_entry("10.0.0.4", 6379)
        result = risks.assess(self._inventory(ssh, redis))
        ids = {finding["id"] for finding in result["findings"]}
        self.assertIn("remote-access-exposed", ids)
        self.assertIn("sensitive-service-exposed", ids)
        self.assertIn("listener-network-address", ids)

    def test_unattributed_listener_is_low(self) -> None:
        result = risks.assess(self._inventory(socket_entry("10.0.0.4", 4000)))
        ids = {finding["id"] for finding in result["findings"]}
        self.assertIn("unattributed-listener", ids)

    def test_attributed_listener_is_not_unattributed(self) -> None:
        entry = socket_entry(
            "10.0.0.4", 4000, process={"name": "svc", "pid": 1}
        )
        result = risks.assess(self._inventory(entry))
        ids = {finding["id"] for finding in result["findings"]}
        self.assertNotIn("unattributed-listener", ids)


class SurfaceCliTests(unittest.TestCase):
    def test_scan_json_is_parseable(self) -> None:
        with mock.patch.object(
            inventory, "collect", return_value=inventory_payload()
        ):
            code, stdout, _ = run_cli(["surface", "scan", "-o", "json"])
        self.assertEqual(code, EXIT_OK)
        data = json.loads(stdout)
        self.assertEqual(data["command"], "surface scan")
        self.assertTrue(data["ok"])
        self.assertTrue(data["supported"])
        self.assertIn("risks", data)
        self.assertIn("risk_assessment", data)

    def test_scan_reports_risk_for_exposed_listener(self) -> None:
        payload = inventory_payload()
        payload["listeners"] = {
            "ok": True,
            "error": None,
            "sockets": [socket_entry("0.0.0.0", 2323)],
        }
        with mock.patch.object(inventory, "collect", return_value=payload):
            code, stdout, _ = run_cli(["surface", "scan", "-o", "json"])
        self.assertEqual(code, EXIT_OK)
        data = json.loads(stdout)
        self.assertGreaterEqual(len(data["risks"]), 1)
        self.assertEqual(data["risk_assessment"], "medium")

    def test_scan_plain_text_lists_sections(self) -> None:
        with mock.patch.object(
            inventory, "collect", return_value=inventory_payload()
        ):
            code, stdout, _ = run_cli(["surface", "scan", "-o", "plain"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("Local attack surface", stdout)
        self.assertNotIn("\x1b[", stdout)

    def test_scan_unsupported_platform_exits_error(self) -> None:
        payload = inventory_payload(ok=False, supported=False)
        payload["error"] = "unsupported platform 'Windows'"
        with mock.patch.object(inventory, "collect", return_value=payload):
            code, _, _ = run_cli(["surface", "scan"])
        self.assertEqual(code, EXIT_ERROR)

    def test_scan_rejects_nonpositive_timeout(self) -> None:
        with mock.patch.object(
            inventory, "collect", return_value=inventory_payload()
        ) as collect:
            code, _, stderr = run_cli(["surface", "scan", "--timeout", "0"])
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("timeout", stderr.lower())
        collect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
