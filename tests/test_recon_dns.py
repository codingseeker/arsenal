"""Tests for bounded DNS resolution."""

from __future__ import annotations

import socket
import time
import unittest
from unittest import mock

from arsenal.recon import resolve as recon_resolve
from arsenal.recon.resolve import (
    STATUS_ERROR,
    STATUS_INVALID,
    STATUS_NO_RECORDS,
    STATUS_OUT_OF_SCOPE,
    STATUS_RESOLVED,
    STATUS_TIMEOUT,
    _classify_family,
    collect,
    resolve_hostname,
)
from arsenal.recon.scope import parse_scope_text


@mock.patch("arsenal.recon.resolve._lookup")
class ResolveHostnameTests(unittest.TestCase):
    def test_resolved(self, lookup: mock.Mock) -> None:
        lookup.return_value = ["192.0.2.10"]
        result = resolve_hostname("example.com", 5.0)
        self.assertEqual(result["status"], STATUS_RESOLVED)
        self.assertEqual(result["addresses"], ["192.0.2.10"])
        self.assertEqual(result["family"], "ipv4")
        self.assertIsNone(result["detail"])
        lookup.assert_called_once_with("example.com")

    def test_mixed_addresses_report_mixed_family(self, lookup: mock.Mock) -> None:
        lookup.return_value = ["192.0.2.10", "2001:db8::5"]
        result = resolve_hostname("example.com", 5.0)
        self.assertEqual(result["status"], STATUS_RESOLVED)
        self.assertEqual(result["family"], "mixed")

    def test_empty_addresses_are_no_records(self, lookup: mock.Mock) -> None:
        lookup.return_value = []
        result = resolve_hostname("example.com", 5.0)
        self.assertEqual(result["status"], STATUS_NO_RECORDS)

    def test_noname_error_is_no_records(self, lookup: mock.Mock) -> None:
        lookup.side_effect = socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        result = resolve_hostname("example.com", 5.0)
        self.assertEqual(result["status"], STATUS_NO_RECORDS)

    def test_other_resolver_error_is_error(self, lookup: mock.Mock) -> None:
        lookup.side_effect = socket.gaierror(socket.EAI_AGAIN, "Temporary failure")
        result = resolve_hostname("example.com", 5.0)
        self.assertEqual(result["status"], STATUS_ERROR)
        self.assertIsNotNone(result["detail"])

    def test_oserror_is_error(self, lookup: mock.Mock) -> None:
        lookup.side_effect = OSError("network down")
        result = resolve_hostname("example.com", 5.0)
        self.assertEqual(result["status"], STATUS_ERROR)
        self.assertIn("network down", result["detail"])

    def test_timeout_abandons_blocking_lookup(self, lookup: mock.Mock) -> None:
        def _slow(hostname: str) -> list[str]:
            time.sleep(5.0)
            return ["192.0.2.1"]

        lookup.side_effect = _slow
        started = time.monotonic()
        result = resolve_hostname("example.com", 0.1)
        elapsed = time.monotonic() - started
        self.assertEqual(result["status"], STATUS_TIMEOUT)
        self.assertLess(elapsed, 3.0)
        self.assertEqual(result["addresses"], [])
        self.assertIsNotNone(result["detail"])


class FamilyClassificationTests(unittest.TestCase):
    def test_ipv4(self) -> None:
        self.assertEqual(_classify_family(["192.0.2.1"]), "ipv4")

    def test_ipv6(self) -> None:
        self.assertEqual(_classify_family(["2001:db8::1"]), "ipv6")

    def test_mixed(self) -> None:
        self.assertEqual(_classify_family(["192.0.2.1", "2001:db8::1"]), "mixed")

    def test_empty(self) -> None:
        self.assertIsNone(_classify_family([]))


class CollectTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scope = parse_scope_text("example.com\n")

    @mock.patch("arsenal.recon.resolve._lookup")
    def test_collect_filters_scope_and_report_statuses(self, lookup: mock.Mock) -> None:
        def _lookup(hostname: str) -> list[str]:
            if hostname == "nope.example.com":
                return []
            return ["192.0.2.10"]

        lookup.side_effect = _lookup
        payload = collect(
            ("api.example.com", "bad_host!", "other.test", "nope.example.com"),
            5.0,
            self.scope,
        )
        by_host = {result["hostname"]: result for result in payload["results"]}
        self.assertEqual(by_host["api.example.com"]["status"], STATUS_RESOLVED)
        self.assertEqual(by_host["bad_host!"]["status"], STATUS_INVALID)
        self.assertEqual(by_host["other.test"]["status"], STATUS_OUT_OF_SCOPE)
        self.assertEqual(by_host["nope.example.com"]["status"], STATUS_NO_RECORDS)
        self.assertEqual(payload["total"], 4)
        counts = payload["counts"]
        self.assertEqual(counts[STATUS_RESOLVED], 1)
        self.assertEqual(counts[STATUS_INVALID], 1)
        self.assertEqual(counts[STATUS_OUT_OF_SCOPE], 1)
        self.assertEqual(counts[STATUS_NO_RECORDS], 1)

    @mock.patch("arsenal.recon.resolve._lookup")
    def test_collect_sorts_and_dedupes(self, lookup: mock.Mock) -> None:
        lookup.return_value = ["192.0.2.1"]
        payload = collect(
            ("z.example.com", "a.example.com", "z.example.com"),
            5.0,
            None,
        )
        hostnames = [result["hostname"] for result in payload["results"]]
        self.assertEqual(hostnames, ["a.example.com", "z.example.com"])
        self.assertEqual(lookup.call_count, 2)

    def test_status_order_is_complete(self) -> None:
        self.assertEqual(
            set(recon_resolve.STATUS_ORDER),
            {
                STATUS_RESOLVED,
                STATUS_NO_RECORDS,
                STATUS_TIMEOUT,
                STATUS_ERROR,
                STATUS_INVALID,
                STATUS_OUT_OF_SCOPE,
            },
        )


if __name__ == "__main__":
    unittest.main()