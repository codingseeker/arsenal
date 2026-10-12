"""Offline tests for bounded HTTP probing (`arsenal recon http`).

Every network operation is mocked at the `_request` boundary; no test opens a
real socket.
"""

from __future__ import annotations

import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

from arsenal.recon.http import (
    DEFAULT_LIMIT,
    DEFAULT_TIMEOUT,
    STATUS_ERROR,
    STATUS_INVALID,
    STATUS_OK,
    STATUS_OUT_OF_SCOPE,
    STATUS_SKIPPED,
    STATUS_TIMEOUT,
    _bounded_request,
    _NoRedirectHandler,
    _request,
    collect,
    probe_url,
)
from arsenal.recon.scope import parse_scope_text


class _FakeResponse:
    def __init__(self, status: int, headers: dict[str, str]) -> None:
        self.status = status
        self.headers = headers

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *exc: object) -> bool:
        return False

    def close(self) -> None:
        pass


def _ok_headers() -> dict[str, str]:
    return {
        "Server": "nginx/1.24",
        "Content-Type": "text/html; charset=utf-8",
        "X-Secret-Header": "must-not-appear",
        "Set-Cookie": "session=abc",
    }


class RequestBoundaryTests(unittest.TestCase):
    def _captured_request(self) -> tuple[mock.Mock, mock.Mock]:
        opener = mock.Mock()
        opener.open.return_value = _FakeResponse(200, _ok_headers())
        return opener

    def test_request_sends_get_with_fixed_headers_only(self) -> None:
        opener = self._captured_request()
        with mock.patch("urllib.request.build_opener", return_value=opener):
            record = _request("https://example.com/", DEFAULT_TIMEOUT)
        self.assertEqual(record["status"], 200)
        args, kwargs = opener.open.call_args
        request = args[0]
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(
            set(request.headers), {"User-agent", "Accept"}
        )
        self.assertIn("arsenal/", request.headers["User-agent"])
        self.assertNotIn("Authorization", request.headers)
        self.assertNotIn("Cookie", request.headers)

    def test_request_never_embeds_credentials(self) -> None:
        opener = self._captured_request()
        with mock.patch("urllib.request.build_opener", return_value=opener):
            _request("https://example.com/", DEFAULT_TIMEOUT)
        request = opener.open.call_args[0][0]
        self.assertEqual(request.full_url, "https://example.com/")
        self.assertNotIn("@", request.full_url)

    def test_http_error_responses_are_status_records(self) -> None:
        opener = mock.Mock()
        opener.open.side_effect = urllib.error.HTTPError(
            "https://example.com/", 404, "Not Found", {"Server": "nginx"}, None
        )
        with mock.patch("urllib.request.build_opener", return_value=opener):
            record = _request("https://example.com/", DEFAULT_TIMEOUT)
        self.assertEqual(record["status"], 404)
        self.assertEqual(record["headers"]["Server"], "nginx")

    def test_redirect_raises_through_no_redirect_handler(self) -> None:
        handler = _NoRedirectHandler()
        request = mock.Mock(full_url="https://example.com/")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            handler.redirect_request(request, None, 301, "Moved", {}, "https://other/")
        self.assertEqual(ctx.exception.code, 301)

    def test_urlerror_timeout_is_classified(self) -> None:
        opener = mock.Mock()
        opener.open.side_effect = urllib.error.URLError(TimeoutError("slow"))
        with mock.patch("urllib.request.build_opener", return_value=opener):
            record = _request("https://example.com/", DEFAULT_TIMEOUT)
        self.assertTrue(record["timed_out"])
        self.assertIn("timed out", record["error"])

    def test_dns_failure_is_transport_error(self) -> None:
        import socket

        opener = mock.Mock()
        opener.open.side_effect = urllib.error.URLError(socket.gaierror("no dns"))
        with mock.patch("urllib.request.build_opener", return_value=opener):
            record = _request("https://example.com/", DEFAULT_TIMEOUT)
        self.assertFalse(record["timed_out"])
        self.assertIn("DNS resolution failed", record["error"])

    def test_generic_failure_is_transport_error(self) -> None:
        opener = mock.Mock()
        opener.open.side_effect = urllib.error.URLError(OSError("refused"))
        with mock.patch("urllib.request.build_opener", return_value=opener):
            record = _request("https://example.com/", DEFAULT_TIMEOUT)
        self.assertFalse(record["timed_out"])
        self.assertIn("connection failed", record["error"])


class BoundedRequestTests(unittest.TestCase):
    def test_returns_result_when_request_completes(self) -> None:
        with mock.patch(
            "arsenal.recon.http._request",
            return_value={"status": 200, "headers": {}},
        ):
            record = _bounded_request("https://example.com/", 5.0)
        self.assertEqual(record["status"], 200)

    def test_reports_timeout_when_request_exceeds_bound(self) -> None:
        def _slow(url: str, timeout: float) -> dict[str, object]:
            import time

            time.sleep(0.6)
            return {"status": 200, "headers": {}}

        with mock.patch("arsenal.recon.http._request", side_effect=_slow):
            record = _bounded_request("https://example.com/", 0.1)
        self.assertTrue(record["timed_out"])
        self.assertIn("exceeded timeout", record["error"])


class ProbeUrlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scope = parse_scope_text("example.com")

    def _probe(self, url: str, request_result: dict[str, object]) -> dict[str, object]:
        with mock.patch(
            "arsenal.recon.http._request", return_value=request_result
        ):
            return probe_url(url, "example.com", self.scope, DEFAULT_TIMEOUT)

    def test_ok_record_selects_and_sorts_headers(self) -> None:
        record = self._probe(
            "https://example.com/", {"status": 200, "headers": _ok_headers()}
        )
        self.assertEqual(record["status"], STATUS_OK)
        self.assertEqual(record["http_status"], 200)
        self.assertIsInstance(record["duration"], float)
        self.assertEqual(
            record["headers"],
            {
                "content-type": "text/html; charset=utf-8",
                "server": "nginx/1.24",
            },
        )
        self.assertIsNone(record["redirect_to"])

    def test_timeout_is_reported_not_raised(self) -> None:
        record = self._probe(
            "https://example.com/",
            {"timed_out": True, "error": "request timed out"},
        )
        self.assertEqual(record["status"], STATUS_TIMEOUT)
        self.assertIsNone(record["http_status"])
        self.assertIn("timed out", record["error"])

    def test_transport_error_is_reported(self) -> None:
        record = self._probe(
            "https://example.com/",
            {"timed_out": False, "error": "connection refused"},
        )
        self.assertEqual(record["status"], STATUS_ERROR)
        self.assertIn("refused", record["error"])

    def test_redirect_in_scope_is_flagged(self) -> None:
        record = self._probe(
            "https://example.com/",
            {
                "status": 301,
                "headers": {"Location": "https://sub.example.com/login"},
            },
        )
        self.assertEqual(record["status"], STATUS_OK)
        self.assertEqual(record["http_status"], 301)
        self.assertEqual(record["redirect_to"], "https://sub.example.com/login")
        self.assertTrue(record["redirect_in_scope"])

    def test_redirect_out_of_scope_is_flagged(self) -> None:
        record = self._probe(
            "https://example.com/",
            {"status": 302, "headers": {"Location": "https://evil.test/"}},
        )
        self.assertEqual(record["redirect_to"], "https://evil.test/")
        self.assertFalse(record["redirect_in_scope"])

    def test_relative_redirect_resolves_against_url(self) -> None:
        record = self._probe(
            "https://example.com/app",
            {"status": 307, "headers": {"Location": "/root"}},
        )
        self.assertEqual(record["redirect_to"], "https://example.com/root")
        self.assertTrue(record["redirect_in_scope"])


class CollectTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scope = parse_scope_text("example.com")

    def test_out_of_scope_is_rejected_before_any_request(self) -> None:
        request = mock.Mock(return_value={"status": 200, "headers": {}})
        with mock.patch("arsenal.recon.http._request", request):
            payload = collect(["evil.test"], self.scope, delay=0)
        request.assert_not_called()
        record = payload["results"][0]
        self.assertEqual(record["status"], STATUS_OUT_OF_SCOPE)
        self.assertEqual(record["hostname"], "evil.test")
        self.assertIn("outside the authorized scope", record["error"])
        self.assertEqual(payload["counts"][STATUS_OUT_OF_SCOPE], 1)

    def test_out_of_scope_url_is_rejected_before_any_request(self) -> None:
        request = mock.Mock(return_value={"status": 200, "headers": {}})
        with mock.patch("arsenal.recon.http._request", request):
            payload = collect(["https://evil.test/x"], self.scope, delay=0)
        request.assert_not_called()
        self.assertEqual(payload["results"][0]["status"], STATUS_OUT_OF_SCOPE)

    def test_invalid_input_is_reported_without_request(self) -> None:
        request = mock.Mock(return_value={"status": 200, "headers": {}})
        with mock.patch("arsenal.recon.http._request", request):
            payload = collect(["bad_host!"], self.scope, delay=0)
        request.assert_not_called()
        self.assertEqual(payload["results"][0]["status"], STATUS_INVALID)
        self.assertIn("bad_host!", payload["results"][0]["error"])

    def test_in_scope_targets_are_probed(self) -> None:
        with mock.patch(
            "arsenal.recon.http._request",
            return_value={"status": 200, "headers": {}},
        ):
            payload = collect(["example.com"], self.scope, delay=0)
        record = payload["results"][0]
        self.assertEqual(record["status"], STATUS_OK)
        self.assertEqual(record["url"], "https://example.com/")
        self.assertEqual(record["http_status"], 200)
        self.assertEqual(record["input"], "example.com")
        self.assertEqual(payload["counts"][STATUS_OK], 1)

    def test_bare_host_expands_to_each_scheme(self) -> None:
        with mock.patch(
            "arsenal.recon.http._request",
            return_value={"status": 200, "headers": {}},
        ):
            payload = collect(
                ["example.com"], self.scope, schemes=("http", "https"), delay=0
            )
        urls = [str(result["url"]) for result in payload["results"]]
        self.assertEqual(urls, ["http://example.com/", "https://example.com/"])
        self.assertEqual(payload["schemes"], ["http", "https"])

    def test_duplicate_urls_are_skipped(self) -> None:
        with mock.patch(
            "arsenal.recon.http._request",
            return_value={"status": 200, "headers": {}},
        ):
            payload = collect(
                ["https://example.com/", "https://example.com/"], self.scope, delay=0
            )
        self.assertEqual(payload["counts"][STATUS_OK], 1)
        self.assertEqual(payload["counts"][STATUS_SKIPPED], 1)
        self.assertIn("duplicate target", payload["results"][1]["error"])

    def test_request_limit_stops_probing(self) -> None:
        with mock.patch(
            "arsenal.recon.http._request",
            return_value={"status": 200, "headers": {}},
        ):
            payload = collect(
                ["a.example.com", "b.example.com", "c.example.com"],
                self.scope,
                limit=2,
                delay=0,
            )
        self.assertEqual(payload["counts"][STATUS_OK], 2)
        self.assertEqual(payload["counts"][STATUS_SKIPPED], 1)
        self.assertIn("request limit reached", payload["results"][2]["error"])
        self.assertEqual(payload["limit"], 2)

    def test_delay_sleeps_between_requests_only(self) -> None:
        with (
            mock.patch(
                "arsenal.recon.http._request",
                return_value={"status": 200, "headers": {}},
            ),
            mock.patch("arsenal.recon.http.time.sleep") as sleep,
        ):
            collect(
                ["a.example.com", "b.example.com", "c.example.com"],
                self.scope,
                delay=0.5,
            )
        self.assertEqual(sleep.call_count, 2)
        sleep.assert_called_with(0.5)

    def test_payload_carries_run_configuration(self) -> None:
        with mock.patch(
            "arsenal.recon.http._request",
            return_value={"status": 200, "headers": {}},
        ):
            payload = collect(["example.com"], self.scope, delay=0)
        self.assertEqual(payload["timeout"], DEFAULT_TIMEOUT)
        self.assertEqual(payload["limit"], DEFAULT_LIMIT)
        self.assertEqual(payload["schemes"], ["https"])
        self.assertEqual(payload["total"], 1)
        self.assertIn("not proof of a vulnerability", payload["note"])


if __name__ == "__main__":
    unittest.main()
