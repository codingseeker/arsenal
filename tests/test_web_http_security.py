"""Tests for `arsenal http security` response analysis."""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
import unittest
from unittest import mock

from arsenal.core.errors import EXIT_ERROR, EXIT_OK, EXIT_USAGE, InputError
from arsenal.web import http_security
from tests.support import run_cli

FULL_HEADERS = {
    "content-security-policy": (
        "default-src 'self'; script-src 'self'; object-src 'none'; "
        "frame-ancestors 'none'"
    ),
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "geolocation=()",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-embedder-policy": "require-corp",
    "cross-origin-resource-policy": "same-origin",
}


def response(
    status: int = 200,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
    cookies: list[str] | None = None,
) -> dict[str, object]:
    return {
        "status": status,
        "headers": headers or {},
        "body": body,
        "cookies": cookies or [],
        "truncated": False,
    }


def redirect(status: int, location: str) -> dict[str, object]:
    return response(status=status, headers={"location": location})


def analyze_with(responses: dict[str, dict[str, object]], url: str, **kwargs: object) -> dict:
    def fake(target: str, timeout: float, max_size: int) -> dict[str, object]:
        if target not in responses:
            raise AssertionError(f"unexpected request: {target}")
        return responses[target]

    with mock.patch.object(http_security, "_fetch_once", side_effect=fake):
        return http_security.analyze(url, **kwargs)


def finding_ids(payload: dict) -> list[str]:
    return [finding["id"] for finding in payload["findings"]]


class HeaderAnalysisTests(unittest.TestCase):
    def test_missing_security_headers_are_heuristic(self) -> None:
        payload = analyze_with({"https://example.com/": response()}, "https://example.com/")
        ids = finding_ids(payload)
        self.assertIn("missing-content-security-policy", ids)
        self.assertIn("missing-strict-transport-security", ids)
        self.assertIn("missing-x-frame-options", ids)
        findings = {finding["id"]: finding for finding in payload["findings"]}
        self.assertEqual(findings["missing-content-security-policy"]["confidence"], "heuristic")
        self.assertTrue(all(finding["remediation"] for finding in payload["findings"]))
        self.assertIn("indicator", payload["note"])

    def test_complete_security_headers_produce_no_findings(self) -> None:
        payload = analyze_with(
            {"https://example.com/": response(headers=dict(FULL_HEADERS))},
            "https://example.com/",
        )
        self.assertEqual(payload["findings"], [])
        self.assertEqual(payload["assessment"], "none")

    def test_hsts_missing_ignored_over_plain_http(self) -> None:
        payload = analyze_with(
            {"http://example.com/": response(headers={"x-frame-options": "DENY"})},
            "http://example.com/",
        )
        self.assertNotIn("missing-strict-transport-security", finding_ids(payload))

    def test_short_hsts_max_age_is_flagged(self) -> None:
        headers = dict(FULL_HEADERS)
        headers["strict-transport-security"] = "max-age=600"
        payload = analyze_with(
            {"https://example.com/": response(headers=headers)}, "https://example.com/"
        )
        self.assertIn("hsts-short-max-age", finding_ids(payload))

    def test_deprecated_xss_header_is_flagged(self) -> None:
        headers = dict(FULL_HEADERS)
        headers["x-xss-protection"] = "1; mode=block"
        payload = analyze_with(
            {"https://example.com/": response(headers=headers)}, "https://example.com/"
        )
        self.assertIn("deprecated-x-xss-protection", finding_ids(payload))

    def test_invalid_content_type_options_is_flagged(self) -> None:
        headers = dict(FULL_HEADERS)
        headers["x-content-type-options"] = "sniff"
        payload = analyze_with(
            {"https://example.com/": response(headers=headers)}, "https://example.com/"
        )
        self.assertIn("weak-x-content-type-options", finding_ids(payload))


class CspAnalysisTests(unittest.TestCase):
    def test_unsafe_inline_is_definite(self) -> None:
        headers = dict(FULL_HEADERS)
        headers["content-security-policy"] = "default-src 'self'; script-src 'unsafe-inline'"
        payload = analyze_with(
            {"https://example.com/": response(headers=headers)}, "https://example.com/"
        )
        findings = {finding["id"]: finding for finding in payload["findings"]}
        self.assertEqual(findings["csp-unsafe-inline"]["confidence"], "definite")
        self.assertEqual(findings["csp-unsafe-inline"]["severity"], "high")

    def test_wildcard_and_insecure_sources(self) -> None:
        headers = dict(FULL_HEADERS)
        headers["content-security-policy"] = (
            "script-src * http: data:; object-src 'none'"
        )
        payload = analyze_with(
            {"https://example.com/": response(headers=headers)}, "https://example.com/"
        )
        ids = finding_ids(payload)
        self.assertIn("csp-wildcard", ids)
        self.assertIn("csp-insecure-source", ids)
        self.assertIn("csp-data-script", ids)

    def test_report_only_policy_is_flagged(self) -> None:
        headers = dict(FULL_HEADERS)
        headers.pop("content-security-policy")
        headers["content-security-policy-report-only"] = "default-src 'self'"
        payload = analyze_with(
            {"https://example.com/": response(headers=headers)}, "https://example.com/"
        )
        self.assertIn("csp-report-only", finding_ids(payload))


class CookieAnalysisTests(unittest.TestCase):
    def test_cookie_without_attributes_is_flagged(self) -> None:
        payload = analyze_with(
            {"https://example.com/": response(cookies=["sid=abc; Path=/"])},
            "https://example.com/",
        )
        ids = finding_ids(payload)
        self.assertIn("cookie-missing-secure", ids)
        self.assertIn("cookie-missing-httponly", ids)
        self.assertIn("cookie-samesite-missing", ids)

    def test_samesite_none_without_secure_is_high(self) -> None:
        payload = analyze_with(
            {
                "https://example.com/": response(
                    cookies=["sid=abc; SameSite=None; HttpOnly"]
                )
            },
            "https://example.com/",
        )
        findings = {finding["id"]: finding for finding in payload["findings"]}
        self.assertEqual(findings["cookie-samesite-none-insecure"]["severity"], "high")
        self.assertEqual(findings["cookie-samesite-none-insecure"]["confidence"], "definite")

    def test_hardened_cookie_is_clean(self) -> None:
        payload = analyze_with(
            {
                "https://example.com/": response(
                    headers=dict(FULL_HEADERS),
                    cookies=["sid=abc; Secure; HttpOnly; SameSite=Lax"],
                )
            },
            "https://example.com/",
        )
        self.assertNotIn("cookie-missing-secure", finding_ids(payload))
        self.assertNotIn("cookie-samesite-missing", finding_ids(payload))

    def test_broad_domain_is_flagged(self) -> None:
        payload = analyze_with(
            {
                "https://example.com/": response(
                    cookies=["sid=abc; Domain=com; Secure; HttpOnly; SameSite=Lax"]
                )
            },
            "https://example.com/",
        )
        self.assertIn("cookie-broad-domain", finding_ids(payload))


class DisclosureTests(unittest.TestCase):
    def test_server_and_powered_by_are_flagged(self) -> None:
        payload = analyze_with(
            {
                "https://example.com/": response(
                    headers={"server": "nginx/1.24.0", "x-powered-by": "PHP/8.1"}
                )
            },
            "https://example.com/",
        )
        ids = finding_ids(payload)
        self.assertIn("server-version-disclosure", ids)
        self.assertIn("x-powered-by-disclosure", ids)

    def test_verbose_error_body_is_flagged(self) -> None:
        payload = analyze_with(
            {
                "https://example.com/": response(
                    status=500, body=b"Traceback (most recent call last):\n"
                )
            },
            "https://example.com/",
        )
        self.assertIn("verbose-error-response", finding_ids(payload))


class RedirectAnalysisTests(unittest.TestCase):
    def test_http_to_https_redirect_is_followed(self) -> None:
        responses = {
            "http://example.com/": redirect(301, "https://example.com/"),
            "https://example.com/": response(headers=dict(FULL_HEADERS)),
        }
        payload = analyze_with(responses, "http://example.com/")
        self.assertEqual(payload["redirect_count"], 1)
        self.assertEqual(payload["final_scheme"], "https")
        self.assertIn("http-to-https-redirect", finding_ids(payload))
        self.assertNotIn("insecure-transport", finding_ids(payload))

    def test_https_downgrade_is_high(self) -> None:
        responses = {
            "https://example.com/": redirect(301, "http://example.com/"),
            "http://example.com/": response(),
        }
        payload = analyze_with(responses, "https://example.com/")
        findings = {finding["id"]: finding for finding in payload["findings"]}
        self.assertEqual(findings["https-downgrade"]["severity"], "high")
        self.assertIn("insecure-transport", finding_ids(payload))

    def test_redirect_limit_is_enforced(self) -> None:
        responses = {"https://example.com/0": redirect(302, "https://example.com/1")}
        for index in range(1, 6):
            responses[f"https://example.com/{index}"] = redirect(
                302, f"https://example.com/{index + 1}"
            )
        payload = analyze_with(responses, "https://example.com/0", max_redirects=2)
        self.assertEqual(payload["stopped_reason"], "max-redirects")
        self.assertIn("redirect-limit-reached", finding_ids(payload))

    def test_redirect_loop_is_detected(self) -> None:
        responses = {
            "https://example.com/a": redirect(302, "https://example.com/b"),
            "https://example.com/b": redirect(302, "https://example.com/a"),
        }
        payload = analyze_with(responses, "https://example.com/a")
        self.assertEqual(payload["stopped_reason"], "redirect-loop")
        self.assertIn("redirect-loop", finding_ids(payload))

    def test_cross_host_redirect_not_followed_by_default(self) -> None:
        responses = {
            "https://example.com/": redirect(302, "https://other.test/"),
        }
        payload = analyze_with(responses, "https://example.com/")
        self.assertTrue(payload["cross_host_redirect"])
        self.assertEqual(payload["stopped_reason"], "cross-host")
        self.assertIn("cross-host-redirect", finding_ids(payload))

    def test_cross_host_redirect_followed_when_authorized(self) -> None:
        responses = {
            "https://example.com/": redirect(302, "https://other.test/"),
            "https://other.test/": response(headers=dict(FULL_HEADERS)),
        }
        payload = analyze_with(responses, "https://example.com/", follow_cross_host=True)
        self.assertEqual(payload["stopped_reason"], None)
        self.assertEqual(payload["redirect_count"], 1)

    def test_non_http_redirect_target_is_not_followed(self) -> None:
        responses = {
            "https://example.com/": redirect(302, "ftp://example.com/file"),
        }
        payload = analyze_with(responses, "https://example.com/")
        self.assertEqual(payload["stopped_reason"], "unsafe-redirect")
        self.assertIn("unsafe-redirect-target", finding_ids(payload))


class ErrorHandlingTests(unittest.TestCase):
    def test_malformed_url_raises_input_error(self) -> None:
        with self.assertRaises(InputError):
            http_security.analyze("http:///missing-host")

    def test_timeout_is_reported(self) -> None:
        def fake(target: str, timeout: float, max_size: int) -> dict[str, object]:
            return {"error": "request timed out", "kind": "timeout", "timed_out": True}

        with mock.patch.object(http_security, "_fetch_once", side_effect=fake):
            payload = http_security.analyze("https://example.com/")
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error_kind"], "timeout")
        self.assertEqual(payload["findings"], [])


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        pass

    def version_string(self) -> str:
        return "test"

    def do_GET(self) -> None:
        if self.path == "/secure":
            body = b"<html>secure</html>"
            self.send_response(200)
            for key, value in FULL_HEADERS.items():
                if key == "strict-transport-security":
                    continue
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/insecure":
            body = b"<html>insecure</html>"
            self.send_response(200)
            self.send_header("Server", "nginx/1.24.0")
            self.send_header("Set-Cookie", "sid=abc; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/redirect":
            self.send_response(301)
            self.send_header("Location", "/secure")
            self.end_headers()
            return
        self.send_response(404)
        self.end_headers()


class LocalServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def url(self, path: str) -> str:
        return f"http://localhost:{self.port}{path}"

    def test_secure_response_only_flags_plain_http(self) -> None:
        payload = http_security.analyze(self.url("/secure"), timeout=5)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["status"], 200)
        self.assertEqual(finding_ids(payload), ["insecure-transport"])

    def test_insecure_response_reports_findings(self) -> None:
        payload = http_security.analyze(self.url("/insecure"), timeout=5)
        ids = finding_ids(payload)
        self.assertIn("missing-content-security-policy", ids)
        self.assertIn("insecure-transport", ids)

    def test_cli_json_output_is_valid(self) -> None:
        code, stdout, _ = run_cli(
            ["http", "security", self.url("/insecure"), "--output", "json"]
        )
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertTrue(payload["ok"])
        self.assertIn("missing-content-security-policy", finding_ids(payload))

    def test_cli_terminal_output_lists_findings(self) -> None:
        code, stdout, _ = run_cli(["http", "security", self.url("/secure")])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("Target:", stdout)
        self.assertIn("assessment", stdout)


class CliArgumentTests(unittest.TestCase):
    def test_malformed_url_is_error(self) -> None:
        code, _, stderr = run_cli(["http", "security", "not a url"])
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("invalid URL", stderr)

    def test_invalid_timeout_is_usage_error(self) -> None:
        code, _, _ = run_cli(["http", "security", "https://example.com/", "--timeout", "0"])
        self.assertEqual(code, EXIT_USAGE)

    def test_invalid_max_redirects_is_usage_error(self) -> None:
        code, _, _ = run_cli(
            ["http", "security", "https://example.com/", "--max-redirects", "99"]
        )
        self.assertEqual(code, EXIT_USAGE)

    def test_network_failure_returns_error(self) -> None:
        def fake(target: str, timeout: float, max_size: int) -> dict[str, object]:
            return {"error": "DNS resolution failed", "kind": "dns", "timed_out": False}

        with mock.patch.object(http_security, "_fetch_once", side_effect=fake):
            code, stdout, _ = run_cli(
                ["http", "security", "https://example.com/", "--output", "json"]
            )
        self.assertEqual(code, EXIT_ERROR)
        payload = json.loads(stdout)
        self.assertFalse(payload["ok"])


if __name__ == "__main__":
    unittest.main()
