"""Tests for `arsenal recon` command wiring."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from arsenal import cli
from arsenal.core.errors import EXIT_ERROR, EXIT_OK, EXIT_USAGE
from tests.support import run_cli, run_cli_stdin


def write_files() -> tuple[Path, Path]:
    tmp = tempfile.mkdtemp()
    scope = Path(tmp) / "scope.txt"
    scope.write_text("example.com\n", encoding="utf-8")
    hosts = Path(tmp) / "hosts.txt"
    hosts.write_text(
        "api.example.com\nbad_host!\nother.test\n",
        encoding="utf-8",
    )
    return scope, hosts


class ReconHelpTests(unittest.TestCase):
    def test_recon_help_lists_subcommands(self) -> None:
        code, stdout, _ = run_cli(["recon", "--help"])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("scope", stdout)
        self.assertIn("normalize", stdout)
        self.assertIn("dns", stdout)

    def test_recon_without_subcommand_is_usage_error(self) -> None:
        code, _, _ = run_cli(["recon"])
        self.assertEqual(code, EXIT_USAGE)


class NormalizeCliTests(unittest.TestCase):
    def test_normalize_reads_file(self) -> None:
        _, hosts = write_files()
        code, stdout, stderr = run_cli(
            ["recon", "normalize", "--input", str(hosts)]
        )
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(
            stdout.splitlines(), ["api.example.com", "other.test"]
        )
        self.assertIn("bad_host!", stderr)

    def test_normalize_json_carries_invalid(self) -> None:
        _, hosts = write_files()
        code, stdout, _ = run_cli(
            ["recon", "normalize", "--input", str(hosts), "-f", "json"]
        )
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertEqual(payload["count"], 2)
        self.assertEqual(payload["invalid_count"], 1)
        self.assertEqual(payload["invalid"][0]["input"], "bad_host!")

    def test_normalize_reads_stdin(self) -> None:
        code, stdout, _ = run_cli_stdin(
            ["recon", "normalize"],
            "B.Example.com\nA.Example.com\n",
        )
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(
            stdout.splitlines(), ["a.example.com", "b.example.com"]
        )

    def test_normalize_missing_input_file_is_error(self) -> None:
        code, _, stderr = run_cli(
            ["recon", "normalize", "--input", "/does/not/exist.txt"]
        )
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("error:", stderr)


class ScopeCliTests(unittest.TestCase):
    def test_scope_text_groups(self) -> None:
        scope, hosts = write_files()
        code, stdout, stderr = run_cli(
            ["recon", "scope", "--scope", str(scope), "--input", str(hosts)]
        )
        self.assertEqual(code, EXIT_OK)
        self.assertIn("In scope (1):", stdout)
        self.assertIn("api.example.com", stdout)
        self.assertIn("Out of scope (1):", stdout)
        self.assertIn("other.test", stdout)
        self.assertIn("bad_host!", stderr)

    def test_scope_json_schema(self) -> None:
        scope, hosts = write_files()
        code, stdout, _ = run_cli(
            [
                "recon", "scope",
                "--scope", str(scope),
                "--input", str(hosts),
                "-f", "json",
            ]
        )
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertEqual(payload["scope"], ["example.com"])
        self.assertEqual(payload["in_scope"], ["api.example.com"])
        self.assertEqual(payload["out_of_scope"], ["other.test"])
        self.assertEqual(payload["in_scope_count"], 1)
        self.assertEqual(payload["out_of_scope_count"], 1)
        self.assertEqual(payload["invalid_count"], 1)

    def test_scope_accepts_stdin_input(self) -> None:
        scope, _ = write_files()
        code, stdout, _ = run_cli_stdin(
            ["recon", "scope", "--scope", str(scope)],
            "sub.example.com\n",
        )
        self.assertEqual(code, EXIT_OK)
        self.assertIn("sub.example.com", stdout)

    def test_scope_invalid_entry_is_fatal(self) -> None:
        tmp = tempfile.mkdtemp()
        scope = Path(tmp) / "scope.txt"
        scope.write_text("example.com\nbad_host!\n", encoding="utf-8")
        hosts = Path(tmp) / "hosts.txt"
        hosts.write_text("api.example.com\n", encoding="utf-8")
        code, _, stderr = run_cli(
            ["recon", "scope", "--scope", str(scope), "--input", str(hosts)]
        )
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("scope.txt:2", stderr)

    def test_scope_missing_scope_file_is_error(self) -> None:
        code, _, stderr = run_cli(
            ["recon", "scope", "--scope", "/does/not/exist.txt"]
        )
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("error:", stderr)


class DnsCliTests(unittest.TestCase):
    @mock.patch(
        "arsenal.recon.resolve._lookup",
        return_value=["192.0.2.10"],
    )
    def test_dns_text_and_exit_code(self, _lookup: mock.Mock) -> None:
        scope, _ = write_files()
        code, stdout, _ = run_cli(
            [
                "recon", "dns",
                "--scope", str(scope),
                "example.com",
                "sub.example.com",
                "other.test",
            ]
        )
        self.assertEqual(code, EXIT_OK)
        self.assertIn("resolved", stdout)
        self.assertIn("out_of_scope", stdout)
        self.assertIn("192.0.2.10", stdout)
        self.assertIn("total: 3", stdout)

    @mock.patch(
        "arsenal.recon.resolve._lookup",
        return_value=["192.0.2.10"],
    )
    def test_dns_json_schema(self, _lookup: mock.Mock) -> None:
        scope, _ = write_files()
        code, stdout, _ = run_cli(
            [
                "recon", "dns",
                "--scope", str(scope),
                "example.com",
                "-f", "json",
            ]
        )
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertEqual(payload["scope"], ["example.com"])
        self.assertIn("timeout", payload)
        result = payload["results"][0]
        self.assertEqual(result["status"], "resolved")
        self.assertEqual(result["addresses"], ["192.0.2.10"])
        self.assertEqual(payload["counts"]["resolved"], 1)

    def test_dns_timeout_reported(self) -> None:
        def _slow(hostname: str) -> list[str]:
            time.sleep(5.0)
            return ["192.0.2.1"]

        scope, _ = write_files()
        with mock.patch(
            "arsenal.recon.resolve._lookup", side_effect=_slow
        ):
            code, stdout, _ = run_cli(
                [
                    "recon", "dns",
                    "--scope", str(scope),
                    "--timeout", "0.1",
                    "example.com",
                    "-f", "json",
                ]
            )
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertEqual(payload["results"][0]["status"], "timeout")
        self.assertEqual(payload["counts"]["timeout"], 1)

    def test_dns_rejects_arguments_with_input_file(self) -> None:
        scope, hosts = write_files()
        code, _, stderr = run_cli(
            [
                "recon", "dns",
                "--scope", str(scope),
                "--input", str(hosts),
                "example.com",
            ]
        )
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("not both", stderr)

    def test_dns_rejects_bad_timeout(self) -> None:
        scope, _ = write_files()
        code, _, stderr = run_cli(
            ["recon", "dns", "--scope", str(scope), "--timeout", "0", "example.com"]
        )
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("timeout", stderr)

    @mock.patch("arsenal.recon.resolve._lookup")
    def test_dns_reads_stdin(self, lookup: mock.Mock) -> None:
        lookup.return_value = ["192.0.2.10"]
        scope, _ = write_files()
        code, stdout, _ = run_cli_stdin(
            ["recon", "dns", "--scope", str(scope)],
            "example.com\n",
        )
        self.assertEqual(code, EXIT_OK)
        self.assertIn("resolved", stdout)


class HttpCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scope, _ = write_files()

    def _payload(self, stdout: str) -> dict:
        return json.loads(stdout)

    @mock.patch(
        "arsenal.recon.http._request",
        return_value={"status": 200, "headers": {"Server": "nginx"}},
    )
    def test_http_json_schema(self, _request: mock.Mock) -> None:
        code, stdout, _ = run_cli(
            [
                "recon", "http",
                "--scope", str(self.scope),
                "-f", "json",
                "example.com",
                "https://sub.example.com/app",
            ]
        )
        self.assertEqual(code, EXIT_OK)
        payload = self._payload(stdout)
        self.assertEqual(payload["scope"], ["example.com"])
        self.assertEqual(payload["schemes"], ["https"])
        self.assertEqual(payload["counts"]["ok"], 2)
        self.assertEqual(payload["total"], 2)
        first, second = payload["results"]
        self.assertEqual(first["url"], "https://example.com/")
        self.assertEqual(first["status"], "ok")
        self.assertEqual(first["http_status"], 200)
        self.assertEqual(first["headers"], {"server": "nginx"})
        self.assertEqual(second["url"], "https://sub.example.com/app")
        self.assertIsInstance(first["duration"], float)

    @mock.patch(
        "arsenal.recon.http._request",
        return_value={"status": 200, "headers": {}},
    )
    def test_http_out_of_scope_never_probed(self, request: mock.Mock) -> None:
        code, stdout, _ = run_cli(
            [
                "recon", "http",
                "--scope", str(self.scope),
                "-f", "json",
                "evil.test",
                "https://evil.test/x",
            ]
        )
        self.assertEqual(code, EXIT_OK)
        request.assert_not_called()
        payload = self._payload(stdout)
        self.assertEqual(payload["counts"]["out_of_scope"], 2)
        for record in payload["results"]:
            self.assertEqual(record["status"], "out_of_scope")
            self.assertIn("outside the authorized scope", record["error"])

    @mock.patch(
        "arsenal.recon.http._request",
        return_value={"status": 200, "headers": {}},
    )
    def test_http_invalid_target(self, _request: mock.Mock) -> None:
        code, stdout, _ = run_cli(
            [
                "recon", "http",
                "--scope", str(self.scope),
                "-f", "json",
                "bad_host!",
            ]
        )
        self.assertEqual(code, EXIT_OK)
        payload = self._payload(stdout)
        self.assertEqual(payload["results"][0]["status"], "invalid")

    @mock.patch(
        "arsenal.recon.http._request",
        return_value={"timed_out": True, "error": "request timed out"},
    )
    def test_http_timeout_status(self, _request: mock.Mock) -> None:
        code, stdout, _ = run_cli(
            [
                "recon", "http",
                "--scope", str(self.scope),
                "--timeout", "1",
                "-f", "json",
                "example.com",
            ]
        )
        self.assertEqual(code, EXIT_OK)
        payload = self._payload(stdout)
        self.assertEqual(payload["results"][0]["status"], "timeout")
        self.assertEqual(payload["counts"]["timeout"], 1)

    @mock.patch(
        "arsenal.recon.http._request",
        return_value={"timed_out": False, "error": "connection refused"},
    )
    def test_http_transport_error_status(self, _request: mock.Mock) -> None:
        code, stdout, _ = run_cli(
            [
                "recon", "http",
                "--scope", str(self.scope),
                "-f", "json",
                "example.com",
            ]
        )
        self.assertEqual(code, EXIT_OK)
        payload = self._payload(stdout)
        self.assertEqual(payload["results"][0]["status"], "error")
        self.assertIn("refused", payload["results"][0]["error"])

    @mock.patch(
        "arsenal.recon.http._request",
        return_value={
            "status": 301,
            "headers": {"Location": "https://evil.test/"},
        },
    )
    def test_http_redirect_reported_not_followed(self, _request: mock.Mock) -> None:
        code, stdout, _ = run_cli(
            [
                "recon", "http",
                "--scope", str(self.scope),
                "-f", "json",
                "example.com",
            ]
        )
        self.assertEqual(code, EXIT_OK)
        payload = self._payload(stdout)
        record = payload["results"][0]
        self.assertEqual(record["http_status"], 301)
        self.assertEqual(record["redirect_to"], "https://evil.test/")
        self.assertFalse(record["redirect_in_scope"])
        _request.assert_called_once()

    @mock.patch(
        "arsenal.recon.http._request",
        return_value={"status": 200, "headers": {}},
    )
    def test_http_scheme_expansion(self, _request: mock.Mock) -> None:
        code, stdout, _ = run_cli(
            [
                "recon", "http",
                "--scope", str(self.scope),
                "--scheme", "http",
                "--scheme", "https",
                "-f", "json",
                "example.com",
            ]
        )
        self.assertEqual(code, EXIT_OK)
        payload = self._payload(stdout)
        self.assertEqual(payload["schemes"], ["http", "https"])
        self.assertEqual(payload["counts"]["ok"], 2)

    @mock.patch(
        "arsenal.recon.http._request",
        return_value={"status": 200, "headers": {}},
    )
    def test_http_reads_targets_from_stdin(self, _request: mock.Mock) -> None:
        code, stdout, _ = run_cli_stdin(
            ["recon", "http", "--scope", str(self.scope)],
            "example.com\n",
        )
        self.assertEqual(code, EXIT_OK)
        self.assertIn("example.com", stdout)

    @mock.patch(
        "arsenal.recon.http._request",
        return_value={"status": 200, "headers": {}},
    )
    def test_http_text_output(self, _request: mock.Mock) -> None:
        code, stdout, _ = run_cli(
            ["recon", "http", "--scope", str(self.scope), "example.com"]
        )
        self.assertEqual(code, EXIT_OK)
        self.assertIn("example.com", stdout)
        self.assertIn("ok", stdout)
        self.assertIn("total: 1", stdout)

    def test_http_rejects_bad_timeout(self) -> None:
        code, _, stderr = run_cli(
            [
                "recon", "http",
                "--scope", str(self.scope),
                "--timeout", "0",
                "example.com",
            ]
        )
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("timeout", stderr)

    def test_http_rejects_bad_limit(self) -> None:
        code, _, stderr = run_cli(
            [
                "recon", "http",
                "--scope", str(self.scope),
                "--limit", "0",
                "example.com",
            ]
        )
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("limit", stderr)

    def test_http_rejects_bad_delay(self) -> None:
        code, _, stderr = run_cli(
            [
                "recon", "http",
                "--scope", str(self.scope),
                "--delay", "-1",
                "example.com",
            ]
        )
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("delay", stderr)

    def test_http_missing_scope_file_is_error(self) -> None:
        code, _, stderr = run_cli(
            [
                "recon", "http",
                "--scope", "/does/not/exist.txt",
                "example.com",
            ]
        )
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("error:", stderr)

    def test_http_rejects_targets_with_input_file(self) -> None:
        _, hosts = write_files()
        code, _, stderr = run_cli(
            [
                "recon", "http",
                "--scope", str(self.scope),
                "--input", str(hosts),
                "example.com",
            ]
        )
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("not both", stderr)


class UrlsCliTests(unittest.TestCase):
    def test_urls_normalizes_from_stdin(self) -> None:
        code, stdout, _ = run_cli_stdin(
            ["recon", "urls"],
            "HTTPS://Example.COM:443/b\nhttps://example.com/a\n",
        )
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(
            stdout.splitlines(),
            ["https://example.com/a", "https://example.com/b"],
        )

    def test_urls_json_payload(self) -> None:
        code, stdout, _ = run_cli_stdin(
            ["recon", "urls", "-f", "json"],
            "HTTPS://Example.COM:443/b\nftp://x.test/f\nhttps://example.com/a\n",
        )
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertEqual(
            payload["urls"], ["https://example.com/a", "https://example.com/b"]
        )
        self.assertEqual(payload["invalid_count"], 1)
        self.assertEqual(payload["filtered_out"], 0)
        self.assertEqual(payload["source"], "stdin")

    def test_urls_invalid_warns_on_stderr(self) -> None:
        _, _, stderr = run_cli_stdin(["recon", "urls"], "not a url\n")
        self.assertIn("not a url", stderr)

    def test_urls_filters(self) -> None:
        urls = (
            "https://example.com/app.js\n"
            "https://sub.example.com/index.html\n"
            "https://other.test/app.js\n"
            "https://example.com/search?q=1\n"
        )
        code, stdout, _ = run_cli_stdin(
            [
                "recon", "urls",
                "--filter-host", "example.com",
                "--filter-extension", ".js",
            ],
            urls,
        )
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(stdout.splitlines(), ["https://example.com/app.js"])

    def test_urls_with_query_filter(self) -> None:
        urls = (
            "https://example.com/app.js\n"
            "https://example.com/search?q=1\n"
        )
        code, stdout, _ = run_cli_stdin(
            ["recon", "urls", "--with-query"],
            urls,
        )
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(stdout.splitlines(), ["https://example.com/search?q=1"])

    def test_urls_reads_input_file(self) -> None:
        tmp = tempfile.mkdtemp()
        urls = Path(tmp) / "urls.txt"
        urls.write_text("https://example.com/a\n", encoding="utf-8")
        code, stdout, _ = run_cli(
            ["recon", "urls", "--input", str(urls), "-f", "json"]
        )
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertEqual(payload["source"], "file")
        self.assertEqual(payload["urls"], ["https://example.com/a"])

    def test_urls_missing_input_file_is_error(self) -> None:
        code, _, stderr = run_cli(
            ["recon", "urls", "--input", "/does/not/exist.txt"]
        )
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("error:", stderr)


class JsCliTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.mkdtemp()
        self.fixture = Path(tmp) / "app.js"
        self.fixture.write_text(
            'const a = "https://api.example.com/v1";\n'
            'fetch("/api/v2/users");\n'
            'post("graphql");\n',
            encoding="utf-8",
        )

    def test_js_text_output(self) -> None:
        code, stdout, _ = run_cli(["recon", "js", str(self.fixture)])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("URLs (1):", stdout)
        self.assertIn("https://api.example.com/v1", stdout)
        self.assertIn("Root-relative paths (1):", stdout)
        self.assertIn("/api/v2/users", stdout)
        self.assertIn("API endpoint candidates (2):", stdout)
        self.assertIn("/graphql", stdout)

    def test_js_json_payload(self) -> None:
        code, stdout, _ = run_cli(
            ["recon", "js", str(self.fixture), "-f", "json"]
        )
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertEqual(payload["files"][0]["path"], str(self.fixture))
        self.assertEqual(payload["urls"], ["https://api.example.com/v1"])
        self.assertEqual(payload["paths"], ["/api/v2/users"])
        self.assertEqual(payload["endpoints"], ["/api/v2/users", "/graphql"])
        self.assertEqual(
            payload["total"], {"urls": 1, "paths": 1, "endpoints": 2}
        )
        self.assertIn("not verified", payload["note"])

    def test_js_performs_no_network(self) -> None:
        with mock.patch(
            "socket.socket", side_effect=AssertionError("network use")
        ):
            code, stdout, _ = run_cli(["recon", "js", str(self.fixture)])
        self.assertEqual(code, EXIT_OK)

    def test_js_missing_file_is_error(self) -> None:
        code, _, stderr = run_cli(["recon", "js", "/does/not/exist.js"])
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("error:", stderr)

    def test_js_oversized_file_is_error(self) -> None:
        from arsenal.recon.js import MAX_JS_BYTES

        big = self.fixture.parent / "big.js"
        big.write_bytes(b"//" + b"a" * MAX_JS_BYTES)
        code, _, stderr = run_cli(["recon", "js", str(big)])
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("bytes", stderr)

    def test_js_reports_encoding_errors(self) -> None:
        bad = self.fixture.parent / "bad.js"
        bad.write_bytes(b'var s = "\xff";')
        code, stdout, _ = run_cli(["recon", "js", str(bad), "-f", "json"])
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertTrue(payload["files"][0]["encoding_error"])

    def test_js_multiple_files_sorted(self) -> None:
        other = self.fixture.parent / "a-first.js"
        other.write_text('a("https://z.test/1");\n', encoding="utf-8")
        code, stdout, _ = run_cli(
            ["recon", "js", str(self.fixture), str(other), "-f", "json"]
        )
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertEqual(
            [entry["path"] for entry in payload["files"]],
            [str(other), str(self.fixture)],
        )
        self.assertEqual(payload["urls"], ["https://api.example.com/v1", "https://z.test/1"])


class Stage4HelpTests(unittest.TestCase):
    def test_recon_help_lists_stage4_subcommands(self) -> None:
        code, stdout, _ = run_cli(["recon", "--help"])
        self.assertEqual(code, EXIT_OK)
        for name in ("http", "urls", "js"):
            self.assertIn(name, stdout)


if __name__ == "__main__":
    unittest.main()