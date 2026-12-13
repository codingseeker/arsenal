"""Tests for `arsenal recon subdomains`."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from arsenal.core.errors import EXIT_ERROR, EXIT_OK, EXIT_USAGE, InputError
from arsenal.recon import resolve as recon_resolve
from arsenal.recon import scope as recon_scope
from arsenal.recon import subdomains as recon_subdomains
from tests.support import run_cli


class _FakeHttpResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


class ReconSubdomainsTests(unittest.TestCase):
    def test_passive_ct_parses_wildcards_deduplicates_and_filters_scope(self) -> None:
        ct_rows = [
            {"name_value": "*.api.example.com\nAPI.example.com", "common_name": "example.com"},
            {"name_value": "dev.example.com\nother.org\nbad host!.example.com"},
            {"name_value": "admin.internal.example.com"},
        ]
        raw = json.dumps(ct_rows).encode("utf-8")

        with mock.patch(
            "arsenal.recon.subdomains.urllib.request.urlopen",
            return_value=_FakeHttpResponse(raw),
        ) as open_mock:
            scope = recon_scope.parse_scope_text("api.example.com\ndev.example.com\n")
            payload = recon_subdomains.collect(
                "Example.COM.", passive=True, scope=scope, timeout=5.0
            )

        req = open_mock.call_args.args[0]
        self.assertIsNotNone(req.get_header("User-agent"))
        self.assertIn("crt.sh", req.full_url)
        self.assertEqual(payload["domain"], "example.com")
        self.assertEqual(payload["subdomains"], ["api.example.com", "dev.example.com"])
        self.assertEqual(payload["filtered_out_of_scope"], 2)  # example.com, admin.internal.example.com

    def test_passive_rejects_oversized_or_malformed_ct_response(self) -> None:
        oversized = b"[" + (b" " * (recon_subdomains.MAX_CT_RESPONSE_BYTES + 10))
        with mock.patch(
            "arsenal.recon.subdomains.urllib.request.urlopen",
            return_value=_FakeHttpResponse(oversized),
        ):
            with self.assertRaises(InputError):
                recon_subdomains.collect("example.com", passive=True)

        with mock.patch(
            "arsenal.recon.subdomains.urllib.request.urlopen",
            return_value=_FakeHttpResponse(b"{bad json"),
        ):
            with self.assertRaises(InputError):
                recon_subdomains.collect("example.com", passive=True)

    def test_wordlist_concurrent_resolution_respects_scope_and_limit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wordlist = root / "words.txt"
            wordlist.write_text(
                "# comment\nwww\napi\nblocked\nignored_beyond_limit\n",
                encoding="utf-8",
            )
            scope_file = root / "scope.txt"
            scope_file.write_text("www.example.com\napi.example.com\n", encoding="utf-8")

            seen_queries: list[str] = []

            def fake_resolve(host: str, timeout: float) -> dict[str, object]:
                seen_queries.append(host)
                if host == "www.example.com":
                    return {
                        "hostname": host,
                        "status": recon_resolve.STATUS_RESOLVED,
                        "addresses": ["192.0.2.10"],
                    }
                return {
                    "hostname": host,
                    "status": recon_resolve.STATUS_NO_RECORDS,
                    "addresses": [],
                }

            with mock.patch(
                "arsenal.recon.subdomains.recon_resolve.resolve_hostname",
                side_effect=fake_resolve,
            ):
                code, stdout, stderr = run_cli(
                    [
                        "recon",
                        "subdomains",
                        "example.com",
                        "--wordlist",
                        str(wordlist),
                        "--scope",
                        str(scope_file),
                        "--workers",
                        "4",
                        "--limit",
                        "10",
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(code, EXIT_OK, stderr)
            payload = json.loads(stdout)
            self.assertEqual(sorted(seen_queries), ["api.example.com", "www.example.com"])
            self.assertNotIn("blocked.example.com", seen_queries)
            self.assertEqual(payload["subdomains"], ["www.example.com"])
            self.assertEqual(payload["resolved"], {"www.example.com": ["192.0.2.10"]})
            self.assertEqual(payload["filtered_out_of_scope"], 1)

    def test_combined_modes_and_plain_pipe_output_and_validation(self) -> None:
        ct_rows = [{"name_value": "beta.example.com\nalpha.example.com"}]
        with tempfile.TemporaryDirectory() as td:
            wl = Path(td) / "wl.txt"
            wl.write_text("alpha\ngamma\n", encoding="utf-8")

            def fake_resolve(host: str, timeout: float) -> dict[str, object]:
                if host == "gamma.example.com":
                    return {
                        "hostname": host,
                        "status": recon_resolve.STATUS_RESOLVED,
                        "addresses": ["192.0.2.20"],
                    }
                return {"hostname": host, "status": recon_resolve.STATUS_NO_RECORDS, "addresses": []}

            with mock.patch(
                "arsenal.recon.subdomains.urllib.request.urlopen",
                return_value=_FakeHttpResponse(json.dumps(ct_rows).encode("utf-8")),
            ):
                with mock.patch(
                    "arsenal.recon.subdomains.recon_resolve.resolve_hostname",
                    side_effect=fake_resolve,
                ):
                    code, stdout, _ = run_cli(
                        [
                            "recon",
                            "subdomains",
                            "example.com",
                            "--passive",
                            "--wordlist",
                            str(wl),
                            "--format",
                            "plain",
                        ]
                    )
            self.assertEqual(code, EXIT_OK)
            self.assertEqual(
                stdout.splitlines(),
                ["alpha.example.com", "beta.example.com", "gamma.example.com"],
            )

        self.assertEqual(run_cli(["recon", "subdomains", "example.com"])[0], EXIT_USAGE)
        self.assertEqual(
            run_cli(["recon", "subdomains", "example.com", "--passive", "--timeout", "0"])[0],
            EXIT_USAGE,
        )
        self.assertEqual(
            run_cli(["recon", "subdomains", "example.com", "--passive", "--workers", "0"])[0],
            EXIT_USAGE,
        )
        self.assertEqual(
            run_cli(["recon", "subdomains", "192.0.2.1", "--passive"])[0],
            EXIT_ERROR,
        )


if __name__ == "__main__":
    unittest.main()
