"""Offline tests for URL normalization, filtering, and deduplication."""

from __future__ import annotations

import unittest

from arsenal.core.errors import InputError
from arsenal.recon.urls import (
    apply_filters,
    collect,
    extension_of,
    hostname_matches,
    normalize_url,
)


class NormalizeUrlTests(unittest.TestCase):
    def test_lowercases_scheme_and_hostname(self) -> None:
        self.assertEqual(
            normalize_url("HTTPS://Example.COM/Path"),
            "https://example.com/Path",
        )

    def test_strips_default_ports(self) -> None:
        self.assertEqual(
            normalize_url("https://example.com:443/"), "https://example.com/"
        )
        self.assertEqual(
            normalize_url("http://example.com:80/"), "http://example.com/"
        )

    def test_keeps_non_default_ports(self) -> None:
        self.assertEqual(
            normalize_url("http://example.com:8080/x"), "http://example.com:8080/x"
        )

    def test_removes_fragment(self) -> None:
        self.assertEqual(
            normalize_url("https://example.com/page#section"),
            "https://example.com/page",
        )

    def test_preserves_path_and_query_verbatim(self) -> None:
        self.assertEqual(
            normalize_url("https://example.com/b?a=1&a=1&c=%20"),
            "https://example.com/b?a=1&a=1&c=%20",
        )

    def test_strips_trailing_dot_from_hostname(self) -> None:
        self.assertEqual(
            normalize_url("https://example.com./"), "https://example.com/"
        )

    def test_rejects_unsupported_scheme(self) -> None:
        with self.assertRaises(InputError) as ctx:
            normalize_url("ftp://example.com/file")
        self.assertIn("unsupported scheme", str(ctx.exception))

    def test_rejects_missing_scheme(self) -> None:
        with self.assertRaises(InputError) as ctx:
            normalize_url("example.com/path")
        self.assertIn("unsupported scheme", str(ctx.exception))

    def test_rejects_userinfo_credentials(self) -> None:
        with self.assertRaises(InputError) as ctx:
            normalize_url(('https:' + '//user:pass@' + 'example.com/'))
        self.assertIn("credentials", str(ctx.exception))

    def test_rejects_whitespace(self) -> None:
        with self.assertRaises(InputError) as ctx:
            normalize_url("https://example.com/a b")
        self.assertIn("whitespace", str(ctx.exception))

    def test_rejects_control_characters(self) -> None:
        with self.assertRaises(InputError):
            normalize_url("https://example.com/a\tb")

    def test_rejects_invalid_port(self) -> None:
        with self.assertRaises(InputError):
            normalize_url("https://example.com:notaport/")


class HostnameMatchTests(unittest.TestCase):
    def test_exact_match(self) -> None:
        self.assertTrue(hostname_matches("example.com", "example.com"))

    def test_subdomain_match(self) -> None:
        self.assertTrue(hostname_matches("a.b.example.com", "example.com"))

    def test_suffix_spoof_does_not_match(self) -> None:
        self.assertFalse(hostname_matches("example.com.attacker.test", "example.com"))

    def test_case_and_trailing_dot_tolerated_in_rule(self) -> None:
        self.assertTrue(hostname_matches("sub.example.com", "Example.COM."))

    def test_parent_does_not_match(self) -> None:
        self.assertFalse(hostname_matches("com", "example.com"))


class ExtensionTests(unittest.TestCase):
    def test_extension_of_file(self) -> None:
        self.assertEqual(extension_of("https://example.com/a/b.JS?x=1"), "js")

    def test_no_extension_returns_none(self) -> None:
        self.assertIsNone(extension_of("https://example.com/"))
        self.assertIsNone(extension_of("https://example.com/dir/"))
        self.assertIsNone(extension_of("https://example.com/plain"))


class ApplyFiltersTests(unittest.TestCase):
    URLS = [
        "https://example.com/app.js",
        "https://sub.example.com/index.html",
        "https://other.test/app.js",
        "https://example.com/search?q=1",
    ]

    def test_no_filters_keeps_everything(self) -> None:
        kept, dropped = apply_filters(self.URLS)
        self.assertEqual(kept, self.URLS)
        self.assertEqual(dropped, 0)

    def test_host_filter_matches_subdomains(self) -> None:
        kept, dropped = apply_filters(self.URLS, hosts=["example.com"])
        self.assertEqual(
            kept,
            [
                "https://example.com/app.js",
                "https://sub.example.com/index.html",
                "https://example.com/search?q=1",
            ],
        )
        self.assertEqual(dropped, 1)

    def test_extension_filter_tolerates_leading_dot_and_case(self) -> None:
        kept, dropped = apply_filters(self.URLS, extensions=[".JS"])
        self.assertEqual(
            kept,
            ["https://example.com/app.js", "https://other.test/app.js"],
        )
        self.assertEqual(dropped, 2)

    def test_with_query_filter(self) -> None:
        kept, dropped = apply_filters(self.URLS, with_query=True)
        self.assertEqual(kept, ["https://example.com/search?q=1"])
        self.assertEqual(dropped, 3)

    def test_filters_combine(self) -> None:
        kept, dropped = apply_filters(
            self.URLS, hosts=["example.com"], extensions=["js"], with_query=True
        )
        self.assertEqual(kept, [])
        self.assertEqual(dropped, 4)


class CollectTests(unittest.TestCase):
    def test_normalizes_dedupes_and_sorts(self) -> None:
        payload = collect(
            [
                "https://example.com/b",
                "HTTPS://Example.COM:443/a",
                "https://example.com/a",
                "https://example.com/a",
            ],
            "stdin",
        )
        self.assertEqual(
            payload["urls"], ["https://example.com/a", "https://example.com/b"]
        )
        self.assertEqual(payload["count"], 2)
        self.assertEqual(payload["filtered_out"], 0)
        self.assertEqual(payload["invalid_count"], 0)

    def test_reports_invalid_entries(self) -> None:
        payload = collect(["https://example.com/", "not a url", "ftp://x.test/"], "args")
        self.assertEqual(payload["urls"], ["https://example.com/"])
        self.assertEqual(payload["invalid_count"], 2)
        inputs = [entry["input"] for entry in payload["invalid"]]
        self.assertEqual(inputs, ["not a url", "ftp://x.test/"])

    def test_applies_filters_and_counts_dropped(self) -> None:
        payload = collect(
            ["https://example.com/a.js", "https://other.test/b.html"],
            "stdin",
            hosts=["example.com"],
        )
        self.assertEqual(payload["urls"], ["https://example.com/a.js"])
        self.assertEqual(payload["filtered_out"], 1)
        self.assertEqual(payload["filters"]["host"], ["example.com"])

    def test_empty_input(self) -> None:
        payload = collect([], "stdin")
        self.assertEqual(payload["urls"], [])
        self.assertEqual(payload["count"], 0)
        self.assertEqual(payload["source"], "stdin")


if __name__ == "__main__":
    unittest.main()
