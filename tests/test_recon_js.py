"""Offline tests for candidate extraction from local JavaScript files."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from arsenal.core.errors import InputError
from arsenal.recon.js import (
    MAX_JS_BYTES,
    collect,
    extract,
    extract_endpoints,
    extract_paths,
    extract_urls,
    read_js_file,
)

SAMPLE = """
const base = "https://api.example.com/v1";
const alt = `https://cdn.example.net/app.js`;
fetch("/api/v1/users");
const gql = "/graphql";
post("v2/thing");
hit("/single");
grab("/a/b?x=1");
load("https://trailing.test/x.),;");
"""


class ReadJsFileTests(unittest.TestCase):
    def test_reads_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.js"
            path.write_text("var x = 1;\n", encoding="utf-8")
            text, encoding_error, size = read_js_file(path)
        self.assertEqual(text, "var x = 1;\n")
        self.assertFalse(encoding_error)
        self.assertEqual(size, 11)

    def test_reports_encoding_error_and_replaces(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.js"
            path.write_bytes(b'var s = "\xff\xfe";')
            text, encoding_error, _ = read_js_file(path)
        self.assertTrue(encoding_error)
        self.assertIn("�", text)

    def test_utf8_bom_is_handled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bom.js"
            path.write_bytes("﻿var x = 1;".encode("utf-8"))
            text, encoding_error, _ = read_js_file(path)
        self.assertFalse(encoding_error)
        self.assertIn("var x = 1;", text)

    def test_missing_file_raises_input_error(self) -> None:
        with self.assertRaises(InputError) as ctx:
            read_js_file(Path("/does/not/exist.js"))
        self.assertIn("cannot read input file", str(ctx.exception))

    def test_oversized_file_raises_input_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "big.js"
            path.write_bytes(b"//" + b"a" * MAX_JS_BYTES)
            with self.assertRaises(InputError) as ctx:
                read_js_file(path)
        self.assertIn("bytes", str(ctx.exception))
        self.assertIn(str(MAX_JS_BYTES), str(ctx.exception))


class ExtractUrlsTests(unittest.TestCase):
    def test_extracts_absolute_urls(self) -> None:
        self.assertEqual(
            extract_urls(SAMPLE),
            [
                "https://api.example.com/v1",
                "https://cdn.example.net/app.js",
                "https://trailing.test/x",
            ],
        )

    def test_dedupes_and_sorts(self) -> None:
        text = 'a("https://b.test/1"); b("https://a.test/2"); c("https://b.test/1")'
        self.assertEqual(
            extract_urls(text), ["https://a.test/2", "https://b.test/1"]
        )

    def test_ignores_non_http_schemes(self) -> None:
        self.assertEqual(extract_urls("x('ftp://a.test/1')"), [])

    def test_empty_text(self) -> None:
        self.assertEqual(extract_urls(""), [])


class ExtractPathsTests(unittest.TestCase):
    def test_requires_two_segments(self) -> None:
        text = "/api/v1/users /single /a/b?x=1"
        self.assertEqual(
            extract_paths(text), ["/a/b?x=1", "/api/v1/users"]
        )

    def test_empty_text(self) -> None:
        self.assertEqual(extract_paths(""), [])


class ExtractEndpointsTests(unittest.TestCase):
    def test_detects_api_graphql_and_versioned_tokens(self) -> None:
        text = 'a("api/users"); b("graphql"); c("v2/thing"); d("v1"); e("nope"); f("v")'
        self.assertEqual(
            extract_endpoints(text),
            ["/api/users", "/graphql", "/v1", "/v2/thing"],
        )

    def test_tokens_without_leading_slash_are_rooted(self) -> None:
        self.assertEqual(extract_endpoints('a("graphql")'), ["/graphql"])

    def test_ignores_short_tokens(self) -> None:
        self.assertEqual(extract_endpoints('a("ab")'), [])

    def test_empty_text(self) -> None:
        self.assertEqual(extract_endpoints(""), [])


class ExtractTests(unittest.TestCase):
    def test_combines_all_categories(self) -> None:
        found = extract(SAMPLE)
        self.assertEqual(found["urls"], extract_urls(SAMPLE))
        self.assertEqual(found["paths"], ["/a/b?x=1", "/api/v1/users"])
        self.assertEqual(
            found["endpoints"],
            ["/api/v1/users", "/graphql", "/v2/thing"],
        )

    def test_paths_inside_absolute_urls_are_not_extracted(self) -> None:
        text = 'a("https://api.example.com/v1"); f("/api/v2/users");'
        self.assertEqual(
            extract_paths(text), ["/api.example.com/v1", "/api/v2/users"]
        )
        self.assertEqual(extract(text)["paths"], ["/api/v2/users"])


class CollectTests(unittest.TestCase):
    def test_collects_across_files_sorted_and_deduped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "b.js"
            first.write_text(
                'a("https://b.test/2"); f("/api/v1/x"); g("api/y");\n',
                encoding="utf-8",
            )
            second = Path(tmp) / "a.js"
            second.write_text(
                'a("https://a.test/1"); f("/api/v1/x");\n', encoding="utf-8"
            )
            payload = collect([first, second])
        self.assertEqual(
            [entry["path"] for entry in payload["files"]],
            [str(second), str(first)],
        )
        self.assertEqual(
            payload["urls"], ["https://a.test/1", "https://b.test/2"]
        )
        self.assertEqual(payload["paths"], ["/api/v1/x"])
        self.assertEqual(payload["endpoints"], ["/api/v1/x", "/api/y"])
        self.assertEqual(payload["total"], {"urls": 2, "paths": 1, "endpoints": 2})
        self.assertIn("not verified", payload["note"])

    def test_reports_per_file_counts_and_encoding_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plain = Path(tmp) / "plain.js"
            plain.write_text('a("https://a.test/1");\n', encoding="utf-8")
            bad = Path(tmp) / "bad.js"
            bad.write_bytes(b'var s = "\xff";')
            payload = collect([plain, bad])
        by_path = {entry["path"]: entry for entry in payload["files"]}
        self.assertEqual(by_path[str(plain)]["urls"], 1)
        self.assertFalse(by_path[str(plain)]["encoding_error"])
        self.assertTrue(by_path[str(bad)]["encoding_error"])
        self.assertEqual(by_path[str(bad)]["bytes"], 12)

    def test_missing_file_is_fatal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plain = Path(tmp) / "plain.js"
            plain.write_text("var x = 1;\n", encoding="utf-8")
            with self.assertRaises(InputError):
                collect([plain, Path(tmp) / "missing.js"])


if __name__ == "__main__":
    unittest.main()
