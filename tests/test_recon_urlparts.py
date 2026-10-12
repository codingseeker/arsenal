"""Tests for `arsenal recon urlparts`."""

from __future__ import annotations

import unittest

from arsenal.recon import urlparts
from arsenal.core.errors import InputError


class UrlPartsCoreTests(unittest.TestCase):
    def test_decomposes_url(self) -> None:
        payload = urlparts.collect(["https://example.com/a/b?x=1#frag"], "test")
        entry = payload["results"][0]
        self.assertTrue(entry["valid"])
        self.assertEqual(entry["scheme"], "https")
        self.assertEqual(entry["hostname"], "example.com")
        self.assertTrue(entry["default_port"])
        self.assertEqual(entry["path"], "/a/b")
        self.assertEqual(entry["path_depth"], 2)
        self.assertEqual(entry["fragment"], "frag")

    def test_query_params_are_parsed_in_order(self) -> None:
        payload = urlparts.collect(
            ["http://example.com/p?b=2&a=1&a=3"], "test"
        )
        params = payload["results"][0]["params"]
        self.assertEqual(
            params,
            [
                {"name": "b", "value": "2"},
                {"name": "a", "value": "1"},
                {"name": "a", "value": "3"},
            ],
        )

    def test_non_default_port_is_kept(self) -> None:
        payload = urlparts.collect(["http://example.com:8080/x"], "test")
        entry = payload["results"][0]
        self.assertEqual(entry["port"], 8080)
        self.assertFalse(entry["default_port"])

    def test_unsupported_scheme_is_invalid(self) -> None:
        payload = urlparts.collect(["ftp://example.com/x"], "test")
        entry = payload["results"][0]
        self.assertFalse(entry["valid"])
        self.assertIn("unsupported scheme", entry["error"])

    def test_bare_hostname_is_invalid(self) -> None:
        payload = urlparts.collect(["example.com"], "test")
        entry = payload["results"][0]
        self.assertFalse(entry["valid"])

    def test_invalid_hostname_is_reported(self) -> None:
        payload = urlparts.collect(["https://_bad_/x"], "test")
        self.assertFalse(payload["results"][0]["valid"])

    def test_count_and_invalid_count(self) -> None:
        payload = urlparts.collect(["https://a.example.com/", "notaurl"], "test")
        self.assertEqual(payload["count"], 2)
        self.assertEqual(payload["invalid_count"], 1)


if __name__ == "__main__":
    unittest.main()
