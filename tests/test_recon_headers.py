"""Tests for `arsenal recon headers`."""

from __future__ import annotations

import unittest

from arsenal.recon import headers


class HeadersCoreTests(unittest.TestCase):
    def test_parses_status_line_and_headers(self) -> None:
        text = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: nginx\r\n"
        payload = headers.parse_header_text(text)
        self.assertEqual(payload["status_line"], "HTTP/1.1 200 OK")
        self.assertEqual(payload["count"], 2)
        self.assertEqual(payload["headers"][0]["name"], "Content-Type")
        self.assertEqual(payload["headers"][0]["value"], "text/html")

    def test_parses_bare_header_lines(self) -> None:
        payload = headers.parse_header_text("X-Test: 1\r\nX-Other: two\r\n")
        self.assertIsNone(payload["status_line"])
        self.assertEqual(payload["count"], 2)

    def test_duplicate_headers_are_flagged(self) -> None:
        payload = headers.parse_header_text("Set-Cookie: a\r\nSet-Cookie: b\r\n")
        self.assertFalse(payload["headers"][0]["duplicate"])
        self.assertTrue(payload["headers"][1]["duplicate"])

    def test_invalid_lines_are_reported(self) -> None:
        payload = headers.parse_header_text("Content-Type: ok\r\ngarbage line\r\n")
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["invalid_count"], 1)
        self.assertIn("expected", payload["invalid"][0]["reason"])

    def test_blank_lines_are_skipped(self) -> None:
        payload = headers.parse_header_text("\r\n\r\nA: b\r\n\r\n")
        self.assertEqual(payload["count"], 1)

    def test_collect_adds_source(self) -> None:
        payload = headers.collect("A: b\r\n", "file")
        self.assertEqual(payload["source"], "file")


if __name__ == "__main__":
    unittest.main()
