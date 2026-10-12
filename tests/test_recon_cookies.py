"""Tests for `arsenal recon cookies`."""

from __future__ import annotations

import unittest

from arsenal.recon import cookies


class CookiesCoreTests(unittest.TestCase):
    def test_parses_cookie_header(self) -> None:
        payload = cookies.parse_cookie_text("session=abc; theme=dark\r\n")
        self.assertEqual(payload["count"], 2)
        self.assertEqual(payload["cookies"][0]["name"], "session")
        self.assertEqual(payload["cookies"][0]["value"], "abc")

    def test_parses_set_cookie_with_attributes(self) -> None:
        text = "Set-Cookie: id=1; Expires=Wed, 21 Oct 2026; Path=/; Secure; HttpOnly\r\n"
        payload = cookies.parse_cookie_text(text)
        cookie = payload["cookies"][0]
        self.assertEqual(cookie["kind"], "set-cookie")
        self.assertEqual(cookie["name"], "id")
        names = [attribute["name"] for attribute in cookie["attributes"]]
        self.assertIn("Expires", names)
        self.assertIn("Secure", names)
        secure = next(a for a in cookie["attributes"] if a["name"] == "Secure")
        self.assertTrue(secure["flag"])
        self.assertIsNone(secure["value"])

    def test_bare_cookie_string(self) -> None:
        payload = cookies.parse_cookie_text("a=1; b=2\r\n")
        self.assertEqual(payload["count"], 2)

    def test_unrecognized_line_is_error(self) -> None:
        payload = cookies.parse_cookie_text("just some text\r\n")
        self.assertEqual(payload["count"], 0)
        self.assertEqual(len(payload["errors"]), 1)

    def test_malformed_set_cookie(self) -> None:
        payload = cookies.parse_cookie_text("Set-Cookie: noequalsign\r\n")
        cookie = payload["cookies"][0]
        self.assertIn("error", cookie)

    def test_collect_adds_source(self) -> None:
        payload = cookies.collect("a=1\r\n", "stdin")
        self.assertEqual(payload["source"], "stdin")


if __name__ == "__main__":
    unittest.main()
