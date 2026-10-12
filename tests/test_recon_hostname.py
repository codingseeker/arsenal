"""Tests for recon hostname parsing and validation."""

from __future__ import annotations

import unittest

from arsenal.core.errors import InputError
from arsenal.recon.hostname import (
    MAX_HOSTNAME_LENGTH,
    MAX_LABEL_LENGTH,
    Hostname,
    normalize_hostname,
    parse_hostname,
    validate_hostname,
)


class NormalizeTests(unittest.TestCase):
    def test_lowercases_and_strips(self) -> None:
        self.assertEqual(normalize_hostname("  Sub.Example.COM.  "), "sub.example.com")

    def test_strips_one_trailing_dot(self) -> None:
        self.assertEqual(normalize_hostname("example.com."), "example.com")

    def test_double_trailing_dot_survives(self) -> None:
        self.assertEqual(normalize_hostname("example.com.."), "example.com.")

    def test_single_label(self) -> None:
        self.assertEqual(normalize_hostname("LOCALHOST"), "localhost")


class ValidateTests(unittest.TestCase):
    def test_valid_names(self) -> None:
        for name in ("example.com", "localhost", "a.b.c", "sub-domain.example.com"):
            self.assertIsNone(validate_hostname(name), name)

    def test_empty(self) -> None:
        self.assertIn("empty", validate_hostname(""))

    def test_non_ascii(self) -> None:
        self.assertIn("non-ASCII", validate_hostname("exämple.com"))

    def test_ipv4_is_rejected(self) -> None:
        self.assertIn("IP address", validate_hostname("192.168.1.1"))

    def test_ipv6_is_rejected(self) -> None:
        self.assertIn("IP address", validate_hostname("2001:db8::1"))

    def test_underscore_is_rejected(self) -> None:
        self.assertIn("invalid label", validate_hostname("bad_host.example.com"))

    def test_leading_dot_is_rejected(self) -> None:
        self.assertIn("invalid label", validate_hostname(".example.com"))

    def test_empty_label_is_rejected(self) -> None:
        self.assertIn("invalid label", validate_hostname("example..com"))

    def test_hyphen_edges_are_rejected(self) -> None:
        self.assertIn("invalid label", validate_hostname("-example.com"))
        self.assertIn("invalid label", validate_hostname("example-.com"))

    def test_label_too_long(self) -> None:
        label = "a" * (MAX_LABEL_LENGTH + 1)
        self.assertIn("invalid label", validate_hostname(f"{label}.com"))

    def test_hostname_too_long(self) -> None:
        hostname = f"{'a' * 63}.{'b' * 63}.{'c' * 63}.{'d' * 63}"
        self.assertTrue(len(hostname) > MAX_HOSTNAME_LENGTH)
        reason = validate_hostname(hostname)
        self.assertIsNotNone(reason)
        self.assertIn("exceeds", reason)


class ParseTests(unittest.TestCase):
    def test_parses_valid_hostname(self) -> None:
        hostname = parse_hostname("  Sub.Example.COM.")
        self.assertIsInstance(hostname, Hostname)
        self.assertEqual(hostname.canonical, "sub.example.com")
        self.assertEqual(hostname.labels, ("sub", "example", "com"))

    def test_invalid_raises_input_error(self) -> None:
        with self.assertRaises(InputError) as ctx:
            parse_hostname("bad_host")
        self.assertIn("bad_host", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()