"""Tests for recon scope parsing and classification."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from arsenal.core.errors import InputError
from arsenal.recon.scope import Scope, collect, parse_scope_text, read_scope


class ParseScopeTests(unittest.TestCase):
    def test_parses_and_canonicalizes(self) -> None:
        scope = parse_scope_text(
            "example.com\n  Sub.Example.COM.\n"
        )
        self.assertEqual(scope.rules, ("example.com", "sub.example.com"))

    def test_ignores_comments_and_blanks(self) -> None:
        scope = parse_scope_text(
            "# authorized\n\nexample.com\n   \n# trailing comment\n"
        )
        self.assertEqual(scope.rules, ("example.com",))

    def test_dedupes_and_sorts(self) -> None:
        scope = parse_scope_text("zeta.test\nalpha.test\nalpha.test\n")
        self.assertEqual(scope.rules, ("alpha.test", "zeta.test"))

    def test_invalid_entry_names_line(self) -> None:
        with self.assertRaises(InputError) as ctx:
            parse_scope_text("ok.test\nbad_host\n", source_label="scope.txt")
        message = str(ctx.exception)
        self.assertIn("scope.txt:2", message)
        self.assertIn("bad_host", message)

    def test_empty_scope_is_fatal(self) -> None:
        with self.assertRaises(InputError) as ctx:
            parse_scope_text("# nothing here\n")
        self.assertIn("no valid hostnames", str(ctx.exception))

    def test_comment_only_counts_are_empty(self) -> None:
        with self.assertRaises(InputError):
            parse_scope_text("   \n# comment\n")


class ScopeMembershipTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scope = parse_scope_text("example.com\napi.example.net\n")

    def test_exact_match(self) -> None:
        self.assertTrue(self.scope.contains("example.com"))

    def test_subdomain_match(self) -> None:
        self.assertTrue(self.scope.contains("sub.example.com"))
        self.assertTrue(self.scope.contains("a.b.c.example.com"))

    def test_parent_is_not_scoped(self) -> None:
        self.assertFalse(self.scope.contains("com"))
        self.assertFalse(self.scope.contains("example.net"))

    def test_matching_with_trailing_text_is_not_scoped(self) -> None:
        self.assertFalse(self.scope.contains("example.com.attacker.test"))

    def test_rule_is_not_a_suffix_everywhere(self) -> None:
        self.assertFalse(self.scope.contains("api-example.com"))


class ReadScopeTests(unittest.TestCase):
    def test_reads_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scope.txt"
            path.write_text("example.com\n", encoding="utf-8")
            scope = read_scope(path)
        self.assertEqual(scope.rules, ("example.com",))

    def test_missing_file_raises_input_error(self) -> None:
        with self.assertRaises(InputError):
            read_scope(Path("/does/not/exist.txt"))

    def test_bad_utf8_raises_input_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "scope.txt"
            path.write_bytes(b"\xff\xfebad")
            with self.assertRaises(InputError):
                read_scope(path)


class ScopeCollectTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scope = parse_scope_text("example.com\n")

    def test_classifies_and_sorts(self) -> None:
        payload = collect(
            self.scope,
            ("zeta.example.com", "example.com", "other.test"),
            "args",
        )
        self.assertEqual(payload["in_scope"], ["example.com", "zeta.example.com"])
        self.assertEqual(payload["out_of_scope"], ["other.test"])
        self.assertEqual(payload["in_scope_count"], 2)
        self.assertEqual(payload["out_of_scope_count"], 1)
        self.assertEqual(payload["source"], "args")

    def test_dedupes_input(self) -> None:
        payload = collect(self.scope, ("a.example.com", "a.example.com"), "stdin")
        self.assertEqual(payload["in_scope"], ["a.example.com"])
        self.assertEqual(payload["in_scope_count"], 1)

    def test_reports_invalid_entries(self) -> None:
        payload = collect(self.scope, ("ok.example.com", "bad_host!"), "stdin")
        self.assertEqual(payload["invalid_count"], 1)
        self.assertEqual(payload["invalid"][0]["input"], "bad_host!")
        self.assertIn("invalid", payload["invalid"][0]["reason"])

    def test_scope_object_is_frozen(self) -> None:
        with self.assertRaises(AttributeError):
            self.scope.rules = ("other.test",)


if __name__ == "__main__":
    unittest.main()