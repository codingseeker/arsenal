"""Tests for the shared terminal presentation layer."""

from __future__ import annotations

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout

from arsenal.core import output


class JsonOutputTests(unittest.TestCase):
    def test_json_is_valid_and_deterministic(self) -> None:
        rendered = output.render_json({"b": 1, "a": 2})
        parsed = json.loads(rendered)
        self.assertEqual(parsed, {"a": 2, "b": 1})
        self.assertLess(rendered.index('"a"'), rendered.index('"b"'))

    def test_json_supports_nested_structures(self) -> None:
        data = {"items": [{"name": "x", "ok": True}]}
        self.assertEqual(json.loads(output.render_json(data)), data)


class FormatNormalizationTests(unittest.TestCase):
    def test_supported_formats(self) -> None:
        self.assertEqual(
            set(output.SUPPORTED_FORMATS),
            {output.TERMINAL, output.PLAIN, output.JSON},
        )

    def test_normalize_accepts_supported_formats(self) -> None:
        for name in output.SUPPORTED_FORMATS:
            self.assertEqual(output.normalize_format(name), name)

    def test_legacy_text_alias_maps_to_terminal(self) -> None:
        self.assertEqual(output.normalize_format("text"), output.TERMINAL)

    def test_normalize_rejects_unknown_format(self) -> None:
        with self.assertRaises(ValueError):
            output.normalize_format("yaml")

    def test_normalize_rejects_non_string(self) -> None:
        with self.assertRaises(ValueError):
            output.normalize_format(5)


class ColorTests(unittest.TestCase):
    def test_color_disabled_by_default_forcing(self) -> None:
        original = output._color_forced
        try:
            output.set_color_enabled(False)
            self.assertEqual(output.style("text", "ok"), "text")
            output.set_color_enabled(True)
            self.assertNotEqual(output.style("text", "ok"), "text")
        finally:
            output.set_color_enabled(original)

    def test_no_color_env_disables_color(self) -> None:
        import os

        original = output._color_forced
        try:
            output.set_color_enabled(None)
            with unittest.mock.patch.dict(os.environ, {"NO_COLOR": "1"}):
                self.assertFalse(output.color_enabled())
        finally:
            output.set_color_enabled(original)

    def test_no_color_empty_value_does_not_disable(self) -> None:
        import os
        import sys

        original = output._color_forced
        try:
            output.set_color_enabled(None)
            with unittest.mock.patch.object(sys.stdout, "isatty", return_value=True):
                with unittest.mock.patch.dict(os.environ, {"NO_COLOR": ""}):
                    self.assertTrue(output.color_enabled())
                with unittest.mock.patch.dict(os.environ, {"NO_COLOR": "1"}):
                    self.assertFalse(output.color_enabled())
        finally:
            output.set_color_enabled(original)

    def test_status_marker_width(self) -> None:
        output.set_color_enabled(False)
        self.assertEqual(output.status_marker(True), "  ok")
        self.assertEqual(output.status_marker(False), "fail")


class TableTests(unittest.TestCase):
    def test_table_aligns_columns(self) -> None:
        rendered = output.format_table(("A", "B"), [("1", "22"), ("333", "4")])
        lines = rendered.splitlines()
        self.assertEqual(len(lines), 4)
        self.assertTrue(lines[0].startswith("A"))
        self.assertIn("B", lines[0])
        self.assertEqual(len(lines[1]), len(lines[0]))

    def test_table_truncates_to_max_width(self) -> None:
        rendered = output.format_table(
            ("Path", "Value"), [("a" * 60, "b" * 60)], max_width=40
        )
        for line in rendered.splitlines():
            self.assertLessEqual(len(line), 40)

    def test_table_without_cap_keeps_full_cells(self) -> None:
        rendered = output.format_table(("A",), [("x" * 100,)], max_width=200)
        self.assertIn("x" * 100, rendered)

    def test_table_defaults_to_terminal_width(self) -> None:
        rendered = output.format_table(("A",), [("x" * 200,)])
        for line in rendered.splitlines():
            self.assertLessEqual(len(line), output.terminal_width())

    def test_terminal_width_is_bounded_and_honors_size(self) -> None:
        import os
        import shutil

        with unittest.mock.patch(
            "shutil.get_terminal_size", return_value=os.terminal_size((42, 24))
        ):
            self.assertEqual(output.terminal_width(), 42)
        with unittest.mock.patch(
            "shutil.get_terminal_size", return_value=os.terminal_size((20, 24))
        ):
            self.assertEqual(output.terminal_width(), 40)

    def test_kv_aligns_values(self) -> None:
        rendered = output.format_kv([("a", "1"), ("bb", "2")])
        lines = rendered.splitlines()
        self.assertEqual(lines[0], "a   1")
        self.assertEqual(lines[1], "bb  2")


class HumanFormatTests(unittest.TestCase):
    def test_human_size(self) -> None:
        self.assertEqual(output.human_size(None), "-")
        self.assertEqual(output.human_size(512), "512B")
        self.assertEqual(output.human_size(2048), "2.0K")
        self.assertEqual(output.human_size(5 * 1024**3), "5.0G")

    def test_human_duration(self) -> None:
        self.assertEqual(output.human_duration(None), "-")
        self.assertEqual(output.human_duration(0.25), "250ms")
        self.assertEqual(output.human_duration(5.5), "5.50s")
        self.assertEqual(output.human_duration(125), "2m 5s")
        self.assertEqual(output.human_duration(7325), "2h 2m")


class TruncationTests(unittest.TestCase):
    def test_truncate_short_text_is_unchanged(self) -> None:
        self.assertEqual(output.truncate("abc", 10), "abc")

    def test_truncate_adds_ellipsis(self) -> None:
        self.assertEqual(output.truncate("abcdef", 4), "abc…")

    def test_truncate_tiny_width(self) -> None:
        self.assertEqual(output.truncate("abcdef", 1), "a")


class EmitTests(unittest.TestCase):
    def test_emit_text(self) -> None:
        stream = io.StringIO()
        with redirect_stdout(stream):
            output.emit_text("hello")
        self.assertEqual(stream.getvalue(), "hello\n")

    def test_emit_json_document(self) -> None:
        stream = io.StringIO()
        with redirect_stdout(stream):
            output.emit_json({"a": 1})
        self.assertEqual(json.loads(stream.getvalue()), {"a": 1})

    def test_emit_error_plain_goes_to_stderr(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            output.emit_error("bad news", output.PLAIN)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("bad news", stderr.getvalue())

    def test_emit_error_json_is_documented_structure(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            output.emit_error("bad news", output.JSON, error_type="input")
        payload = json.loads(stdout.getvalue())
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"]["type"], "input")
        self.assertEqual(payload["error"]["message"], "bad news")


if __name__ == "__main__":
    unittest.main()
