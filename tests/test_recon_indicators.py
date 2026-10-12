"""Tests for `arsenal recon indicators`."""

from __future__ import annotations

import unittest

from arsenal.recon import indicators


class IndicatorsCoreTests(unittest.TestCase):
    def test_extracts_all_categories(self) -> None:
        text = (
            "mail admin@example.com from 192.0.2.10 or 192.0.2.11; "
            "see https://test.example.com/a?b=1 and http://sub.example.com/"
        )
        found = indicators.extract(text)
        self.assertEqual(found["ipv4"], ["192.0.2.10", "192.0.2.11"])
        self.assertIn("example.com", found["domains"])
        self.assertIn("test.example.com", found["domains"])
        self.assertIn("admin@example.com", found["emails"])
        self.assertIn("https://test.example.com/a?b=1", found["urls"])
        self.assertIn("http://sub.example.com/", found["urls"])

    def test_results_are_sorted_and_deduplicated(self) -> None:
        found = indicators.extract("192.0.2.9 192.0.2.1 192.0.2.9")
        self.assertEqual(found["ipv4"], ["192.0.2.1", "192.0.2.9"])

    def test_invalid_ipv4_is_skipped(self) -> None:
        found = indicators.extract("999.999.999.999")
        self.assertEqual(found["ipv4"], [])

    def test_invalid_domain_is_skipped(self) -> None:
        found = indicators.extract("not_a_domain")
        self.assertEqual(found["domains"], [])

    def test_empty_text(self) -> None:
        found = indicators.extract("")
        self.assertEqual(found, {"ipv4": [], "domains": [], "urls": [], "emails": []})

    def test_collect_counts(self) -> None:
        payload = indicators.collect("192.0.2.1 admin@example.com", "stdin")
        self.assertEqual(payload["counts"]["ipv4"], 1)
        self.assertEqual(payload["counts"]["emails"], 1)
        self.assertEqual(payload["counts"]["domains"], 1)
        self.assertEqual(payload["total"], 3)
        self.assertEqual(payload["source"], "stdin")


if __name__ == "__main__":
    unittest.main()
