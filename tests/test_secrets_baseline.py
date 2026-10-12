from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from arsenal.core.errors import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, EXIT_USAGE, InputError
from arsenal.secrets import scan as secrets_scan
from tests.support import run_cli

AWS_KEY = ('AKIAIOSFODNN' + '7EXAMPLE')
AWS_KEY_2 = ('AKIA01234567' + '89ABCDEF')
PASSWORD = ('hunter2-very' + '-long')


def _write(tmp: Path, name: str, content: str) -> Path:
    path = tmp / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _repo(tmp: Path) -> Path:
    repo = tmp / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    return repo


def _allowlist_doc(rules: list[dict]) -> dict:
    return {"version": 1, "kind": "arsenal-secrets-allowlist", "rules": rules}


class BaselineWriteTests(unittest.TestCase):
    def test_update_baseline_writes_versioned_document(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            baseline = Path(td) / "baseline.json"
            payload = secrets_scan.collect(repo, update_baseline=baseline)
            self.assertEqual(payload["baseline_entry_count"], 1)
            self.assertEqual(payload["baseline_written"], str(baseline))
            document = json.loads(baseline.read_text(encoding="utf-8"))
            self.assertEqual(document["version"], 1)
            self.assertEqual(document["kind"], "arsenal-secrets-baseline")
            self.assertEqual(len(document["findings"]), 1)
            entry = document["findings"][0]
            self.assertEqual(entry["rule"], "aws-access-key")
            self.assertTrue(secrets_scan._valid_fingerprint(entry["fingerprint"]))

    def test_baseline_file_never_contains_secret_values(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            baseline = Path(td) / "baseline.json"
            secrets_scan.collect(repo, update_baseline=baseline)
            content = baseline.read_text(encoding="utf-8")
            self.assertNotIn(AWS_KEY, content)
            self.assertNotIn(PASSWORD, content)
            document = json.loads(content)
            for entry in document["findings"]:
                self.assertTrue(secrets_scan._valid_fingerprint(entry["fingerprint"]))

    def test_update_baseline_creates_missing_parent_directories(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            baseline = Path(td) / "nested" / "dirs" / "baseline.json"
            secrets_scan.collect(repo, update_baseline=baseline)
            self.assertTrue(baseline.exists())

    def test_update_baseline_does_not_suppress_initial_scan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            baseline = Path(td) / "baseline.json"
            payload = secrets_scan.collect(
                repo, update_baseline=baseline, fail_on="high"
            )
            self.assertEqual(payload["new_count"], 1)
            self.assertEqual(payload["finding_count"], 1)
            self.assertTrue(payload["failed"])

    def test_baseline_entry_sorting_is_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "a.py", f"key = '{AWS_KEY}'\n")
            _write(repo, "b.py", f"secret = '{PASSWORD}'\n")
            first = Path(td) / "base1.json"
            second = Path(td) / "base2.json"
            secrets_scan.collect(repo, update_baseline=first)
            secrets_scan.collect(repo, update_baseline=second)
            doc1 = json.loads(first.read_text(encoding="utf-8"))
            doc2 = json.loads(second.read_text(encoding="utf-8"))
            self.assertEqual(doc1["findings"], doc2["findings"])

    def test_atomic_baseline_write_failure_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            baseline = Path(td) / "nested" / "baseline.json"
            with mock.patch(
                "arsenal.secrets.scan.os.replace", side_effect=OSError("disk full")
            ):
                with self.assertRaises(InputError):
                    secrets_scan.collect(repo, update_baseline=baseline)
            self.assertFalse(baseline.exists())
            leftovers = list(
                (Path(td) / "nested").glob(f".{baseline.name}.*.tmp")
            )
            self.assertEqual(leftovers, [])


class BaselineComparisonTests(unittest.TestCase):
    def test_unchanged_scan_reports_only_known(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            baseline = Path(td) / "baseline.json"
            secrets_scan.collect(repo, update_baseline=baseline)
            payload = secrets_scan.collect(repo, baseline=baseline)
            self.assertEqual(payload["new_count"], 0)
            self.assertEqual(payload["known_count"], 1)
            self.assertEqual(payload["resolved_count"], 0)
            self.assertEqual(payload["findings"], [])
            self.assertFalse(payload["failed"])

    def test_new_finding_detected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            baseline = Path(td) / "baseline.json"
            secrets_scan.collect(repo, update_baseline=baseline)
            _write(repo, "app.py", (("key = '") + str(AWS_KEY) + ("'\npass" + "word = '") + str(PASSWORD) + ("'\n")))
            payload = secrets_scan.collect(repo, baseline=baseline)
            self.assertEqual(payload["new_count"], 1)
            self.assertEqual(payload["known_count"], 1)
            self.assertEqual(payload["resolved_count"], 0)
            self.assertEqual(payload["findings"][0]["rule"], "password-assignment")

    def test_resolved_finding_detected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", (("key = '") + str(AWS_KEY) + ("'\npass" + "word = '") + str(PASSWORD) + ("'\n")))
            baseline = Path(td) / "baseline.json"
            secrets_scan.collect(repo, update_baseline=baseline)
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            payload = secrets_scan.collect(repo, baseline=baseline)
            self.assertEqual(payload["new_count"], 0)
            self.assertEqual(payload["known_count"], 1)
            self.assertEqual(payload["resolved_count"], 1)
            self.assertEqual(payload["resolved"][0]["rule"], "password-assignment")
            self.assertFalse(payload["failed"])

    def test_line_move_is_not_a_new_finding(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            baseline = Path(td) / "baseline.json"
            secrets_scan.collect(repo, update_baseline=baseline)
            moved = "\n\n\n\n" + f"key = '{AWS_KEY}'\n"
            _write(repo, "app.py", moved)
            payload = secrets_scan.collect(repo, baseline=baseline)
            self.assertEqual(payload["new_count"], 0)
            self.assertEqual(payload["known_count"], 1)
            self.assertEqual(payload["resolved_count"], 0)

    def test_same_name_in_different_dirs_stays_distinct(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "src/app.py", f"key = '{AWS_KEY}'\n")
            _write(repo, "tests/app.py", f"key = '{AWS_KEY_2}'\n")
            baseline = Path(td) / "baseline.json"
            secrets_scan.collect(repo, update_baseline=baseline)
            (repo / "tests" / "app.py").unlink()
            payload = secrets_scan.collect(repo, baseline=baseline)
            self.assertEqual(payload["new_count"], 0)
            self.assertEqual(payload["known_count"], 1)
            self.assertEqual(payload["resolved_count"], 1)
            self.assertEqual(payload["resolved"][0]["path"], "tests/app.py")

    def test_fingerprints_stable_across_repeated_scans(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "src/app.py", (("key = '") + str(AWS_KEY) + ("'\npass" + "word = '") + str(PASSWORD) + ("'\n")))
            first = secrets_scan.collect(repo)
            second = secrets_scan.collect(repo)
            fps1 = [f["fingerprint"] for f in first["findings"]]
            fps2 = [f["fingerprint"] for f in second["findings"]]
            self.assertEqual(fps1, fps2)
            self.assertEqual(len(set(fps1)), len(fps1))

    def test_fingerprints_stable_across_different_roots(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo1 = _repo(root)
            _write(repo1, "src/app.py", f"key = '{AWS_KEY}'\n")
            baseline = root / "baseline.json"
            secrets_scan.collect(repo1, update_baseline=baseline)
            repo2 = root / "different-location"
            _write(repo2, "src/app.py", f"key = '{AWS_KEY}'\n")
            payload = secrets_scan.collect(repo2, baseline=baseline)
            self.assertEqual(payload["new_count"], 0)
            self.assertEqual(payload["known_count"], 1)
            document = json.loads(baseline.read_text(encoding="utf-8"))
            self.assertEqual(document["findings"][0]["path"], "src/app.py")

    def test_relative_paths_use_forward_slashes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "src/deep/app.py", f"key = '{AWS_KEY}'\n")
            baseline = Path(td) / "baseline.json"
            payload = secrets_scan.collect(repo, update_baseline=baseline)
            self.assertEqual(payload["findings"][0]["rel_path"], "src/deep/app.py")
            document = json.loads(baseline.read_text(encoding="utf-8"))
            self.assertEqual(document["findings"][0]["path"], "src/deep/app.py")
            self.assertNotIn("\\", document["findings"][0]["path"])


class BaselineValidationTests(unittest.TestCase):
    def test_malformed_baseline_json_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            baseline = Path(td) / "baseline.json"
            baseline.write_text("{not json", encoding="utf-8")
            with self.assertRaisesRegex(InputError, "malformed baseline"):
                secrets_scan.collect(repo, baseline=baseline)

    def test_unsupported_baseline_version_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            baseline = Path(td) / "baseline.json"
            baseline.write_text(
                json.dumps({"version": 2, "kind": "arsenal-secrets-baseline", "findings": []}),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(InputError, "unsupported baseline version"):
                secrets_scan.collect(repo, baseline=baseline)

    def test_invalid_baseline_kind_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            baseline = Path(td) / "baseline.json"
            baseline.write_text(
                json.dumps({"version": 1, "kind": "not-a-baseline", "findings": []}),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(InputError, "invalid baseline kind"):
                secrets_scan.collect(repo, baseline=baseline)

    def test_baseline_findings_must_be_a_list(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            baseline = Path(td) / "baseline.json"
            baseline.write_text(
                json.dumps({"version": 1, "kind": "arsenal-secrets-baseline", "findings": {}}),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(InputError, "must be a list"):
                secrets_scan.collect(repo, baseline=baseline)

    def test_baseline_entry_missing_fingerprint_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            baseline = Path(td) / "baseline.json"
            baseline.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "kind": "arsenal-secrets-baseline",
                        "findings": [{"rule": "aws-access-key", "path": "app.py"}],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(InputError, "invalid 'fingerprint'"):
                secrets_scan.collect(repo, baseline=baseline)

    def test_missing_baseline_file_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            baseline = Path(td) / "missing.json"
            with self.assertRaisesRegex(InputError, "cannot read baseline"):
                secrets_scan.collect(repo, baseline=baseline)

    def test_baseline_and_update_baseline_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            baseline = Path(td) / "baseline.json"
            with self.assertRaisesRegex(InputError, "not both"):
                secrets_scan.collect(
                    repo, baseline=baseline, update_baseline=baseline
                )


class AllowlistTests(unittest.TestCase):
    def test_allowlist_suppresses_matching_finding(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "fixtures/sample.py", f"key = '{AWS_KEY}'\n")
            allowlist = Path(td) / "allowlist.json"
            allowlist.write_text(
                json.dumps(
                    _allowlist_doc(
                        [
                            {
                                "rule": "aws-access-key",
                                "path": "fixtures/sample.py",
                                "reason": "documented AWS example key",
                            }
                        ]
                    )
                ),
                encoding="utf-8",
            )
            payload = secrets_scan.collect(repo, allowlist=allowlist)
            self.assertEqual(payload["new_count"], 0)
            self.assertEqual(payload["allowlisted_count"], 1)
            self.assertEqual(payload["findings"], [])
            self.assertEqual(payload["allowlisted"][0]["reason"], "documented AWS example key")
            self.assertFalse(payload["failed"])

    def test_allowlist_rule_mismatch_not_suppressed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            allowlist = Path(td) / "allowlist.json"
            allowlist.write_text(
                json.dumps(
                    _allowlist_doc(
                        [
                            {
                                "rule": "password-assignment",
                                "path": "app.py",
                                "reason": "wrong rule",
                            }
                        ]
                    )
                ),
                encoding="utf-8",
            )
            payload = secrets_scan.collect(repo, allowlist=allowlist)
            self.assertEqual(payload["new_count"], 1)
            self.assertEqual(payload["allowlisted_count"], 0)

    def test_allowlist_path_mismatch_not_suppressed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            allowlist = Path(td) / "allowlist.json"
            allowlist.write_text(
                json.dumps(
                    _allowlist_doc(
                        [
                            {
                                "rule": "aws-access-key",
                                "path": "other.py",
                                "reason": "wrong path",
                            }
                        ]
                    )
                ),
                encoding="utf-8",
            )
            payload = secrets_scan.collect(repo, allowlist=allowlist)
            self.assertEqual(payload["new_count"], 1)
            self.assertEqual(payload["allowlisted_count"], 0)

    def test_allowlist_path_pattern_matches(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "fixtures/deep/sample.py", f"key = '{AWS_KEY}'\n")
            allowlist = Path(td) / "allowlist.json"
            allowlist.write_text(
                json.dumps(
                    _allowlist_doc(
                        [
                            {
                                "rule": "aws-access-key",
                                "path": "fixtures/*",
                                "reason": "all fixture files",
                            }
                        ]
                    )
                ),
                encoding="utf-8",
            )
            payload = secrets_scan.collect(repo, allowlist=allowlist)
            self.assertEqual(payload["new_count"], 0)
            self.assertEqual(payload["allowlisted_count"], 1)

    def test_allowlist_line_constraint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"other = 1\nkey = '{AWS_KEY}'\n")
            allowlist = Path(td) / "allowlist.json"
            allowlist.write_text(
                json.dumps(
                    _allowlist_doc(
                        [
                            {
                                "rule": "aws-access-key",
                                "path": "app.py",
                                "line": 2,
                                "reason": "example key on line 2",
                            }
                        ]
                    )
                ),
                encoding="utf-8",
            )
            payload = secrets_scan.collect(repo, allowlist=allowlist)
            self.assertEqual(payload["new_count"], 0)
            self.assertEqual(payload["allowlisted_count"], 1)
            _write(repo, "app.py", f"key = '{AWS_KEY}'\nother = 1\n")
            payload = secrets_scan.collect(repo, allowlist=allowlist)
            self.assertEqual(payload["new_count"], 1)
            self.assertEqual(payload["allowlisted_count"], 0)

    def test_allowlist_malformed_json_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            allowlist = Path(td) / "allowlist.json"
            allowlist.write_text("nope", encoding="utf-8")
            with self.assertRaisesRegex(InputError, "malformed allowlist"):
                secrets_scan.collect(repo, allowlist=allowlist)

    def test_allowlist_unsupported_version_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            allowlist = Path(td) / "allowlist.json"
            allowlist.write_text(
                json.dumps({** _allowlist_doc([]), "version": 2}),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(InputError, "unsupported allowlist version"):
                secrets_scan.collect(repo, allowlist=allowlist)

    def test_allowlist_missing_required_fields_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            cases = [
                {"rule": "aws-access-key", "path": "app.py"},
                {"rule": "aws-access-key", "reason": "no path"},
                {"path": "app.py", "reason": "no rule"},
            ]
            for index, rule in enumerate(cases):
                allowlist = Path(td) / f"allowlist-{index}.json"
                allowlist.write_text(
                    json.dumps(_allowlist_doc([rule])), encoding="utf-8"
                )
                with self.assertRaises(InputError):
                    secrets_scan.collect(repo, allowlist=allowlist)

    def test_allowlist_wildcard_only_path_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            allowlist = Path(td) / "allowlist.json"
            allowlist.write_text(
                json.dumps(
                    _allowlist_doc(
                        [
                            {
                                "rule": "aws-access-key",
                                "path": "*",
                                "reason": "suppress everything",
                            }
                        ]
                    )
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(InputError, "every path"):
                secrets_scan.collect(repo, allowlist=allowlist)

    def test_allowlist_global_rule_id_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            allowlist = Path(td) / "allowlist.json"
            allowlist.write_text(
                json.dumps(
                    _allowlist_doc(
                        [{"rule": "*", "path": "app.py", "reason": "all rules"}]
                    )
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(InputError, "global rule id"):
                secrets_scan.collect(repo, allowlist=allowlist)

    def test_invalid_rule_rejects_whole_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            allowlist = Path(td) / "allowlist.json"
            allowlist.write_text(
                json.dumps(
                    _allowlist_doc(
                        [
                            {"rule": "aws-access-key", "path": "app.py", "reason": "ok"},
                            {"rule": "password-assignment", "reason": "missing path"},
                        ]
                    )
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(InputError, "rules\\[1\\]"):
                secrets_scan.collect(repo, allowlist=allowlist)

    def test_allowlist_invalid_line_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            allowlist = Path(td) / "allowlist.json"
            allowlist.write_text(
                json.dumps(
                    _allowlist_doc(
                        [
                            {
                                "rule": "aws-access-key",
                                "path": "app.py",
                                "line": 0,
                                "reason": "bad line",
                            }
                        ]
                    )
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(InputError, "invalid 'line'"):
                secrets_scan.collect(repo, allowlist=allowlist)

    def test_allowlist_never_contains_secret_values(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            allowlist = Path(td) / "allowlist.json"
            allowlist.write_text(
                json.dumps(
                    _allowlist_doc(
                        [
                            {
                                "rule": "aws-access-key",
                                "path": "app.py",
                                "reason": "documented example key",
                            }
                        ]
                    )
                ),
                encoding="utf-8",
            )
            self.assertNotIn(AWS_KEY, allowlist.read_text(encoding="utf-8"))


class InteractionTests(unittest.TestCase):
    def test_baseline_allowlist_and_severity_interact(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _repo(root)
            _write(repo, "a.py", f"key = '{AWS_KEY}'\n")
            _write(repo, "b.py", (('pass' + "word = '") + str(PASSWORD) + ("'\n")))
            baseline = root / "baseline.json"
            secrets_scan.collect(repo, update_baseline=baseline)
            allowlist = root / "allowlist.json"
            allowlist.write_text(
                json.dumps(
                    _allowlist_doc(
                        [
                            {
                                "rule": "password-assignment",
                                "path": "b.py",
                                "line": 3,
                                "reason": "example password on line 3",
                            }
                        ]
                    )
                ),
                encoding="utf-8",
            )
            _write(
                repo,
                "b.py",
                (('pass' + "word = '") + str(PASSWORD) + ("'\npass" + "word = '") + str(PASSWORD) + ("'\npass" + "word = '") + str(PASSWORD) + ("'\n")),
            )
            payload = secrets_scan.collect(
                repo,
                baseline=baseline,
                allowlist=allowlist,
                min_severity="high",
                fail_on="high",
            )
            self.assertEqual(payload["known_count"], 2)
            self.assertEqual(payload["allowlisted_count"], 1)
            self.assertEqual(payload["new_count"], 1)
            self.assertEqual(payload["findings"], [])
            self.assertEqual(payload["filtered_count"], 1)
            self.assertFalse(payload["failed"])

    def test_fail_on_applies_only_to_new_findings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _repo(root)
            _write(repo, "a.py", f"key = '{AWS_KEY}'\n")
            baseline = root / "baseline.json"
            secrets_scan.collect(repo, update_baseline=baseline)
            payload = secrets_scan.collect(repo, baseline=baseline, fail_on="high")
            self.assertFalse(payload["failed"])
            _write(repo, "a.py", f"key = '{AWS_KEY}'\ntoken = '{AWS_KEY_2}'\n")
            payload = secrets_scan.collect(repo, baseline=baseline, fail_on="high")
            self.assertTrue(payload["failed"])
            self.assertEqual(payload["new_count"], 1)

    def test_allowlisted_finding_does_not_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            allowlist = Path(td) / "allowlist.json"
            allowlist.write_text(
                json.dumps(
                    _allowlist_doc(
                        [
                            {
                                "rule": "aws-access-key",
                                "path": "app.py",
                                "reason": "documented example",
                            }
                        ]
                    )
                ),
                encoding="utf-8",
            )
            payload = secrets_scan.collect(repo, allowlist=allowlist, fail_on="high")
            self.assertFalse(payload["failed"])
            self.assertEqual(payload["new_count"], 0)

    def test_fingerprint_parity_with_baseline_entries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _repo(root)
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            baseline = root / "baseline.json"
            payload = secrets_scan.collect(repo, update_baseline=baseline)
            fingerprint = payload["findings"][0]["fingerprint"]
            document = json.loads(baseline.read_text(encoding="utf-8"))
            self.assertEqual(document["findings"][0]["fingerprint"], fingerprint)


class BaselineCliTests(unittest.TestCase):
    def test_cli_update_baseline_writes_and_preserves_exit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            baseline = Path(td) / "baseline.json"
            code, stdout, _ = run_cli(
                [
                    "secrets", "scan", str(repo),
                    "--update-baseline", str(baseline),
                    "--format", "json",
                ]
            )
            self.assertEqual(code, EXIT_FINDINGS)
            payload = json.loads(stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["baseline_written"], str(baseline))
            self.assertEqual(payload["baseline_entry_count"], 1)
            self.assertEqual(payload["new_count"], 1)
            self.assertNotIn(AWS_KEY, stdout)
            document = json.loads(baseline.read_text(encoding="utf-8"))
            self.assertNotIn(AWS_KEY, baseline.read_text(encoding="utf-8"))
            self.assertEqual(document["version"], 1)

    def test_cli_baseline_known_high_exits_ok(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            baseline = Path(td) / "baseline.json"
            secrets_scan.collect(repo, update_baseline=baseline)
            code, stdout, _ = run_cli(
                ["secrets", "scan", str(repo), "--baseline", str(baseline), "--format", "json"]
            )
            self.assertEqual(code, EXIT_OK)
            payload = json.loads(stdout)
            self.assertEqual(payload["new_count"], 0)
            self.assertEqual(payload["known_count"], 1)
            self.assertEqual(payload["resolved_count"], 0)
            self.assertEqual(payload["findings"], [])
            self.assertNotIn(AWS_KEY, stdout)

    def test_cli_baseline_new_high_exits_findings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            baseline = Path(td) / "baseline.json"
            secrets_scan.collect(repo, update_baseline=baseline)
            _write(repo, "app.py", f"key = '{AWS_KEY}'\ntoken = '{AWS_KEY_2}'\n")
            code, stdout, _ = run_cli(
                ["secrets", "scan", str(repo), "--baseline", str(baseline), "--format", "json"]
            )
            self.assertEqual(code, EXIT_FINDINGS)
            payload = json.loads(stdout)
            self.assertEqual(payload["new_count"], 1)
            self.assertEqual(payload["known_count"], 1)
            self.assertNotIn(AWS_KEY_2, stdout)

    def test_cli_resolved_only_scan_exits_ok(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            baseline = Path(td) / "baseline.json"
            secrets_scan.collect(repo, update_baseline=baseline)
            (repo / "app.py").unlink()
            code, stdout, _ = run_cli(
                ["secrets", "scan", str(repo), "--baseline", str(baseline), "--format", "json"]
            )
            self.assertEqual(code, EXIT_OK)
            payload = json.loads(stdout)
            self.assertEqual(payload["new_count"], 0)
            self.assertEqual(payload["resolved_count"], 1)

    def test_cli_allowlisted_high_exits_ok(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            allowlist = Path(td) / "allowlist.json"
            allowlist.write_text(
                json.dumps(
                    _allowlist_doc(
                        [
                            {
                                "rule": "aws-access-key",
                                "path": "app.py",
                                "reason": "documented example",
                            }
                        ]
                    )
                ),
                encoding="utf-8",
            )
            code, stdout, _ = run_cli(
                ["secrets", "scan", str(repo), "--allowlist", str(allowlist), "--format", "json"]
            )
            self.assertEqual(code, EXIT_OK)
            payload = json.loads(stdout)
            self.assertEqual(payload["allowlisted_count"], 1)
            self.assertEqual(payload["new_count"], 0)
            self.assertNotIn(AWS_KEY, stdout)

    def test_cli_malformed_baseline_exits_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            baseline = Path(td) / "baseline.json"
            baseline.write_text("{broken", encoding="utf-8")
            code, stdout, _ = run_cli(
                ["secrets", "scan", str(repo), "--baseline", str(baseline), "--format", "json"]
            )
            self.assertEqual(code, EXIT_ERROR)
            payload = json.loads(stdout)
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["error"]["type"], "input")
            self.assertIn("malformed baseline", payload["error"]["message"])

    def test_cli_baseline_update_conflict_exits_usage(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            baseline = Path(td) / "baseline.json"
            code, _, stderr = run_cli(
                [
                    "secrets", "scan", str(repo),
                    "--baseline", str(baseline),
                    "--update-baseline", str(baseline),
                ]
            )
            self.assertEqual(code, EXIT_USAGE)
            self.assertIn("not allowed with", stderr)

    def test_cli_terminal_output_shows_allowlist_suppression(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _repo(Path(td))
            _write(repo, "app.py", f"key = '{AWS_KEY}'\n")
            allowlist = Path(td) / "allowlist.json"
            allowlist.write_text(
                json.dumps(
                    _allowlist_doc(
                        [
                            {
                                "rule": "aws-access-key",
                                "path": "app.py",
                                "reason": "documented example key",
                            }
                        ]
                    )
                ),
                encoding="utf-8",
            )
            code, stdout, _ = run_cli(
                ["secrets", "scan", str(repo), "--allowlist", str(allowlist)]
            )
            self.assertEqual(code, EXIT_OK)
            self.assertIn("Allowlisted (suppressed): 1", stdout)
            self.assertIn("documented example key", stdout)
            self.assertNotIn(AWS_KEY, stdout)


if __name__ == "__main__":
    unittest.main()