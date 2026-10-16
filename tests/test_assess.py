"""Tests for `arsenal assess`: schema, source normalizers, and reporting."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from arsenal.assess import report, schema, sources
from arsenal.core.errors import (
    EXIT_FINDINGS,
    EXIT_OK,
    EXIT_USAGE,
    InputError,
)
from tests.support import run_cli


def finding(
    *,
    source: str = "src",
    category: str = "cat",
    severity: str = "high",
    target: object = "target",
    location: object = None,
    evidence: tuple[str, ...] = ("e",),
    origins: tuple[str, ...] = ("o",),
) -> dict[str, object]:
    return schema.make_finding(
        source=source,
        category=category,
        severity=severity,
        title="title",
        description="description",
        evidence=list(evidence),
        target=target,
        location=location,
        origins=list(origins),
    )


class SchemaTests(unittest.TestCase):
    def test_normalize_severity(self) -> None:
        self.assertEqual(schema.normalize_severity("HIGH"), "high")
        self.assertEqual(schema.normalize_severity("moderate"), "medium")
        self.assertEqual(schema.normalize_severity("nonsense"), "info")
        self.assertEqual(schema.normalize_severity(None), "info")

    def test_fingerprint_is_stable_and_specific(self) -> None:
        first = schema.fingerprint("a", "b", "t", "l")
        second = schema.fingerprint("a", "b", "t", "l")
        self.assertEqual(first, second)
        self.assertEqual(len(first), 16)
        self.assertNotEqual(first, schema.fingerprint("a", "b", "t", "other"))

    def test_make_finding_dedupes_evidence(self) -> None:
        built = finding(evidence=("x", "x", "y"))
        self.assertEqual(built["evidence"], ["x", "y"])
        self.assertEqual(built["origins"], ["o"])

    def test_dedupe_merges_evidence_and_origins(self) -> None:
        strong = finding(severity="critical", evidence=("a",), origins=("one",))
        weak = finding(severity="low", evidence=("b", "a"), origins=("two",))
        merged = schema.dedupe([strong, weak])
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["severity"], "critical")
        self.assertEqual(merged[0]["evidence"], ["a", "b"])
        self.assertEqual(merged[0]["origins"], ["one", "two"])

    def test_dedupe_keeps_distinct_findings(self) -> None:
        left = finding(category="left")
        right = finding(category="right")
        merged = schema.dedupe([left, right])
        self.assertEqual(len(merged), 2)

    def test_count_by_severity_covers_every_level(self) -> None:
        counts = schema.count_by_severity([finding(severity="high")])
        self.assertEqual(counts["high"], 1)
        self.assertEqual(counts["critical"], 0)
        self.assertEqual(set(counts), set(schema.SEVERITY_ORDER))

    def test_overall_none_and_high(self) -> None:
        self.assertEqual(schema.overall([]), "none")
        self.assertEqual(
            schema.overall([finding(severity="low"), finding(severity="high")]),
            "high",
        )

    def test_source_summaries(self) -> None:
        summaries = schema.source_summaries(
            [finding(source="a"), finding(source="a", severity="low")]
        )
        self.assertEqual(summaries[0]["source"], "a")
        self.assertEqual(summaries[0]["finding_count"], 2)

    def test_at_least(self) -> None:
        self.assertTrue(schema.at_least("high", "high"))
        self.assertTrue(schema.at_least("critical", "high"))
        self.assertFalse(schema.at_least("medium", "high"))
        self.assertFalse(schema.at_least("high", "none"))

    def test_filter_by_severity(self) -> None:
        visible, filtered = schema.filter_by_severity(
            [finding(severity="high"), finding(severity="info")], "high"
        )
        self.assertEqual(len(visible), 1)
        self.assertEqual(filtered, 1)


class SecretsSourceTests(unittest.TestCase):
    PAYLOAD = {
        "command": "secrets scan",
        "files_scanned": 3,
        "findings": [
            {
                "path": "/app/config.py",
                "line": 4,
                "column": 2,
                "rule": "aws-access-key",
                "severity": "high",
                "category": "confirmed",
                "description": "AWS access key id",
                "snippet": "AKIA…",
            },
            {
                "path": "/app/notes.txt",
                "line": 9,
                "column": 1,
                "rule": "high-entropy",
                "severity": "low",
                "category": "candidate",
                "description": "high entropy string",
                "snippet": None,
            },
        ],
    }

    def test_normalizes_findings(self) -> None:
        findings = sources.from_secrets(self.PAYLOAD, "secrets:x")
        self.assertEqual(len(findings), 2)
        confirmed = next(f for f in findings if f["category"] == "aws-access-key")
        self.assertEqual(confirmed["severity"], "high")
        self.assertEqual(confirmed["confidence"], "definite")
        self.assertEqual(confirmed["target"], "/app/config.py")
        self.assertEqual(confirmed["location"], "4:2")
        self.assertEqual(confirmed["origins"], ["secrets:x"])
        self.assertEqual(confirmed["evidence"], ["AKIA…"])
        candidate = next(f for f in findings if f["category"] == "high-entropy")
        self.assertEqual(candidate["confidence"], "heuristic")


class ArchiveSourceTests(unittest.TestCase):
    PAYLOAD = {
        "command": "archive inspect",
        "path": "evil.zip",
        "format": "zip",
        "issues": [
            {
                "name": "../etc/passwd",
                "issue": "path-traversal",
                "detail": "entry name contains '..' components",
            },
            {
                "name": "dup",
                "issue": "duplicate-name",
                "detail": "entry name repetition",
            },
        ],
        "nested_archives": [
            {"path": "outer!/inner.zip", "format": "zip", "depth": 1}
        ],
    }

    def test_normalizes_issues_and_nested(self) -> None:
        findings = sources.from_archive(self.PAYLOAD, "archive:x")
        categories = {f["category"]: f for f in findings}
        self.assertEqual(categories["path-traversal"]["severity"], "high")
        self.assertEqual(categories["path-traversal"]["confidence"], "definite")
        self.assertEqual(categories["duplicate-name"]["severity"], "info")
        self.assertEqual(categories["nested-archive"]["severity"], "info")
        self.assertEqual(categories["path-traversal"]["target"], "evil.zip")
        self.assertEqual(categories["path-traversal"]["location"], "../etc/passwd")


class FilesystemSourceTests(unittest.TestCase):
    def test_fs_info_permissions(self) -> None:
        payload = {
            "command": "fs info",
            "entries": [
                {
                    "path": "/tmp/open",
                    "mode": "0o100666",
                    "type": "file",
                    "owner": "root",
                    "group": "root",
                    "error": None,
                },
                {
                    "path": "/tmp/suid",
                    "mode": "0o104755",
                    "type": "file",
                    "owner": "root",
                    "group": "root",
                    "error": None,
                },
                {
                    "path": "/tmp/sticky",
                    "mode": "0o41777",
                    "type": "directory",
                    "owner": "root",
                    "group": "root",
                    "error": None,
                },
                {
                    "path": "/tmp/broken",
                    "mode": "0o120777",
                    "type": "symlink (broken)",
                    "owner": "root",
                    "group": "root",
                    "error": None,
                },
                {
                    "path": "/tmp/link",
                    "mode": "0o120777",
                    "type": "symlink",
                    "owner": "root",
                    "group": "root",
                    "error": None,
                },
                {"path": "/tmp/missing", "error": "No such file"},
            ],
        }
        findings = sources.from_fs_info(payload, "fs:x")
        by_path = {}
        for item in findings:
            by_path.setdefault(item["target"], set()).add(item["category"])
        self.assertIn("world-writable-file", by_path["/tmp/open"])
        self.assertIn("setuid", by_path["/tmp/suid"])
        # Sticky world-writable directories are not flagged as world-writable.
        self.assertNotIn("world-writable-directory", by_path.get("/tmp/sticky", set()))
        self.assertIn("broken-symlink", by_path["/tmp/broken"])
        # Symlink mode bits are meaningless and must not raise permission findings.
        self.assertNotIn("world-writable-file", by_path["/tmp/broken"])
        self.assertNotIn("/tmp/link", by_path)
        self.assertNotIn("/tmp/missing", by_path)

    def test_fs_type_flags_executables(self) -> None:
        payload = {
            "command": "fs type",
            "entries": [
                {
                    "path": "/tmp/a",
                    "detected": "ELF binary",
                    "mime": "application/x-executable",
                    "magic_hex": "7f454c46",
                },
                {
                    "path": "/tmp/b.png",
                    "detected": "PNG image",
                    "mime": "image/png",
                    "magic_hex": "89504e47",
                },
                {"path": "/tmp/missing", "error": "No such file"},
            ],
        }
        findings = sources.from_fs_type(payload, "fs:x")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["category"], "executable-content")
        self.assertEqual(findings[0]["target"], "/tmp/a")
        self.assertEqual(findings[0]["severity"], "info")


class NetworkSourceTests(unittest.TestCase):
    def test_http(self) -> None:
        payload = {
            "command": "http security",
            "url": "https://example.com/",
            "final_url": "https://example.com/",
            "final_scheme": "https",
            "status": 200,
            "findings": [
                {
                    "id": "missing-hsts",
                    "severity": "medium",
                    "title": "Missing HSTS",
                    "detail": "No Strict-Transport-Security header.",
                    "confidence": "heuristic",
                    "remediation": "Add HSTS.",
                }
            ],
        }
        findings = sources.from_http(payload, "http:x")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["category"], "missing-hsts")
        self.assertEqual(findings[0]["target"], "https://example.com/")
        self.assertEqual(findings[0]["origins"], ["http:x"])

    def test_tls(self) -> None:
        payload = {
            "command": "tls inspect",
            "host": "example.com",
            "port": 443,
            "verified": False,
            "findings": [
                {
                    "id": "certificate-unverified",
                    "severity": "high",
                    "title": "Certificate verification failed",
                    "detail": "self-signed",
                    "remediation": "use a trusted certificate",
                }
            ],
            "certificate": {"issuer": "CN", "subject": "CN"},
        }
        findings = sources.from_tls(payload, "tls:x")
        self.assertEqual(findings[0]["target"], "example.com:443")

    def test_surface(self) -> None:
        payload = {
            "command": "surface scan",
            "hostname": "host",
            "platform": {"system": "Linux"},
            "risks": [
                {
                    "id": "listener-all-interfaces",
                    "severity": "medium",
                    "title": "Exposed",
                    "detail": "0.0.0.0",
                    "remediation": "bind",
                    "confidence": "heuristic",
                    "target": "tcp://0.0.0.0:80",
                }
            ],
        }
        findings = sources.from_surface(payload, "surface:x")
        self.assertEqual(findings[0]["target"], "tcp://0.0.0.0:80")
        self.assertEqual(findings[0]["source_detail"]["hostname"], "host")


class DocumentTests(unittest.TestCase):
    def test_detects_command_structurally(self) -> None:
        self.assertEqual(sources.detect_command({"issues": []}), "archive inspect")
        self.assertEqual(sources.detect_command({"certificate": {}}), "tls inspect")
        self.assertEqual(
            sources.detect_command({"headers": {}, "findings": []}), "http security"
        )
        self.assertEqual(sources.detect_command({"listeners": {}}), "surface scan")
        self.assertEqual(
            sources.detect_command({"entries": [{"detected": "PNG image"}]}), "fs type"
        )
        self.assertEqual(sources.detect_command({"entries": []}), "fs info")
        self.assertEqual(
            sources.detect_command({"files_scanned": 1, "findings": []}),
            "secrets scan",
        )

    def test_from_document_unknown_raises(self) -> None:
        with self.assertRaises(ValueError):
            sources.from_document({"mystery": True}, "origin")

    def test_imported_assessment_keeps_id_and_origins(self) -> None:
        original = finding(origins=("first",))
        payload = {"command": "assessment", "findings": [original]}
        _, findings = sources.from_document(payload, "second")
        self.assertEqual(findings[0]["id"], original["id"])
        self.assertEqual(findings[0]["origins"], ["first", "second"])

    def test_load_document_rejects_non_object(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "list.json"
            path.write_text("[]", encoding="utf-8")
            with self.assertRaises(ValueError):
                sources.load_document(path)


class ReportBuildTests(unittest.TestCase):
    def test_build_aggregates_and_marks_incomplete(self) -> None:
        checks = [
            report.Check("ran", "secrets", report.RAN, "ok", [finding(severity="low")]),
            report.Check("bad", "archive", report.FAILED, "boom", []),
        ]
        payload = report.build(checks, fail_on="high", min_severity="info")
        self.assertFalse(payload["complete"])
        self.assertEqual(payload["finding_count"], 1)
        self.assertEqual(payload["severity_counts"]["low"], 1)
        self.assertEqual(payload["check_counts"]["failed"], 1)
        self.assertFalse(payload["failed"])

    def test_build_threshold(self) -> None:
        check = report.Check("x", "fs", report.RAN, "ok", [finding(severity="high")])
        self.assertTrue(report.build([check], fail_on="high")["failed"])
        self.assertFalse(report.build([check], fail_on="critical")["failed"])
        self.assertTrue(report.build([check], fail_on="critical", min_severity="info")["overall"] == "high")

    def test_skipped_check_is_not_a_success(self) -> None:
        checks = [
            report.Check("ran", "secrets", report.RAN, "ok", [finding(severity="low")]),
            report.Check("skip", "surface", report.SKIPPED, "disabled", []),
        ]
        payload = report.build(checks, fail_on="high", min_severity="info")
        self.assertFalse(payload["complete"])
        self.assertEqual(payload["check_counts"]["skipped"], 1)
        self.assertIn(report.SKIPPED, report.CHECK_STATUS_ORDER)

    def test_build_min_severity_filters(self) -> None:
        check = report.Check("x", "fs", report.RAN, "ok", [
            finding(severity="high", category="a"),
            finding(severity="info", category="b"),
        ])
        payload = report.build([check], fail_on="high", min_severity="high")
        self.assertEqual(payload["finding_count"], 1)
        self.assertEqual(payload["filtered_count"], 1)


class ReportRunTests(unittest.TestCase):
    def test_run_checks_captures_each_status(self) -> None:
        secrets_payload = {
            "command": "secrets scan",
            "files_scanned": 1,
            "finding_count": 0,
            "findings": [],
            "errors": [],
        }
        surface_payload = {
            "command": "surface scan",
            "ok": True,
            "supported": True,
            "hostname": "h",
            "interfaces": [],
            "listeners": {"ok": True, "sockets": []},
        }
        with mock.patch.object(
            report.secrets_scan, "collect", return_value=secrets_payload
        ):
            with mock.patch.object(
                report.fs_info, "collect", side_effect=InputError("nope")
            ):
                with mock.patch.object(
                    report.surface_inventory, "collect", return_value=surface_payload
                ):
                    with mock.patch.object(
                        report.surface_risks,
                        "assess",
                        return_value={"findings": []},
                    ):
                        checks = report.run_checks(
                            secrets_paths=["x"],
                            fs_paths=["y"],
                            surface=True,
                        )
        statuses = {check.name: check.status for check in checks}
        self.assertEqual(statuses["secrets:x"], report.RAN)
        self.assertEqual(statuses["fs:y"], report.FAILED)
        self.assertEqual(statuses["surface:scan"], report.RAN)

    def test_surface_unavailable_when_unsupported(self) -> None:
        payload = {"ok": False, "supported": False, "error": "not linux"}
        with mock.patch.object(
            report.surface_inventory, "collect", return_value=payload
        ):
            checks = report.run_checks(surface=True)
        self.assertEqual(checks[0].status, report.UNAVAILABLE)

    def test_parse_tls_target(self) -> None:
        default = report.tls_inspect.DEFAULT_PORT
        self.assertEqual(report.parse_tls_target("example.com"), ("example.com", default))
        self.assertEqual(report.parse_tls_target("example.com:8443"), ("example.com", 8443))
        self.assertEqual(report.parse_tls_target("example.com:notaport"), ("example.com:notaport", default))

    def test_tls_check_reports_verification(self) -> None:
        payload = {
            "ok": True,
            "host": "example.com",
            "port": 443,
            "verified": False,
            "findings": [
                {
                    "id": "certificate-unverified",
                    "severity": "high",
                    "title": "t",
                    "detail": "d",
                    "remediation": "r",
                }
            ],
            "certificate": {},
        }
        with mock.patch.object(report.tls_inspect, "inspect", return_value=payload):
            checks = report.run_checks(tls_targets=["example.com"])
        self.assertEqual(checks[0].status, report.RAN)
        self.assertIn("UNVERIFIED", checks[0].detail)
        self.assertEqual(checks[0].findings[0]["category"], "certificate-unverified")

    def test_http_failure_is_a_failed_check(self) -> None:
        payload = {
            "ok": False,
            "error": "connection refused",
            "error_kind": "connection",
            "findings": [],
        }
        with mock.patch.object(
            report.http_security, "analyze", return_value=payload
        ):
            checks = report.run_checks(http_urls=["http://example.com/"])
        self.assertEqual(checks[0].status, report.FAILED)
        self.assertIn("connection refused", checks[0].detail)

    def test_import_failure_is_recorded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "missing.json"
            checks = report.run_checks(from_paths=[str(path)])
        self.assertEqual(checks[0].status, report.FAILED)

    def test_import_carries_non_success_checks(self) -> None:
        document = {
            "command": "assessment",
            "severity_counts": {},
            "findings": [],
            "checks": [
                {"name": "a", "source": "fs", "status": "failed", "detail": "boom"},
                {"name": "b", "source": "fs", "status": "ran", "detail": "ok"},
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            checks = report.run_checks(from_paths=[str(path)])
        statuses = {check.name: check.status for check in checks}
        self.assertEqual(statuses[f"import:{path}"], report.IMPORTED)
        self.assertEqual(statuses[f"import:{path}:a"], report.FAILED)
        self.assertNotIn(f"import:{path}:b", statuses)


class AssessCliTests(unittest.TestCase):
    def _import_document(self, directory: str, document: dict) -> str:
        path = Path(directory) / "result.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return str(path)

    def test_requires_a_selection(self) -> None:
        code, _, stderr = run_cli(["assess"])
        self.assertEqual(code, EXIT_USAGE)
        self.assertIn("no checks selected", stderr)

    def test_secrets_import_json(self) -> None:
        document = {
            "command": "secrets scan",
            "files_scanned": 1,
            "findings": [
                {
                    "path": "a.py",
                    "line": 1,
                    "column": 1,
                    "rule": "private-key",
                    "severity": "high",
                    "category": "confirmed",
                    "description": "private key",
                    "snippet": "-----BEGIN",
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            source = self._import_document(tmp, document)
            code, stdout, _ = run_cli(["assess", "--from", source, "-o", "json"])
        self.assertEqual(code, EXIT_FINDINGS)
        payload = json.loads(stdout)
        self.assertEqual(payload["overall"], "high")
        self.assertEqual(payload["checks"][0]["status"], "imported")
        self.assertIn(f"import:{source}", payload["findings"][0]["origins"])

    def test_fs_permissions_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "open.txt"
            target.write_text("data", encoding="utf-8")
            os.chmod(target, 0o666)
            code, stdout, _ = run_cli(
                ["assess", "--fs", str(target), "--fail-on", "low", "-o", "json"]
            )
        self.assertEqual(code, EXIT_FINDINGS)
        payload = json.loads(stdout)
        self.assertTrue(payload["updated"] if False else payload["finding_count"] >= 1)
        self.assertTrue(
            any(item["category"] == "world-writable-file" for item in payload["findings"])
        )

    def test_no_finding_exit_ok(self) -> None:
        document = {"command": "secrets scan", "files_scanned": 1, "findings": []}
        with tempfile.TemporaryDirectory() as tmp:
            source = self._import_document(tmp, document)
            code, stdout, _ = run_cli(["assess", "--from", source, "-o", "json"])
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertTrue(payload["complete"])

    def test_unimportable_document_marks_incomplete(self) -> None:
        document = {"mystery": True}
        with tempfile.TemporaryDirectory() as tmp:
            source = self._import_document(tmp, document)
            code, stdout, _ = run_cli(["assess", "--from", source, "-o", "json"])
        # The report is produced; the failed check keeps "complete" false.
        self.assertIn(code, (EXIT_OK, EXIT_FINDINGS))
        payload = json.loads(stdout)
        self.assertFalse(payload["complete"])
        self.assertEqual(payload["check_counts"]["failed"], 1)

    def test_min_severity_hides_low_findings(self) -> None:
        document = {
            "command": "secrets scan",
            "files_scanned": 1,
            "findings": [
                {
                    "path": "a.py",
                    "line": 1,
                    "column": 1,
                    "rule": "entropy",
                    "severity": "low",
                    "category": "candidate",
                    "description": "entropy",
                    "snippet": "x",
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            source = self._import_document(tmp, document)
            code, stdout, _ = run_cli(
                ["assess", "--from", source, "--min-severity", "high", "-o", "json"]
            )
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertEqual(payload["finding_count"], 0)
        self.assertEqual(payload["filtered_count"], 1)


if __name__ == "__main__":
    unittest.main()
