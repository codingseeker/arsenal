"""Tests for listening socket collection via ss."""

from __future__ import annotations

import subprocess
import unittest
from unittest import mock

from arsenal.linux import listening

SAMPLE_OUTPUT = (
    "Netid    State    Recv-Q  Send-Q  Local Address:Port  Peer Address:Port  Process\n"
    'tcp      LISTEN   0       4096    0.0.0.0:22          0.0.0.0:*          '
    'users:(("sshd",pid=1234,fd=3))\n'
    'udp      UNCONN   0       0       [::]:5353           [::]:*             '
    'users:(("avahi",pid=456,fd=20))\n'
)


def fake_completed(
    returncode: int = 0, stdout: str = "", stderr: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=["ss", "-tulnp"],
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


class SplitLocalTests(unittest.TestCase):
    def test_ipv4(self) -> None:
        self.assertEqual(listening.split_local("0.0.0.0:22"), ("0.0.0.0", "22"))

    def test_ipv6_brackets(self) -> None:
        self.assertEqual(listening.split_local("[::]:5353"), ("::", "5353"))

    def test_star(self) -> None:
        self.assertEqual(listening.split_local("*:80"), ("*", "80"))

    def test_bare_value(self) -> None:
        self.assertEqual(listening.split_local("garbage"), (None, None))


class ParseProcessTests(unittest.TestCase):
    def test_empty_field_is_none(self) -> None:
        self.assertIsNone(listening.parse_process(""))

    def test_parses_process(self) -> None:
        field = 'users:(("sshd",pid=1234,fd=3))'
        self.assertEqual(listening.parse_process(field), {"name": "sshd", "pid": 1234})

    def test_garbage_field_is_none(self) -> None:
        self.assertIsNone(listening.parse_process("users:((broken"))


class ParseOutputTests(unittest.TestCase):
    def test_parses_full_output(self) -> None:
        sockets = listening.parse_ss_output(SAMPLE_OUTPUT)
        self.assertEqual(len(sockets), 2)
        self.assertEqual(sockets[0]["protocol"], "tcp")
        self.assertEqual(sockets[0]["local"], {"address": "0.0.0.0", "port": "22"})
        self.assertEqual(sockets[0]["process"], {"name": "sshd", "pid": 1234})
        self.assertEqual(sockets[1]["protocol"], "udp")

    def test_header_only_is_empty(self) -> None:
        self.assertEqual(listening.parse_ss_output("Netid State Recv-Q Send-Q\n"), [])

    def test_missing_process_column_is_unavailable(self) -> None:
        text = (
            "Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
            "tcp   LISTEN 0      4096    127.0.0.1:22   0.0.0.0:*\n"
        )
        sockets = listening.parse_ss_output(text)
        self.assertEqual(len(sockets), 1)
        self.assertIsNone(sockets[0]["process"])

    def test_malformed_lines_are_skipped(self) -> None:
        text = (
            "Netid State Recv-Q Send-Q Local Address:Port\n"
            "tcp   LISTEN only-three-fields\n"
            "tcp   LISTEN 0 4096 no-colon-here 0.0.0.0:*\n"
            'tcp   LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n'
        )
        sockets = listening.parse_ss_output(text)
        self.assertEqual(len(sockets), 1)
        self.assertEqual(sockets[0]["local"]["address"], "0.0.0.0")

    def test_scope_id_is_preserved(self) -> None:
        text = (
            "Netid State Recv-Q Send-Q Local Address:Port\n"
            "udp   UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*\n"
        )
        sockets = listening.parse_ss_output(text)
        self.assertEqual(sockets[0]["local"]["address"], "127.0.0.53%lo")

    def test_output_is_sorted_deterministically(self) -> None:
        text = (
            "Netid State Recv-Q Send-Q Local Address:Port\n"
            "udp   UNCONN 0 0 9.9.9.9:9 0.0.0.0:*\n"
            "tcp   LISTEN 0 0 1.1.1.1:1 0.0.0.0:*\n"
        )
        sockets = listening.parse_ss_output(text)
        protocols = [socket["protocol"] for socket in sockets]
        self.assertEqual(protocols, sorted(protocols))


class CollectTests(unittest.TestCase):
    @mock.patch.object(listening, "find_ss", return_value=None)
    def test_missing_ss_is_reported(self, _find: mock.Mock) -> None:
        payload = listening.collect()
        self.assertFalse(payload["ok"])
        self.assertIn("ss", payload["error"])

    @mock.patch.object(listening, "find_ss", return_value="/usr/sbin/ss")
    @mock.patch.object(
        listening,
        "run_ss",
        return_value=fake_completed(returncode=0, stdout=SAMPLE_OUTPUT),
    )
    def test_collect_success(self, _run: mock.Mock, _find: mock.Mock) -> None:
        payload = listening.collect()
        self.assertTrue(payload["ok"])
        self.assertEqual(len(payload["sockets"]), 2)

    @mock.patch.object(listening, "find_ss", return_value="/usr/sbin/ss")
    @mock.patch.object(
        listening,
        "run_ss",
        return_value=fake_completed(returncode=0, stdout="Netid State\n"),
    )
    def test_empty_result_is_distinct_from_failure(
        self, _run: mock.Mock, _find: mock.Mock
    ) -> None:
        payload = listening.collect()
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["sockets"], [])

    @mock.patch.object(listening, "find_ss", return_value="/usr/sbin/ss")
    @mock.patch.object(
        listening,
        "run_ss",
        return_value=fake_completed(
            returncode=1, stderr="Operation not permitted"
        ),
    )
    def test_ss_failure_is_reported(self, _run: mock.Mock, _find: mock.Mock) -> None:
        payload = listening.collect()
        self.assertFalse(payload["ok"])
        self.assertIn("Operation not permitted", payload["error"])

    @mock.patch.object(listening, "find_ss", return_value="/usr/sbin/ss")
    def test_timeout_is_reported(self, _find: mock.Mock) -> None:
        with mock.patch.object(
            listening,
            "run_ss",
            side_effect=subprocess.TimeoutExpired("ss", 15),
        ):
            payload = listening.collect()
        self.assertFalse(payload["ok"])
        self.assertIn("did not respond", payload["error"])

    @mock.patch.object(listening, "find_ss", return_value="/usr/sbin/ss")
    def test_unexecutable_ss_is_reported(self, _find: mock.Mock) -> None:
        with mock.patch.object(
            listening,
            "run_ss",
            side_effect=PermissionError(13, "Permission denied"),
        ):
            payload = listening.collect()
        self.assertFalse(payload["ok"])
        self.assertIn("Permission denied", payload["error"])

    @mock.patch.object(listening, "find_ss", return_value="/usr/sbin/ss")
    @mock.patch.object(
        listening,
        "run_ss",
        return_value=fake_completed(
            returncode=0, stdout="Netid State\n", stderr="warn"
        ),
    )
    def test_stderr_diagnostics_do_not_invalidate_result(
        self, _run: mock.Mock, _find: mock.Mock
    ) -> None:
        payload = listening.collect()
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["sockets"], [])


class RunSsTests(unittest.TestCase):
    def test_invoked_with_explicit_argument_list(self) -> None:
        with mock.patch.object(
            listening.subprocess, "run", return_value=fake_completed()
        ) as run:
            listening.run_ss("/usr/bin/ss")
        args, kwargs = run.call_args
        self.assertEqual(args, (["/usr/bin/ss", "-tulnp"],))
        self.assertFalse(kwargs.get("shell", False))


if __name__ == "__main__":
    unittest.main()