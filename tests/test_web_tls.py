"""Tests for `arsenal tls inspect` certificate inspection.

Certificates are generated locally with the ``openssl`` command-line tool; no
test reaches a public host or the external network.
"""

from __future__ import annotations

import json
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from arsenal.core.errors import EXIT_ERROR, EXIT_OK, EXIT_USAGE, InputError
from arsenal.web import tls as tls_inspect
from tests.support import run_cli

HAS_OPENSSL = shutil.which("openssl") is not None


def make_cert(
    directory: Path,
    prefix: str,
    common_name: str,
    san: str,
    not_before: str | None = None,
    not_after: str | None = None,
) -> tuple[Path, Path]:
    cert = directory / f"{prefix}.pem"
    key = directory / f"{prefix}.key"
    command = [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        str(key),
        "-out",
        str(cert),
        "-subj",
        f"/CN={common_name}",
        "-addext",
        f"subjectAltName={san}",
    ]
    if not_before and not_after:
        command += ["-not_before", not_before, "-not_after", not_after]
    else:
        command += ["-days", "36500"]
    result = subprocess.run(command, capture_output=True)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.decode("utf-8", "replace"))
    return cert, key


class _TlsServer:
    def __init__(self, cert: Path, key: Path) -> None:
        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._context.load_cert_chain(str(cert), str(key))
        self._stopped = threading.Event()
        self._socket = socket.socket()
        self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._socket.bind(("127.0.0.1", 0))
        self._socket.listen(5)
        self._socket.settimeout(0.2)
        self.port = self._socket.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stopped.is_set():
            try:
                connection, _ = self._socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                wrapped = self._context.wrap_socket(connection, server_side=True)
                wrapped.close()
            except Exception:
                try:
                    connection.close()
                except OSError:
                    pass

    def close(self) -> None:
        self._stopped.set()
        self._thread.join(timeout=2)
        self._socket.close()


def free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


@unittest.skipUnless(HAS_OPENSSL, "openssl is required to generate test certificates")
class TlsInspectTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        directory = Path(cls._tmp.name)
        cls.valid_cert, cls.valid_key = make_cert(
            directory, "valid", "localhost", "DNS:localhost,IP:127.0.0.1"
        )
        cls.wrong_cert, cls.wrong_key = make_cert(
            directory, "wrong", "wrong.test", "DNS:wrong.test"
        )
        try:
            cls.expired_cert, cls.expired_key = make_cert(
                directory,
                "expired",
                "localhost",
                "DNS:localhost,IP:127.0.0.1",
                not_before="20200101000000Z",
                not_after="20200102000000Z",
            )
            cls.has_expired = True
        except RuntimeError:
            cls.has_expired = False

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def trusted_context(self, cert: Path) -> ssl.SSLContext:
        return ssl.create_default_context(cafile=str(cert))

    def test_verified_certificate_reports_details(self) -> None:
        server = _TlsServer(self.valid_cert, self.valid_key)
        self.addCleanup(server.close)
        payload = tls_inspect.inspect(
            "localhost", server.port, 5, context=self.trusted_context(self.valid_cert)
        )
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["verified"])
        self.assertTrue(payload["hostname_matches"])
        self.assertIsNone(payload["verify_error"])
        self.assertGreater(payload["days_remaining"], 1)
        self.assertFalse(payload["expired"])
        self.assertEqual(payload["certificate"]["subject"]["commonName"], "localhost")
        self.assertIn("localhost", payload["certificate"]["san_dns"])
        self.assertIn("127.0.0.1", payload["certificate"]["san_ip"])
        self.assertTrue(payload["tls"]["version"])
        self.assertEqual(payload["findings"], [])

    def test_untrusted_certificate_still_reports_details(self) -> None:
        server = _TlsServer(self.valid_cert, self.valid_key)
        self.addCleanup(server.close)
        payload = tls_inspect.inspect("localhost", server.port, 5)
        self.assertTrue(payload["ok"])
        self.assertFalse(payload["verified"])
        self.assertIsNotNone(payload["verify_error"])
        self.assertIsNotNone(payload["certificate"])
        self.assertEqual(payload["certificate"]["subject"]["commonName"], "localhost")
        ids = [finding["id"] for finding in payload["findings"]]
        self.assertIn("certificate-untrusted", ids)

    def test_hostname_mismatch_is_detected(self) -> None:
        server = _TlsServer(self.wrong_cert, self.wrong_key)
        self.addCleanup(server.close)
        payload = tls_inspect.inspect(
            "localhost", server.port, 5, context=self.trusted_context(self.wrong_cert)
        )
        self.assertTrue(payload["ok"])
        self.assertFalse(payload["hostname_matches"])
        ids = [finding["id"] for finding in payload["findings"]]
        self.assertIn("hostname-mismatch", ids)

    @unittest.skipUnless(HAS_OPENSSL, "openssl is required")
    def test_expired_certificate_is_detected(self) -> None:
        if not self.has_expired:
            self.skipTest("openssl lacks -not_before/-not_after support")
        server = _TlsServer(self.expired_cert, self.expired_key)
        self.addCleanup(server.close)
        payload = tls_inspect.inspect(
            "localhost",
            server.port,
            5,
            context=self.trusted_context(self.expired_cert),
        )
        self.assertTrue(payload["expired"])
        self.assertLess(payload["days_remaining"], 0)
        ids = [finding["id"] for finding in payload["findings"]]
        self.assertIn("certificate-expired", ids)

    def test_connection_refused_is_reported(self) -> None:
        payload = tls_inspect.inspect("localhost", free_port(), 2)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error_kind"], "connection")
        self.assertIsNotNone(payload["error"])

    def test_dns_failure_is_reported(self) -> None:
        with mock.patch.object(
            tls_inspect.socket,
            "create_connection",
            side_effect=socket.gaierror("name resolution failed"),
        ):
            payload = tls_inspect.inspect("nonexistent.invalid", 443, 2)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error_kind"], "dns")

    def test_timeout_is_reported(self) -> None:
        with mock.patch.object(
            tls_inspect.socket,
            "create_connection",
            side_effect=TimeoutError(),
        ):
            payload = tls_inspect.inspect("example.com", 443, 2)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error_kind"], "timeout")

    def test_ip_address_is_rejected(self) -> None:
        with self.assertRaises(InputError):
            tls_inspect.inspect("127.0.0.1", 443, 2)

    def test_decode_der_matches_reference(self) -> None:
        der = ssl.PEM_cert_to_DER_cert(self.valid_cert.read_text(encoding="utf-8"))
        decoded = tls_inspect.decode_der(der)
        self.assertIsNotNone(decoded)
        self.assertEqual(decoded["subject"]["commonName"], "localhost")
        self.assertIn("localhost", decoded["san_dns"])


@unittest.skipUnless(HAS_OPENSSL, "openssl is required to generate test certificates")
class TlsCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        cls.cert, cls.key = make_cert(
            Path(cls._tmp.name), "cli", "localhost", "DNS:localhost,IP:127.0.0.1"
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_cli_json_output_is_valid(self) -> None:
        server = _TlsServer(self.cert, self.key)
        self.addCleanup(server.close)
        code, stdout, _ = run_cli(
            ["tls", "inspect", "localhost", "--port", str(server.port), "-f", "json"]
        )
        self.assertEqual(code, EXIT_OK)
        payload = json.loads(stdout)
        self.assertTrue(payload["ok"])
        self.assertFalse(payload["verified"])
        self.assertIsNotNone(payload["certificate"])

    def test_cli_terminal_output(self) -> None:
        server = _TlsServer(self.cert, self.key)
        self.addCleanup(server.close)
        code, stdout, _ = run_cli(
            ["tls", "inspect", "localhost", "--port", str(server.port)]
        )
        self.assertEqual(code, EXIT_OK)
        self.assertIn("Host: localhost", stdout)
        self.assertIn("verification", stdout)

    def test_cli_ip_hostname_is_error(self) -> None:
        code, _, stderr = run_cli(["tls", "inspect", "127.0.0.1"])
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("IP address", stderr)

    def test_cli_invalid_port_is_usage_error(self) -> None:
        code, _, _ = run_cli(["tls", "inspect", "example.com", "--port", "0"])
        self.assertEqual(code, EXIT_USAGE)

    def test_cli_dns_failure_returns_error(self) -> None:
        with mock.patch.object(
            tls_inspect.socket,
            "create_connection",
            side_effect=socket.gaierror("name resolution failed"),
        ):
            code, stdout, _ = run_cli(
                ["tls", "inspect", "example.com", "--output", "json"]
            )
        self.assertEqual(code, EXIT_ERROR)
        payload = json.loads(stdout)
        self.assertFalse(payload["ok"])


if __name__ == "__main__":
    unittest.main()
