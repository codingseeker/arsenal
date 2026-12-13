"""Tests for `arsenal ctf jwt` (offline JWT inspection)."""

from __future__ import annotations

import base64
import json
import tempfile
import unittest
from pathlib import Path

from arsenal.core.errors import EXIT_ERROR, EXIT_OK, EXIT_USAGE, InputError
from arsenal.ctf import jwt as ctf_jwt
from tests.support import run_cli, run_cli_stdin


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _make_jwt(header: dict, payload: dict, signature: bytes | None = b"sig") -> str:
    h = _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p = _b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    s = "" if signature is None else _b64url(signature)
    return ".".join((h, p, s))


class JwtInspectTests(unittest.TestCase):
    def test_decodes_valid_jwt_and_formats_utc_timestamps(self) -> None:
        token = _make_jwt(
            {"alg": "HS256", "typ": "JWT"},
            {"sub": "12345", "iat": 1_700_000_000, "nbf": 1_700_000_100, "exp": 1_700_003_600},
        )
        res = ctf_jwt.inspect_token(token, now=1_700_000_500)
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "valid")
        self.assertFalse(res["expired"])
        self.assertFalse(res["not_yet_valid"])
        self.assertFalse(res["signature_verified"])
        self.assertEqual(res["timestamps"]["iat"]["utc"], "2023-11-14T22:13:20Z")
        self.assertEqual(res["timestamps"]["nbf"]["utc"], "2023-11-14T22:15:00Z")
        self.assertEqual(res["timestamps"]["exp"]["utc"], "2023-11-14T23:13:20Z")
        self.assertEqual(res["warning_count"], 0)

    def test_detects_expired_and_not_yet_valid(self) -> None:
        token = _make_jwt(
            {"alg": "RS256", "typ": "JWT"},
            {"nbf": 2_000, "exp": 3_000},
        )
        early = ctf_jwt.inspect_token(token, now=1_500)
        self.assertEqual(early["status"], "not_yet_valid")
        self.assertTrue(early["not_yet_valid"])
        self.assertFalse(early["expired"])

        late = ctf_jwt.inspect_token(token, now=4_000)
        self.assertEqual(late["status"], "expired")
        self.assertTrue(late["expired"])
        self.assertIn("token-expired", {w["code"] for w in late["warnings"]})

    def test_flags_weaknesses_without_network_fetches(self) -> None:
        token = _make_jwt(
            {"alg": "NoNe", "jku": "https://127.0.0.1:9/jwks.json", "x5u": "https://127.0.0.1:9/cert"},
            {"sub": "admin"},
            signature=None,
        )
        res = ctf_jwt.inspect_token(token)
        codes = {w["code"] for w in res["warnings"]}
        self.assertIn("alg-none", codes)
        self.assertIn("empty-signature", codes)
        self.assertIn("missing-exp", codes)
        self.assertIn("remote-header-jku", codes)
        self.assertIn("remote-header-x5u", codes)
        self.assertEqual(res["status"], "no_expiration")

        mismatch = _make_jwt({"alg": "none"}, {"exp": 9_999_999_999}, signature=b"abc")
        codes_m = {w["code"] for w in ctf_jwt.inspect_token(mismatch, now=1)["warnings"]}
        self.assertIn("alg-signature-mismatch", codes_m)

        unusual = _make_jwt({"alg": "CUSTOM1"}, {"exp": 9_999_999_999}, signature=b"abc")
        codes_u = {w["code"] for w in ctf_jwt.inspect_token(unusual, now=1)["warnings"]}
        self.assertIn("unusual-alg", codes_u)

    def test_rejects_malformed_tokens(self) -> None:
        for bad in ("", "onlyone", "a.b", "a.b.c.d", "!!!.e30.c2ln", f"{_b64url(b'[]')}.{_b64url(b'{}')}.c2ln"):
            with self.assertRaises(InputError):
                ctf_jwt.inspect_token(bad)

    def test_cli_positional_file_and_stdin_and_errors(self) -> None:
        token = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "user1", "exp": 4_102_444_800})
        code, stdout, stderr = run_cli(["ctf", "jwt", token, "--format", "json"])
        self.assertEqual(code, EXIT_OK, stderr)
        payload = json.loads(stdout)
        self.assertEqual(payload["payload"]["sub"], "user1")
        self.assertEqual(payload["source"], "args")

        with tempfile.TemporaryDirectory() as td:
            tok_file = Path(td) / "token.jwt"
            tok_file.write_text(token + "\n", encoding="utf-8")
            code_f, stdout_f, _ = run_cli(["ctf", "jwt", "--input", str(tok_file)])
            self.assertEqual(code_f, EXIT_OK)
            self.assertIn("Timestamps (UTC)", stdout_f)

            code_both, _, _ = run_cli(["ctf", "jwt", "--input", str(tok_file), token])
            self.assertEqual(code_both, EXIT_USAGE)

        code_stdin, stdout_stdin, _ = run_cli_stdin(
            ["ctf", "jwt", "--format", "json"], token
        )
        self.assertEqual(code_stdin, EXIT_OK)
        self.assertEqual(json.loads(stdout_stdin)["source"], "stdin")

        code_bad, _, _ = run_cli(["ctf", "jwt", "not-a-jwt"])
        self.assertEqual(code_bad, EXIT_ERROR)


if __name__ == "__main__":
    unittest.main()
