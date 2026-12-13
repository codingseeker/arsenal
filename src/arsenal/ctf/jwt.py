"""Offline JWT inspection for `arsenal ctf jwt`.

Decodes Base64URL header and payload JSON without external dependencies,
formats numeric timestamps in UTC, and flags common structural weaknesses.
Never performs network requests (even if `jku` or `x5u` headers are present)
and never verifies cryptographic signatures.
"""

from __future__ import annotations

import base64
import json
import re
import time
from datetime import datetime, timezone

from arsenal.core.errors import InputError

MAX_TOKEN_LENGTH = 65_536
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")
_STANDARD_ALGS = frozenset(
    {
        "HS256",
        "HS384",
        "HS512",
        "RS256",
        "RS384",
        "RS512",
        "ES256",
        "ES384",
        "ES512",
        "PS256",
        "PS384",
        "PS512",
        "EdDSA",
        "none",
    }
)
_TIMESTAMP_CLAIMS = ("iat", "nbf", "exp")


def _b64url_decode(segment: str, label: str, *, allow_empty: bool = False) -> bytes:
    if not segment:
        if allow_empty:
            return b""
        raise InputError(f"invalid JWT: {label} segment is empty")
    if len(segment) % 4 == 1 or not _B64URL_RE.match(segment):
        raise InputError(f"invalid JWT: malformed Base64URL in {label} segment")
    padded = segment + ("=" * (-len(segment) % 4))
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise InputError(f"invalid JWT: malformed {label} segment ({exc})") from None


def _decode_json_segment(segment: str, label: str) -> dict[str, object]:
    raw = _b64url_decode(segment, label)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(
            f"invalid JWT: {label} segment is not valid UTF-8 ({exc})"
        ) from None
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InputError(
            f"invalid JWT: {label} segment is not valid JSON ({exc})"
        ) from None
    if not isinstance(parsed, dict):
        raise InputError(f"invalid JWT: {label} JSON must be an object")
    return parsed


def _format_utc(value: object) -> tuple[str | None, bool]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None, False
    try:
        dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None, False
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ"), True


def _add_warning(
    warnings: list[dict[str, str]],
    code: str,
    severity: str,
    message: str,
) -> None:
    warnings.append({"code": code, "severity": severity, "message": message})


def inspect_token(
    raw_token: str,
    *,
    now: float | None = None,
    source: str = "args",
) -> dict[str, object]:
    """Decode and inspect a JWT offline, returning structured claims and warnings."""
    token = raw_token.strip()
    if not token:
        raise InputError("JWT input is empty")
    if len(token) > MAX_TOKEN_LENGTH:
        raise InputError(
            f"JWT input exceeds maximum length ({len(token)} > {MAX_TOKEN_LENGTH})"
        )
    if any(ch.isspace() for ch in token):
        raise InputError("invalid JWT: whitespace is not allowed inside a token")

    parts = token.split(".")
    if len(parts) != 3:
        raise InputError(
            f"invalid JWT: expected 3 dot-separated segments, got {len(parts)}"
        )

    header_seg, payload_seg, signature_seg = parts
    header = _decode_json_segment(header_seg, "header")
    payload = _decode_json_segment(payload_seg, "payload")
    signature_bytes = _b64url_decode(signature_seg, "signature", allow_empty=True)

    warnings: list[dict[str, str]] = []
    alg_raw = header.get("alg")
    alg_str = str(alg_raw) if isinstance(alg_raw, str) else None
    is_none_alg = alg_str is not None and alg_str.lower() == "none"

    if "alg" not in header or not isinstance(alg_raw, str) or not alg_raw.strip():
        _add_warning(
            warnings,
            "missing-alg",
            "high",
            "Header is missing a valid string 'alg' field.",
        )
    elif is_none_alg:
        _add_warning(
            warnings,
            "alg-none",
            "high",
            f"Header specifies insecure unsigned algorithm alg={alg_raw!r}.",
        )
    elif alg_str not in _STANDARD_ALGS:
        _add_warning(
            warnings,
            "unusual-alg",
            "medium",
            f"Header specifies non-standard or unusual algorithm {alg_str!r}.",
        )

    typ_raw = header.get("typ")
    if typ_raw is not None and (not isinstance(typ_raw, str) or typ_raw.upper() != "JWT"):
        _add_warning(
            warnings,
            "unusual-typ",
            "low",
            f"Header specifies non-standard typ={typ_raw!r}.",
        )

    if not signature_seg:
        _add_warning(
            warnings,
            "empty-signature",
            "info" if is_none_alg else "high",
            "Token has an empty signature segment.",
        )
    elif is_none_alg:
        _add_warning(
            warnings,
            "alg-signature-mismatch",
            "medium",
            "Header specifies alg='none' while a non-empty signature segment is present.",
        )

    for remote_key in ("jku", "x5u"):
        if remote_key in header:
            _add_warning(
                warnings,
                f"remote-header-{remote_key}",
                "medium",
                f"Header includes '{remote_key}' reference (not fetched; offline mode).",
            )

    if "crit" in header:
        _add_warning(
            warnings,
            "critical-header-present",
            "low",
            "Header includes 'crit' extensions requiring receiver enforcement.",
        )

    timestamps: dict[str, dict[str, object]] = {}
    numeric_ts: dict[str, float] = {}
    for claim in _TIMESTAMP_CLAIMS:
        if claim in payload:
            raw_val = payload[claim]
            iso, valid = _format_utc(raw_val)
            timestamps[claim] = {
                "raw": raw_val,
                "utc": iso,
                "valid": valid,
            }
            if valid:
                numeric_ts[claim] = float(raw_val)
            else:
                _add_warning(
                    warnings,
                    f"invalid-{claim}",
                    "medium",
                    f"Claim '{claim}' is not a valid numeric UNIX timestamp.",
                )

    current_time = time.time() if now is None else float(now)
    expired: bool | None = None
    not_yet_valid: bool | None = None

    if "exp" not in payload:
        _add_warning(
            warnings,
            "missing-exp",
            "medium",
            "Payload does not contain an 'exp' expiration claim.",
        )
    elif "exp" in numeric_ts:
        expired = current_time >= numeric_ts["exp"]
        if expired:
            _add_warning(
                warnings,
                "token-expired",
                "info",
                f"Token expired at {timestamps['exp']['utc']}.",
            )

    if "nbf" in numeric_ts:
        not_yet_valid = current_time < numeric_ts["nbf"]
        if not_yet_valid:
            _add_warning(
                warnings,
                "token-not-yet-valid",
                "info",
                f"Token is not valid before {timestamps['nbf']['utc']}.",
            )

    if "exp" in numeric_ts and "iat" in numeric_ts and numeric_ts["exp"] <= numeric_ts["iat"]:
        _add_warning(
            warnings,
            "exp-before-iat",
            "medium",
            "Payload 'exp' timestamp is at or before 'iat'.",
        )
    if "exp" in numeric_ts and "nbf" in numeric_ts and numeric_ts["exp"] <= numeric_ts["nbf"]:
        _add_warning(
            warnings,
            "exp-before-nbf",
            "medium",
            "Payload 'exp' timestamp is at or before 'nbf'.",
        )

    if not_yet_valid is True:
        status = "not_yet_valid"
    elif expired is True:
        status = "expired"
    elif expired is False:
        status = "valid"
    else:
        status = "no_expiration"

    return {
        "command": "ctf jwt",
        "ok": True,
        "source": source,
        "header": header,
        "payload": payload,
        "signature_present": bool(signature_seg),
        "signature_bytes": len(signature_bytes),
        "signature_verified": False,
        "timestamps": timestamps,
        "expired": expired,
        "not_yet_valid": not_yet_valid,
        "status": status,
        "warnings": warnings,
        "warning_count": len(warnings),
        "note": (
            "Offline inspection only; cryptographic signature was not verified "
            "and remote header references were not fetched."
        ),
    }
