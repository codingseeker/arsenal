"""Cookie header parsing for `arsenal recon cookies`.

Offline and read-only: parses ``Cookie`` (request) and ``Set-Cookie``
(response) headers from local input, including Set-Cookie attributes such
as ``Expires``, ``Max-Age``, ``Secure``, and ``HttpOnly``.
"""

from __future__ import annotations


def parse_cookie_header(value: str) -> list[dict[str, str]]:
    """Parse a request ``Cookie`` header into name/value pairs."""
    cookies = []
    for part in value.split(";"):
        name, separator, cookie_value = part.partition("=")
        name = name.strip()
        if not name or not separator:
            continue
        cookies.append({"name": name, "value": cookie_value.strip()})
    return cookies


def parse_set_cookie(value: str) -> dict[str, object]:
    """Parse a ``Set-Cookie`` header into a cookie and its attributes."""
    parts = value.split(";")
    name, separator, cookie_value = parts[0].partition("=")
    attributes = []
    for part in parts[1:]:
        attr_name, attr_separator, attr_value = part.partition("=")
        attr_name = attr_name.strip()
        if not attr_name:
            continue
        attributes.append(
            {
                "name": attr_name,
                "value": attr_value.strip() if attr_separator else None,
                "flag": not attr_separator,
            }
        )
    cookie: dict[str, object] = {
        "name": name.strip() if separator else None,
        "value": cookie_value.strip() if separator else None,
        "attributes": attributes,
    }
    if not separator:
        cookie["error"] = "malformed Set-Cookie value (missing '=')"
    return cookie


def parse_cookie_text(text: str) -> dict[str, object]:
    """Parse raw header lines or bare cookie strings into cookie records."""
    cookies: list[dict[str, object]] = []
    errors: list[dict[str, str]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        lowered = stripped.lower()
        if lowered.startswith("set-cookie:"):
            cookie = parse_set_cookie(stripped.split(":", 1)[1].strip())
            cookies.append({**cookie, "kind": "set-cookie", "line": lineno})
            continue
        if lowered.startswith("cookie:"):
            for pair in parse_cookie_header(stripped.split(":", 1)[1].strip()):
                cookies.append({**pair, "kind": "cookie", "line": lineno})
            continue
        if "=" in stripped and ":" not in stripped.split("=", 1)[0]:
            for pair in parse_cookie_header(stripped):
                cookies.append({**pair, "kind": "cookie", "line": lineno})
            continue
        errors.append({"line": stripped, "reason": "not a recognizable cookie input"})
    return {"cookies": cookies, "count": len(cookies), "errors": errors}


def collect(text: str, source: str) -> dict[str, object]:
    """Parse cookie input, returning a JSON-ready payload."""
    payload = parse_cookie_text(text)
    payload["source"] = source
    return payload
