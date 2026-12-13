"""Well-known recon file fetcher and parser for `arsenal recon well-known`.

Fetches and parses `/robots.txt`, `/sitemap.xml`, and `/.well-known/security.txt`
with strict timeouts, bounded reads, and no cross-host redirects by default.
"""

from __future__ import annotations

import re
import socket
import ssl
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from urllib.parse import urljoin, urlsplit, urlunsplit

from arsenal.core.errors import InputError, UsageError
from arsenal.recon.hostname import parse_hostname
from arsenal.recon.urls import normalize_url
from arsenal.version import get_version

DEFAULT_TIMEOUT = 5.0
MAX_TIMEOUT = 60.0
DEFAULT_MAX_BYTES = 262_144
MAX_MAX_BYTES = 5 * 1024 * 1024
DEFAULT_MAX_REDIRECTS = 3
MAX_SITEMAP_URLS = 5_000

WELL_KNOWN_PATHS = (
    ("robots", "/robots.txt"),
    ("sitemap", "/sitemap.xml"),
    ("security_txt", "/.well-known/security.txt"),
)
_URL_IN_TEXT_RE = re.compile(r"https?://[^\s<>'\"]+")
_DOCTYPE_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)


def _normalize_base_url(target: str, default_scheme: str = "https") -> tuple[str, str]:
    raw = target.strip()
    if not raw:
        raise InputError("target URL or hostname must not be empty")
    if "://" in raw:
        normalized = normalize_url(raw)
        split = urlsplit(normalized)
        base = urlunsplit((split.scheme, split.netloc, "", "", ""))
        host = (split.hostname or "").lower()
        return base, host
    host = parse_hostname(raw).canonical
    scheme = default_scheme.lower()
    if scheme not in ("http", "https"):
        raise UsageError(f"unsupported scheme {default_scheme!r} (only http/https)")
    return f"{scheme}://{host}", host


def _classify_fetch_error(exc: BaseException) -> str:
    reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return "request timed out"
    if isinstance(reason, ssl.SSLError):
        return f"TLS error: {reason}"
    if isinstance(reason, socket.gaierror):
        return "DNS resolution failed"
    if isinstance(reason, ConnectionRefusedError):
        return "connection refused"
    if isinstance(reason, OSError):
        return f"connection failed: {reason.strerror or reason}"
    return (str(reason) or str(exc))[:200]


def _fetch_once(url: str, timeout: float, max_bytes: int) -> dict[str, object]:
    opener = urllib.request.build_opener(_NoRedirectHandler)
    request = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": f"arsenal/{get_version()}",
            "Accept": "*/*",
        },
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(max_bytes + 1)
            return {
                "ok": True,
                "http_status": int(response.status),
                "headers": {k.lower(): v for k, v in response.headers.items()},
                "body": body[:max_bytes],
                "truncated": len(body) > max_bytes,
            }
    except urllib.error.HTTPError as exc:
        headers = {k.lower(): v for k, v in exc.headers.items()}
        try:
            body = exc.read(max_bytes + 1) or b""
        except Exception:
            body = b""
        try:
            exc.close()
        except Exception:
            pass
        return {
            "ok": True,
            "http_status": int(exc.code),
            "headers": headers,
            "body": body[:max_bytes],
            "truncated": len(body) > max_bytes,
        }
    except Exception as exc:
        return {"ok": False, "error": _classify_fetch_error(exc)}


def _fetch_bounded(
    start_url: str,
    origin_host: str,
    *,
    timeout: float,
    max_bytes: int,
    follow_cross_host: bool,
) -> dict[str, object]:
    current_url = start_url
    redirects: list[str] = []
    visited = {current_url}

    for _ in range(DEFAULT_MAX_REDIRECTS + 1):
        res = _fetch_once(current_url, timeout, max_bytes)
        if not res["ok"]:
            return {
                "url": current_url,
                "found": False,
                "http_status": None,
                "redirects": redirects,
                "truncated": False,
                "body": b"",
                "error": res["error"],
            }
        status = int(res["http_status"])
        headers = res["headers"]
        location = headers.get("location") if isinstance(headers, dict) else None
        if 300 <= status < 400 and location:
            next_url = urljoin(current_url, str(location))
            try:
                normalized_next = normalize_url(next_url)
            except InputError as exc:
                return {
                    "url": current_url,
                    "found": False,
                    "http_status": status,
                    "redirects": redirects,
                    "truncated": False,
                    "body": b"",
                    "error": f"stopped on invalid redirect target: {exc.message}",
                }
            next_host = (urlsplit(normalized_next).hostname or "").lower()
            if next_host != origin_host and not follow_cross_host:
                return {
                    "url": current_url,
                    "found": False,
                    "http_status": status,
                    "redirects": redirects,
                    "truncated": False,
                    "body": b"",
                    "redirect_stopped": normalized_next,
                    "error": f"cross-host redirect stopped ({normalized_next})",
                }
            if normalized_next in visited:
                return {
                    "url": current_url,
                    "found": False,
                    "http_status": status,
                    "redirects": redirects,
                    "truncated": False,
                    "body": b"",
                    "error": f"redirect loop detected at {normalized_next}",
                }
            if len(redirects) >= DEFAULT_MAX_REDIRECTS:
                return {
                    "url": current_url,
                    "found": False,
                    "http_status": status,
                    "redirects": redirects,
                    "truncated": False,
                    "body": b"",
                    "error": f"redirect limit exceeded ({DEFAULT_MAX_REDIRECTS})",
                }
            visited.add(normalized_next)
            redirects.append(normalized_next)
            current_url = normalized_next
            continue

        found = 200 <= status < 300
        return {
            "url": current_url,
            "found": found,
            "http_status": status,
            "redirects": redirects,
            "truncated": bool(res["truncated"]),
            "body": res["body"] if found else b"",
            "error": None if found else f"HTTP {status}",
        }

    return {
        "url": current_url,
        "found": False,
        "http_status": None,
        "redirects": redirects,
        "truncated": False,
        "body": b"",
        "error": "redirect limit exceeded",
    }


def parse_robots_txt(text: str, base_url: str) -> dict[str, object]:
    """Parse robots.txt Allow, Disallow, and Sitemap directives."""
    allow: list[str] = []
    disallow: list[str] = []
    sitemaps: list[str] = []
    urls: set[str] = set()

    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        field, value = line.split(":", 1)
        key = field.strip().lower()
        val = value.strip()
        if not val:
            continue
        if key == "allow":
            if val not in allow:
                allow.append(val)
            if val.startswith("/"):
                try:
                    urls.add(normalize_url(urljoin(base_url + "/", val)))
                except InputError:
                    pass
        elif key == "disallow":
            if val not in disallow:
                disallow.append(val)
            if val.startswith("/"):
                try:
                    urls.add(normalize_url(urljoin(base_url + "/", val)))
                except InputError:
                    pass
        elif key == "sitemap":
            try:
                norm = normalize_url(val)
            except InputError:
                continue
            if norm not in sitemaps:
                sitemaps.append(norm)
            urls.add(norm)

    return {
        "allow": allow,
        "disallow": disallow,
        "sitemaps": sitemaps,
        "urls": sorted(urls),
    }


def parse_sitemap_xml(raw_bytes: bytes) -> tuple[list[str], str | None]:
    """Safely extract normalized `<loc>` URLs from sitemap XML."""
    if not raw_bytes.strip():
        return [], None
    if _DOCTYPE_RE.search(raw_bytes):
        return [], "rejected XML containing DOCTYPE or ENTITY declaration"
    try:
        root = ET.fromstring(raw_bytes)
    except ET.ParseError as exc:
        return [], f"malformed XML: {exc}"
    urls: set[str] = set()
    for elem in root.iter():
        tag = elem.tag
        if tag == "loc" or tag.endswith("}loc"):
            if elem.text:
                try:
                    urls.add(normalize_url(elem.text.strip()))
                except InputError:
                    continue
                if len(urls) >= MAX_SITEMAP_URLS:
                    break
    return sorted(urls), None


def parse_security_txt(text: str) -> dict[str, object]:
    """Parse RFC 9116 security.txt fields and any embedded HTTP(S) URLs."""
    fields: dict[str, list[str]] = {}
    urls: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-----BEGIN PGP ") or line.startswith("-----END PGP "):
            continue
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        clean_key = key.strip()
        clean_val = val.strip()
        if not clean_key or not clean_val or clean_key.lower() == "hash":
            continue
        fields.setdefault(clean_key, []).append(clean_val)
        for match in _URL_IN_TEXT_RE.finditer(clean_val):
            try:
                urls.add(normalize_url(match.group(0).rstrip(".,;)")))
            except InputError:
                continue
    return {"fields": fields, "urls": sorted(urls)}


def collect(
    target: str,
    *,
    scheme: str = "https",
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
    follow_cross_host: bool = False,
) -> dict[str, object]:
    """Fetch and parse robots.txt, sitemap.xml, and /.well-known/security.txt."""
    if timeout <= 0 or timeout > MAX_TIMEOUT:
        raise UsageError(
            f"timeout must be greater than 0 and at most {MAX_TIMEOUT:g} seconds"
        )
    if max_bytes < 1 or max_bytes > MAX_MAX_BYTES:
        raise UsageError(
            f"max_bytes must be between 1 and {MAX_MAX_BYTES}"
        )
    base_url, origin_host = _normalize_base_url(target, default_scheme=scheme)

    files: dict[str, dict[str, object]] = {}
    all_urls: set[str] = set()
    warnings: list[str] = []

    for key, rel_path in WELL_KNOWN_PATHS:
        target_url = f"{base_url}{rel_path}"
        fetched = _fetch_bounded(
            target_url,
            origin_host,
            timeout=timeout,
            max_bytes=max_bytes,
            follow_cross_host=follow_cross_host,
        )
        entry: dict[str, object] = {
            "url": fetched["url"],
            "found": fetched["found"],
            "http_status": fetched["http_status"],
            "redirects": fetched["redirects"],
            "truncated": fetched["truncated"],
            "error": fetched["error"],
        }
        if "redirect_stopped" in fetched:
            entry["redirect_stopped"] = fetched["redirect_stopped"]
        if fetched["truncated"]:
            warnings.append(f"{rel_path} truncated at {max_bytes} bytes")

        body = fetched["body"]
        if fetched["found"] and isinstance(body, (bytes, bytearray)):
            if key == "robots":
                parsed = parse_robots_txt(
                    body.decode("utf-8", errors="replace"), base_url
                )
                entry["allow"] = parsed["allow"]
                entry["disallow"] = parsed["disallow"]
                entry["sitemaps"] = parsed["sitemaps"]
                all_urls.update(parsed["urls"])
            elif key == "sitemap":
                locs, parse_err = parse_sitemap_xml(bytes(body))
                entry["urls"] = locs
                if parse_err is not None:
                    entry["parse_error"] = parse_err
                    warnings.append(f"{rel_path}: {parse_err}")
                all_urls.update(locs)
            elif key == "security_txt":
                parsed = parse_security_txt(body.decode("utf-8", errors="replace"))
                entry["fields"] = parsed["fields"]
                all_urls.update(parsed["urls"])
        files[key] = entry

    sorted_urls = sorted(all_urls)
    return {
        "command": "recon well-known",
        "ok": True,
        "target": target,
        "base_url": base_url,
        "urls": sorted_urls,
        "url_count": len(sorted_urls),
        "files": files,
        "warnings": warnings,
        "limits": {
            "timeout": timeout,
            "max_bytes": max_bytes,
            "follow_cross_host": bool(follow_cross_host),
        },
        "note": (
            "Fetched /robots.txt, /sitemap.xml, and /.well-known/security.txt "
            "read-only with bounded size and no cross-host redirects by default."
        ),
    }
