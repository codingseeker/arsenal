"""Bounded HTTP probing for `arsenal recon http`."""

from __future__ import annotations

import socket
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from urllib.parse import urlsplit, urljoin

from arsenal.core.errors import InputError
from arsenal.core.logging import get_logger
from arsenal.recon.hostname import parse_hostname
from arsenal.recon.scope import Scope
from arsenal.recon.urls import normalize_url

STATUS_OK = "ok"
STATUS_TIMEOUT = "timeout"
STATUS_ERROR = "error"
STATUS_INVALID = "invalid"
STATUS_OUT_OF_SCOPE = "out_of_scope"
STATUS_SKIPPED = "skipped"

STATUS_ORDER = (
    STATUS_OK,
    STATUS_TIMEOUT,
    STATUS_ERROR,
    STATUS_INVALID,
    STATUS_OUT_OF_SCOPE,
    STATUS_SKIPPED,
)

DEFAULT_TIMEOUT = 5.0
MAX_TIMEOUT = 60.0
DEFAULT_LIMIT = 50
MAX_LIMIT = 1000
DEFAULT_DELAY = 0.2
MAX_DELAY = 10.0

SUPPORTED_SCHEMES = ("http", "https")

USER_AGENT = "arsenal/0.5"

_SELECTED_HEADERS = frozenset(
    {
        "access-control-allow-origin",
        "content-security-policy",
        "content-type",
        "location",
        "referrer-policy",
        "server",
        "strict-transport-security",
        "www-authenticate",
        "x-content-type-options",
        "x-frame-options",
        "x-powered-by",
        "x-xss-protection",
    }
)

logger = get_logger("recon.http")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent any automatic redirect handling so 3xx is reported, not followed."""

    max_redirections = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)


def _classify_error(exc: BaseException) -> tuple[bool, str]:
    """Classify a network failure into (timed_out, detail)."""
    reason = exc
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return True, "request timed out"
    if isinstance(reason, socket.gaierror):
        return False, "DNS resolution failed"
    if isinstance(reason, ConnectionRefusedError):
        return False, "connection refused"
    if isinstance(reason, ConnectionResetError):
        return False, "connection reset by peer"
    if isinstance(reason, OSError):
        detail = reason.strerror or str(reason)
        return False, f"connection failed: {detail}"
    text = str(reason) or str(exc)
    return False, text[:200]


def _request(url: str, timeout: float) -> dict[str, object]:
    """Network boundary: perform one GET with redirects disabled.

    Returns a status/headers record or an error record. Never sends
    credentials, cookies, or sensitive headers.
    """
    try:
        opener = urllib.request.build_opener(_NoRedirectHandler)
        request = urllib.request.Request(
            url,
            method="GET",
            headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        )
        with opener.open(request, timeout=timeout) as response:
            return {
                "status": int(response.status),
                "headers": dict(response.headers.items()),
            }
    except urllib.error.HTTPError as exc:
        record = {"status": int(exc.code), "headers": dict(exc.headers.items())}
        try:
            exc.close()
        except Exception:
            pass
        return record
    except Exception as exc:
        timed_out, detail = _classify_error(exc)
        return {"timed_out": timed_out, "error": detail}


def _bounded_request(url: str, timeout: float) -> dict[str, object]:
    """Run a single request on a daemon thread with a bounded wait."""
    holder: dict[str, object] = {}

    def _run() -> None:
        holder.update(_request(url, timeout))

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        return {"timed_out": True, "error": "request exceeded timeout"}
    return holder


def _select_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Keep only the allowlisted response headers, lower-cased and sorted."""
    selected: dict[str, str] = {}
    for key, value in headers.items():
        lower = key.lower()
        if lower in _SELECTED_HEADERS:
            selected[lower] = value
    return {key: selected[key] for key in sorted(selected)}


def _host_in_scope(url: str, scope: Scope) -> bool | None:
    """Report whether a URL host is inside the scope, or None when unparsable."""
    try:
        host = parse_hostname(urlsplit(url).hostname or "")
    except InputError:
        return None
    return scope.contains(host.canonical)


def probe_url(
    url: str, hostname: str, scope: Scope, timeout: float
) -> dict[str, object]:
    """Probe one URL, returning a structured observation record."""
    started = time.monotonic()
    data = _bounded_request(url, timeout)
    duration = round(time.monotonic() - started, 3)
    record: dict[str, object] = {
        "url": url,
        "hostname": hostname,
        "duration": duration,
        "status": STATUS_ERROR,
        "http_status": None,
        "headers": {},
        "redirect_to": None,
        "redirect_in_scope": None,
        "error": None,
    }
    if "error" in data:
        record["status"] = (
            STATUS_TIMEOUT if data.get("timed_out") else STATUS_ERROR
        )
        record["error"] = str(data["error"])
        return record
    headers = _select_headers(data["headers"])
    status = int(data["status"])
    record["status"] = STATUS_OK
    record["http_status"] = status
    record["headers"] = headers
    if 300 <= status < 400 and "location" in headers:
        redirect_to = urljoin(url, headers["location"])
        record["redirect_to"] = redirect_to
        record["redirect_in_scope"] = _host_in_scope(redirect_to, scope)
        logger.warning(
            "redirect observed for %s -> %s (in scope: %s)",
            url,
            redirect_to,
            record["redirect_in_scope"],
        )
    return record


def _simple_record(
    raw: str,
    status: str,
    hostname: str | None = None,
    url: str | None = None,
    error: str | None = None,
) -> dict[str, object]:
    return {
        "input": raw,
        "url": url,
        "hostname": hostname,
        "duration": None,
        "status": status,
        "http_status": None,
        "headers": {},
        "redirect_to": None,
        "redirect_in_scope": None,
        "error": error,
    }


def _targets_for(raw: str, schemes: Sequence[str]) -> tuple[dict[str, str], ...]:
    """Turn one input into (url, hostname) candidates, raising InputError."""
    text = raw.strip()
    if "://" in text:
        url = normalize_url(text)
        return ({"url": url, "hostname": urlsplit(url).hostname or ""},)
    host = parse_hostname(text).canonical
    return tuple(
        {"url": f"{scheme}://{host}/", "hostname": host} for scheme in schemes
    )


def collect(
    targets: Sequence[str],
    scope: Scope,
    schemes: Sequence[str] = ("https",),
    timeout: float = DEFAULT_TIMEOUT,
    limit: int = DEFAULT_LIMIT,
    delay: float = DEFAULT_DELAY,
) -> dict[str, object]:
    """Probe targets within scope, enforcing the request budget up front."""
    results: list[dict[str, object]] = []
    counts = {status: 0 for status in STATUS_ORDER}
    seen_urls: set[str] = set()
    requests_made = 0
    for raw in targets:
        try:
            candidates = _targets_for(raw, schemes)
        except InputError as exc:
            record = _simple_record(raw, STATUS_INVALID, error=exc.message)
            results.append(record)
            counts[STATUS_INVALID] += 1
            continue
        hostname = str(candidates[0]["hostname"])
        if not scope.contains(hostname):
            record = _simple_record(
                raw,
                STATUS_OUT_OF_SCOPE,
                hostname=hostname,
                error=f"{hostname} is outside the authorized scope",
            )
            results.append(record)
            counts[STATUS_OUT_OF_SCOPE] += 1
            continue
        for candidate in candidates:
            url = str(candidate["url"])
            if url in seen_urls:
                record = _simple_record(
                    raw,
                    STATUS_SKIPPED,
                    hostname=hostname,
                    url=url,
                    error="duplicate target (already probed)",
                )
                results.append(record)
                counts[STATUS_SKIPPED] += 1
                continue
            if requests_made >= limit:
                record = _simple_record(
                    raw,
                    STATUS_SKIPPED,
                    hostname=hostname,
                    url=url,
                    error=f"request limit reached ({limit})",
                )
                results.append(record)
                counts[STATUS_SKIPPED] += 1
                continue
            if requests_made > 0 and delay > 0:
                time.sleep(delay)
            seen_urls.add(url)
            record = probe_url(url, hostname, scope, timeout)
            record["input"] = raw
            results.append(record)
            counts[str(record["status"])] += 1
            requests_made += 1
    return {
        "results": results,
        "counts": counts,
        "total": len(results),
        "limit": limit,
        "delay": delay,
        "timeout": timeout,
        "schemes": list(schemes),
        "note": "A response is an observation, not proof of a vulnerability.",
    }