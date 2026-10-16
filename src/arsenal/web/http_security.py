from __future__ import annotations

import socket
import ssl
import urllib.error
import urllib.request
from collections.abc import Mapping
from urllib.parse import urljoin, urlsplit

from arsenal.recon.cookies import parse_set_cookie
from arsenal.recon.urls import normalize_url
from arsenal.web.findings import assemble, make_finding

SUPPORTED_SCHEMES = ("http", "https")
DEFAULT_TIMEOUT = 5.0
MAX_TIMEOUT = 60.0
DEFAULT_MAX_REDIRECTS = 5
MAX_MAX_REDIRECTS = 10
DEFAULT_MAX_SIZE = 256 * 1024
MAX_MAX_SIZE = 5 * 1024 * 1024
USER_AGENT = "arsenal/0.9"

_SECURITY_HEADERS = (
    ("content-security-policy", "high", "Content-Security-Policy"),
    ("strict-transport-security", "medium", "Strict-Transport-Security"),
    ("x-content-type-options", "low", "X-Content-Type-Options"),
    ("x-frame-options", "medium", "X-Frame-Options"),
    ("referrer-policy", "low", "Referrer-Policy"),
    ("permissions-policy", "low", "Permissions-Policy"),
)

_CROSS_ORIGIN_HEADERS = (
    ("cross-origin-opener-policy", "low", "Cross-Origin-Opener-Policy"),
    ("cross-origin-embedder-policy", "info", "Cross-Origin-Embedder-Policy"),
    ("cross-origin-resource-policy", "info", "Cross-Origin-Resource-Policy"),
)

_FRAMEWORK_HEADERS = (
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-drupal-cache",
    "x-runtime",
    "x-version",
)

_VERBOSE_MARKERS = (
    "traceback (most recent call last)",
    "stack trace",
    "stacktrace",
    "undefined index",
    "fatal error",
    "sqlstate",
    "syntax error at or near",
    "whitelabel error page",
    "at org.springframework",
    "debug mode",
    "notice:",
    "warning:",
)

_WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES", "MD5", "NULL", "EXPORT", "anon")

class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)


def _classify_error(exc: BaseException) -> str:
    reason = exc
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return "timeout"
    if isinstance(reason, ssl.SSLCertVerificationError):
        return "tls"
    if isinstance(reason, ssl.SSLError):
        return "tls"
    if isinstance(reason, socket.gaierror):
        return "dns"
    if isinstance(reason, (ConnectionRefusedError, ConnectionResetError)):
        return "connection"
    if isinstance(reason, OSError):
        return "connection"
    return "error"


def _error_detail(exc: BaseException) -> str:
    reason = exc
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return "request timed out"
    if isinstance(reason, ssl.SSLCertVerificationError):
        message = getattr(reason, "verify_message", None) or str(reason)
        return f"TLS certificate verification failed: {message}"
    if isinstance(reason, ssl.SSLError):
        return f"TLS error: {reason}"
    if isinstance(reason, socket.gaierror):
        return "DNS resolution failed"
    if isinstance(reason, ConnectionRefusedError):
        return "connection refused"
    if isinstance(reason, ConnectionResetError):
        return "connection reset by peer"
    if isinstance(reason, OSError):
        return f"connection failed: {reason.strerror or reason}"
    return (str(reason) or str(exc))[:200]


def _collect_headers(message: Mapping[str, str]) -> tuple[dict[str, str], list[str]]:
    headers: dict[str, str] = {}
    for key, value in message.items():
        lower = key.lower()
        if lower in headers:
            headers[lower] = f"{headers[lower]}, {value}"
        else:
            headers[lower] = value
    cookies = message.get_all("Set-Cookie") or []
    return headers, list(cookies)


def _fetch_once(url: str, timeout: float, max_size: int) -> dict[str, object]:
    try:
        opener = urllib.request.build_opener(_NoRedirectHandler)
        request = urllib.request.Request(
            url,
            method="GET",
            headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        )
        with opener.open(request, timeout=timeout) as response:
            headers, cookies = _collect_headers(response.headers)
            body = response.read(max_size + 1)
            return {
                "status": int(response.status),
                "headers": headers,
                "cookies": cookies,
                "body": body[:max_size],
                "truncated": len(body) > max_size,
            }
    except urllib.error.HTTPError as exc:
        headers, cookies = _collect_headers(exc.headers)
        try:
            body = exc.read(max_size + 1) or b""
        except Exception:
            body = b""
        try:
            exc.close()
        except Exception:
            pass
        return {
            "status": int(exc.code),
            "headers": headers,
            "cookies": cookies,
            "body": body[:max_size],
            "truncated": len(body) > max_size,
        }
    except Exception as exc:
        kind = _classify_error(exc)
        return {
            "kind": kind,
            "timed_out": kind == "timeout",
            "error": _error_detail(exc),
        }


def _header_findings(headers: dict[str, str], scheme: str) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for key, severity, name in _SECURITY_HEADERS:
        if key in headers:
            continue
        if key == "strict-transport-security" and scheme != "https":
            continue
        findings.append(
            make_finding(
                f"missing-{key}",
                severity,
                f"Missing {name}",
                f"The response does not set the {name} header.",
                "heuristic",
                f"Set an appropriate {name} response header.",
            )
        )
    for key, severity, name in _CROSS_ORIGIN_HEADERS:
        if key in headers:
            continue
        findings.append(
            make_finding(
                f"missing-{key}",
                severity,
                f"Missing {name}",
                f"The response does not set the {name} header.",
                "heuristic",
                f"Consider setting {name} if cross-origin isolation is required.",
            )
        )

    hsts = headers.get("strict-transport-security")
    if hsts is not None:
        if scheme != "https":
            findings.append(
                make_finding(
                    "hsts-over-http",
                    "low",
                    "HSTS sent over plain HTTP",
                    "Strict-Transport-Security is ignored on HTTP responses.",
                    "definite",
                    "Serve HSTS only over HTTPS.",
                )
            )
        else:
            lowered = hsts.lower()
            if "max-age=0" in lowered.replace(" ", ""):
                findings.append(
                    make_finding(
                        "hsts-disabled",
                        "medium",
                        "HSTS disabled",
                        "Strict-Transport-Security sets max-age=0, disabling HSTS.",
                        "definite",
                        "Set a positive max-age (at least 15552000 seconds).",
                    )
                )
            elif "max-age" in lowered and not _hsts_long_enough(lowered):
                findings.append(
                    make_finding(
                        "hsts-short-max-age",
                        "low",
                        "Short HSTS max-age",
                        "Strict-Transport-Security max-age is below 180 days.",
                        "heuristic",
                        "Increase max-age to at least 15552000 seconds.",
                    )
                )
            if "includesubdomains" not in lowered:
                findings.append(
                    make_finding(
                        "hsts-no-include-subdomains",
                        "info",
                        "HSTS does not cover subdomains",
                        "Strict-Transport-Security omits includeSubDomains.",
                        "heuristic",
                        "Add includeSubDomains once every subdomain supports HTTPS.",
                    )
                )

    content_type_options = headers.get("x-content-type-options")
    if content_type_options is not None and content_type_options.strip().lower() != "nosniff":
        findings.append(
            make_finding(
                "weak-x-content-type-options",
                "low",
                "Weak X-Content-Type-Options",
                f"Expected 'nosniff', found {content_type_options!r}.",
                "heuristic",
                "Set X-Content-Type-Options: nosniff.",
            )
        )

    referrer = headers.get("referrer-policy")
    if referrer is not None and "unsafe-url" in referrer.lower():
        findings.append(
            make_finding(
                "weak-referrer-policy",
                "low",
                "Permissive Referrer-Policy",
                "Referrer-Policy allows 'unsafe-url', leaking full referrers.",
                "heuristic",
                "Use strict-origin-when-cross-origin or no-referrer.",
            )
        )

    x_xss = headers.get("x-xss-protection")
    if x_xss is not None and x_xss.strip() != "0":
        findings.append(
            make_finding(
                "deprecated-x-xss-protection",
                "info",
                "Obsolete X-XSS-Protection",
                "X-XSS-Protection is deprecated and can introduce issues.",
                "heuristic",
                "Remove X-XSS-Protection and rely on Content-Security-Policy.",
            )
        )

    return findings


def _hsts_long_enough(value: str) -> bool:
    compact = value.replace(" ", "")
    marker = "max-age="
    index = compact.find(marker)
    if index == -1:
        return False
    digits = ""
    for char in compact[index + len(marker):]:
        if char.isdigit():
            digits += char
        else:
            break
    if not digits:
        return False
    return int(digits) >= 15552000


def _csp_findings(value: str) -> list[dict[str, str]]:
    directives: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.split()
        if not tokens:
            continue
        directives[tokens[0].lower()] = [token.lower() for token in tokens[1:]]
    default_src = directives.get("default-src", [])
    script_src = directives.get("script-src", default_src)
    findings: list[dict[str, str]] = []
    if "'unsafe-inline'" in script_src:
        findings.append(
            make_finding(
                "csp-unsafe-inline",
                "high",
                "CSP allows unsafe-inline",
                "script-src (or default-src) permits 'unsafe-inline'.",
                "definite",
                "Use nonces or hashes instead of 'unsafe-inline'.",
            )
        )
    if "'unsafe-eval'" in script_src:
        findings.append(
            make_finding(
                "csp-unsafe-eval",
                "medium",
                "CSP allows unsafe-eval",
                "script-src (or default-src) permits 'unsafe-eval'.",
                "definite",
                "Remove 'unsafe-eval' and avoid dynamic code evaluation.",
            )
        )
    if "*" in script_src or "*" in default_src:
        findings.append(
            make_finding(
                "csp-wildcard",
                "medium",
                "CSP uses a wildcard source",
                "A wildcard '*' source is allowed for scripts or by default.",
                "heuristic",
                "Restrict sources to the specific origins required.",
            )
        )
    if any(token.startswith("http:") for token in script_src + default_src):
        findings.append(
            make_finding(
                "csp-insecure-source",
                "medium",
                "CSP allows an HTTP source",
                "Content-Security-Policy allows plain-HTTP script sources.",
                "definite",
                "Use HTTPS-only sources in Content-Security-Policy.",
            )
        )
    if "data:" in script_src:
        findings.append(
            make_finding(
                "csp-data-script",
                "medium",
                "CSP allows data: scripts",
                "script-src permits data: URIs, which can bypass CSP.",
                "definite",
                "Remove data: from script-src.",
            )
        )
    if "default-src" not in directives:
        findings.append(
            make_finding(
                "csp-missing-default-src",
                "low",
                "CSP has no default-src",
                "Content-Security-Policy does not define default-src.",
                "heuristic",
                "Add a restrictive default-src fallback.",
            )
        )
    if "object-src" not in directives and "default-src" not in directives:
        findings.append(
            make_finding(
                "csp-missing-object-src",
                "low",
                "CSP does not restrict object-src",
                "Neither object-src nor default-src restricts plugin content.",
                "heuristic",
                "Set object-src 'none'.",
            )
        )
    return findings


def _cookie_findings(cookies: list[str], scheme: str) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for raw in cookies:
        parsed = parse_set_cookie(raw)
        name = parsed.get("name") or "(unnamed)"
        attributes = {
            str(attribute["name"]).lower(): attribute["value"]
            for attribute in parsed["attributes"]
        }
        secure = "secure" in attributes
        http_only = "httponly" in attributes
        same_site = attributes.get("samesite")
        if scheme == "https" and not secure:
            findings.append(
                make_finding(
                    "cookie-missing-secure",
                    "medium",
                    f"Cookie {name} without Secure",
                    f"Cookie {name} is set over HTTPS without the Secure attribute.",
                    "heuristic",
                    "Add the Secure attribute to the cookie.",
                )
            )
        if not http_only:
            findings.append(
                make_finding(
                    "cookie-missing-httponly",
                    "low",
                    f"Cookie {name} without HttpOnly",
                    f"Cookie {name} does not set HttpOnly.",
                    "heuristic",
                    "Add the HttpOnly attribute unless the cookie is read by scripts.",
                )
            )
        if same_site is None:
            findings.append(
                make_finding(
                    "cookie-samesite-missing",
                    "low",
                    f"Cookie {name} without SameSite",
                    f"Cookie {name} does not set a SameSite policy.",
                    "heuristic",
                    "Set SameSite=Lax or Strict.",
                )
            )
        elif str(same_site).lower() == "none" and not secure:
            findings.append(
                make_finding(
                    "cookie-samesite-none-insecure",
                    "high",
                    f"Cookie {name} SameSite=None without Secure",
                    f"Cookie {name} sets SameSite=None without Secure and will be rejected.",
                    "definite",
                    "Add the Secure attribute or change the SameSite policy.",
                )
            )
        domain = attributes.get("domain")
        if domain:
            bare = str(domain).strip().lstrip(".")
            if "." not in bare:
                findings.append(
                    make_finding(
                        "cookie-broad-domain",
                        "medium",
                        f"Cookie {name} with a broad Domain",
                        f"Cookie {name} sets Domain={domain!r}, which is unusually broad.",
                        "heuristic",
                        "Scope the cookie Domain to a specific registrable domain.",
                    )
                )
    return findings


def _body_findings(status: int, body: bytes) -> list[dict[str, str]]:
    if status < 400:
        return []
    text = body.decode("utf-8", errors="replace").lower()
    if not text:
        return []
    for marker in _VERBOSE_MARKERS:
        if marker in text:
            severity = "medium" if status >= 500 else "low"
            return [
                make_finding(
                    "verbose-error-response",
                    severity,
                    "Verbose error response",
                    f"Response {status} appears to disclose internal error detail.",
                    "heuristic",
                    "Return generic error pages and log details server-side.",
                )
            ]
    return []


def _disclosure_findings(headers: dict[str, str], status: int, body: bytes) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    server = headers.get("server")
    if server and any(char.isdigit() for char in server):
        findings.append(
            make_finding(
                "server-version-disclosure",
                "low",
                "Server version disclosed",
                f"Server header exposes a version: {server!r}.",
                "heuristic",
                "Minimize or omit version details in the Server header.",
            )
        )
    disclosed = [key for key in _FRAMEWORK_HEADERS if key in headers]
    if "x-powered-by" in headers:
        findings.append(
            make_finding(
                "x-powered-by-disclosure",
                "low",
                "Technology disclosed via X-Powered-By",
                f"X-Powered-By exposes: {headers['x-powered-by']!r}.",
                "heuristic",
                "Remove the X-Powered-By header.",
            )
        )
    other = [key for key in disclosed if key != "x-powered-by"]
    if other:
        findings.append(
            make_finding(
                "framework-version-disclosure",
                "low",
                "Framework headers disclosed",
                "Headers reveal framework details: " + ", ".join(sorted(other)) + ".",
                "heuristic",
                "Remove unnecessary framework-identifying headers.",
            )
        )
    findings.extend(_body_findings(status, body))
    return findings


def _redirect_findings(
    redirects: list[dict[str, object]],
    initial_scheme: str,
    final_scheme: str | None,
    stopped: str | None,
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    if final_scheme == "http":
        findings.append(
            make_finding(
                "insecure-transport",
                "high",
                "Content served over plain HTTP",
                "The final response was delivered over unencrypted HTTP.",
                "definite",
                "Serve the resource over HTTPS and redirect HTTP permanently.",
            )
        )
    downgraded = False
    upgraded = False
    cross_host = False
    for redirect in redirects:
        source = urlsplit(str(redirect["from"])).scheme
        target = urlsplit(str(redirect["to"])).scheme
        if source == "https" and target == "http":
            downgraded = True
        if source == "http" and target == "https":
            upgraded = True
        if not redirect["in_scope"]:
            cross_host = True
    if downgraded:
        findings.append(
            make_finding(
                "https-downgrade",
                "high",
                "Redirect downgrades HTTPS to HTTP",
                "A redirect points from HTTPS to plain HTTP.",
                "definite",
                "Never redirect HTTPS traffic to HTTP.",
            )
        )
    if upgraded:
        findings.append(
            make_finding(
                "http-to-https-redirect",
                "info",
                "HTTP redirects to HTTPS",
                "An HTTP request is redirected to HTTPS.",
                "definite",
                "No action required; keep the redirect permanent.",
            )
        )
    if cross_host:
        findings.append(
            make_finding(
                "cross-host-redirect",
                "medium",
                "Redirect leaves the original host",
                "At least one redirect targets a different host.",
                "heuristic",
                "Confirm the redirect target is intentional and trusted.",
            )
        )
    if stopped == "redirect-loop":
        findings.append(
            make_finding(
                "redirect-loop",
                "medium",
                "Redirect loop detected",
                "The redirect chain revisited an already-seen URL.",
                "definite",
                "Fix the redirect configuration to avoid loops.",
            )
        )
    elif stopped == "max-redirects":
        findings.append(
            make_finding(
                "redirect-limit-reached",
                "low",
                "Redirect limit reached",
                "The redirect chain exceeded the configured maximum.",
                "definite",
                "Review the redirect chain for unnecessary hops.",
            )
        )
    elif stopped == "unsafe-redirect":
        findings.append(
            make_finding(
                "unsafe-redirect-target",
                "medium",
                "Redirect to a non-HTTP scheme",
                "A redirect target did not use http or https and was not followed.",
                "definite",
                "Ensure redirects only target http(s) locations.",
            )
        )
    return findings


def analyze(
    url: str,
    timeout: float = DEFAULT_TIMEOUT,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    max_size: int = DEFAULT_MAX_SIZE,
    follow_cross_host: bool = False,
) -> dict[str, object]:
    normalized = normalize_url(url)
    initial_scheme = urlsplit(normalized).scheme
    host = (urlsplit(normalized).hostname or "").lower()
    visited = {normalized}
    redirects: list[dict[str, object]] = []
    current = normalized
    response: dict[str, object] | None = None
    error: str | None = None
    error_kind: str | None = None
    stopped: str | None = None

    while True:
        result = _fetch_once(current, timeout, max_size)
        if "error" in result:
            error = str(result["error"])
            error_kind = str(result.get("kind") or "error")
            break
        response = dict(result)
        response["url"] = current
        status = int(result["status"])
        location = result["headers"].get("location")
        if not (300 <= status < 400 and location):
            break
        target = urljoin(current, location)
        target_scheme = urlsplit(target).scheme
        in_scope = (urlsplit(target).hostname or "").lower() == host
        redirects.append(
            {
                "from": current,
                "to": target,
                "status": status,
                "in_scope": in_scope,
            }
        )
        if not in_scope and not follow_cross_host:
            stopped = "cross-host"
            break
        if target_scheme not in SUPPORTED_SCHEMES:
            stopped = "unsafe-redirect"
            break
        if len(redirects) > max_redirects:
            stopped = "max-redirects"
            break
        if target in visited:
            stopped = "redirect-loop"
            break
        visited.add(target)
        current = target

    findings: list[dict[str, str]] = []
    final_scheme: str | None = None
    if response is not None:
        final_scheme = urlsplit(str(response["url"])).scheme
        headers = response["headers"]
        body = response["body"]
        status = int(response["status"])
        findings.extend(_header_findings(headers, final_scheme))
        csp = headers.get("content-security-policy")
        report_only = headers.get("content-security-policy-report-only")
        if csp:
            findings.extend(_csp_findings(csp))
        elif report_only:
            findings.extend(_csp_findings(report_only))
            findings.append(
                make_finding(
                    "csp-report-only",
                    "low",
                    "CSP is report-only",
                    "Content-Security-Policy-Report-Only does not enforce the policy.",
                    "definite",
                    "Enforce the policy with Content-Security-Policy once validated.",
                )
            )
        findings.extend(_cookie_findings(response["cookies"], final_scheme))
        findings.extend(_disclosure_findings(headers, status, body))
    findings.extend(_redirect_findings(redirects, initial_scheme, final_scheme, stopped))
    findings, counts, assessment = assemble(findings)

    payload: dict[str, object] = {
        "command": "http security",
        "url": normalized,
        "host": host,
        "scheme": initial_scheme,
        "ok": response is not None,
        "error": error,
        "error_kind": error_kind,
        "status": int(response["status"]) if response is not None else None,
        "final_url": str(response["url"]) if response is not None else None,
        "final_scheme": final_scheme,
        "headers": response["headers"] if response is not None else {},
        "set_cookie": response["cookies"] if response is not None else [],
        "body_size": len(response["body"]) if response is not None else 0,
        "body_truncated": bool(response["truncated"]) if response is not None else False,
        "redirects": redirects,
        "redirect_count": len(redirects),
        "cross_host_redirect": any(not item["in_scope"] for item in redirects),
        "stopped_reason": stopped,
        "findings": findings,
        "finding_counts": counts,
        "assessment": assessment,
        "limits": {
            "timeout": timeout,
            "max_redirects": max_redirects,
            "max_size": max_size,
            "follow_cross_host": follow_cross_host,
        },
        "note": (
            "Findings come from a single unauthenticated request; a missing "
            "security header is an indicator, not proof of a vulnerability."
        ),
    }
    return payload
