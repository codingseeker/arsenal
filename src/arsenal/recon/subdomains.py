"""Subdomain enumeration for `arsenal recon subdomains`.

Supports two explicit modes (alone or combined):
- ``--passive``: queries Certificate Transparency logs (`crt.sh` JSON) with a
  strict timeout, User-Agent, and bounded response size.
- ``--wordlist FILE``: bounded concurrent DNS resolution using a thread pool
  and Arsenal's hostname validation, scope filtering, and DNS resolver.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from arsenal.core.errors import InputError, UsageError
from arsenal.recon import resolve as recon_resolve
from arsenal.recon.hostname import parse_hostname
from arsenal.recon.input import read_file_text
from arsenal.recon.scope import Scope
from arsenal.version import get_version

DEFAULT_TIMEOUT = 10.0
MAX_TIMEOUT = 60.0
DEFAULT_WORKERS = 10
MAX_WORKERS = 32
DEFAULT_LIMIT = 200
MAX_LIMIT = 5000
MAX_CT_RESPONSE_BYTES = 5 * 1024 * 1024
CRT_SH_URL_TEMPLATE = "https://crt.sh/?q=%25.{domain}&output=json"


def _fetch_crt_sh(domain: str, timeout: float) -> bytes:
    """Fetch Certificate Transparency JSON entries for ``domain``."""
    url = CRT_SH_URL_TEMPLATE.format(domain=urllib.parse.quote(domain, safe=""))
    request = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": f"arsenal/{get_version()}",
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = response.read(MAX_CT_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        try:
            exc.close()
        except Exception:
            pass
        raise InputError(f"crt.sh query failed with HTTP {code}") from None
    except urllib.error.URLError as exc:
        raise InputError(f"crt.sh query failed: {exc.reason}") from None
    except (OSError, TimeoutError) as exc:
        raise InputError(f"crt.sh query failed: {exc}") from None
    if len(data) > MAX_CT_RESPONSE_BYTES:
        raise InputError(
            f"crt.sh response exceeded {MAX_CT_RESPONSE_BYTES} byte limit"
        )
    return data


def _extract_ct_hostnames(
    raw_bytes: bytes,
    domain: str,
    scope: Scope | None,
) -> tuple[set[str], int]:
    """Parse crt.sh JSON into validated in-scope subdomains and out-of-scope count."""
    text = raw_bytes.decode("utf-8", errors="replace").strip()
    if not text:
        return set(), 0
    try:
        records = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InputError(f"crt.sh returned malformed JSON: {exc}") from None
    if not isinstance(records, list):
        raise InputError("crt.sh returned unexpected JSON shape (expected list)")

    found: set[str] = set()
    out_of_scope = 0
    seen_candidates: set[str] = set()
    for entry in records:
        if not isinstance(entry, dict):
            continue
        raw_fields = []
        if isinstance(entry.get("name_value"), str):
            raw_fields.extend(entry["name_value"].splitlines())
        if isinstance(entry.get("common_name"), str):
            raw_fields.append(entry["common_name"])
        for raw in raw_fields:
            candidate = raw.strip().lower()
            if not candidate:
                continue
            if candidate.startswith("*."):
                candidate = candidate[2:]
            try:
                host = parse_hostname(candidate).canonical
            except InputError:
                continue
            if host in seen_candidates:
                continue
            seen_candidates.add(host)
            if host != domain and not host.endswith("." + domain):
                continue
            if scope is not None and not scope.contains(host):
                out_of_scope += 1
                continue
            found.add(host)
    return found, out_of_scope


def _build_wordlist_candidates(
    wordlist_path: Path,
    domain: str,
    scope: Scope | None,
    limit: int,
) -> tuple[list[str], int, bool]:
    """Read wordlist entries into validated, deduplicated candidate hostnames."""
    text = read_file_text(wordlist_path)
    candidates: list[str] = []
    seen: set[str] = set()
    out_of_scope = 0
    truncated = False
    for raw_line in text.splitlines():
        label = raw_line.strip().lower().rstrip(".")
        if not label or label.startswith("#"):
            continue
        candidate = label if label == domain or label.endswith("." + domain) else f"{label}.{domain}"
        try:
            host = parse_hostname(candidate).canonical
        except InputError:
            continue
        if host in seen:
            continue
        seen.add(host)
        if scope is not None and not scope.contains(host):
            out_of_scope += 1
            continue
        if len(candidates) >= limit:
            truncated = True
            break
        candidates.append(host)
    return candidates, out_of_scope, truncated


def _resolve_candidates(
    candidates: list[str],
    *,
    timeout: float,
    workers: int,
) -> dict[str, list[str]]:
    """Resolve candidate hostnames concurrently and return resolved address map."""
    if not candidates:
        return {}
    resolved: dict[str, list[str]] = {}
    pool_size = min(workers, len(candidates))
    with ThreadPoolExecutor(max_workers=pool_size) as executor:
        futures = {
            executor.submit(recon_resolve.resolve_hostname, host, timeout): host
            for host in candidates
        }
        for future in as_completed(futures):
            result = future.result()
            if result.get("status") == recon_resolve.STATUS_RESOLVED:
                resolved[str(result["hostname"])] = list(result.get("addresses") or [])
    return resolved


def collect(
    domain: str,
    *,
    passive: bool = False,
    wordlist: Path | None = None,
    scope: Scope | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    workers: int = DEFAULT_WORKERS,
    limit: int = DEFAULT_LIMIT,
) -> dict[str, object]:
    """Enumerate subdomains for ``domain`` using passive CT logs and/or a wordlist."""
    if not passive and wordlist is None:
        raise UsageError("select --passive, --wordlist FILE, or both")
    if timeout <= 0 or timeout > MAX_TIMEOUT:
        raise UsageError(
            f"timeout must be greater than 0 and at most {MAX_TIMEOUT:g} seconds"
        )
    if workers < 1 or workers > MAX_WORKERS:
        raise UsageError(f"workers must be between 1 and {MAX_WORKERS}")
    if limit < 1 or limit > MAX_LIMIT:
        raise UsageError(f"limit must be between 1 and {MAX_LIMIT}")

    canonical_domain = parse_hostname(domain).canonical

    passive_hosts: set[str] = set()
    active_resolved: dict[str, list[str]] = {}
    out_of_scope_count = 0
    truncated = False
    wordlist_tested = 0

    if passive:
        raw_ct = _fetch_crt_sh(canonical_domain, timeout)
        passive_hosts, ct_oos = _extract_ct_hostnames(
            raw_ct, canonical_domain, scope
        )
        out_of_scope_count += ct_oos

    if wordlist is not None:
        candidates, wl_oos, wl_truncated = _build_wordlist_candidates(
            wordlist, canonical_domain, scope, limit
        )
        out_of_scope_count += wl_oos
        truncated = truncated or wl_truncated
        wordlist_tested = len(candidates)
        active_resolved = _resolve_candidates(
            candidates, timeout=timeout, workers=workers
        )

    combined = sorted(passive_hosts | set(active_resolved))
    if len(combined) > limit:
        combined = combined[:limit]
        truncated = True

    active_subset = {
        host: active_resolved[host] for host in combined if host in active_resolved
    }
    return {
        "command": "recon subdomains",
        "ok": True,
        "domain": canonical_domain,
        "subdomains": combined,
        "count": len(combined),
        "sources": {
            "passive": sorted(h for h in passive_hosts if h in set(combined)),
            "wordlist": sorted(active_subset),
        },
        "resolved": active_subset,
        "wordlist_tested": wordlist_tested,
        "filtered_out_of_scope": out_of_scope_count,
        "scope": list(scope.rules) if scope is not None else [],
        "truncated": truncated,
        "limits": {
            "passive": bool(passive),
            "wordlist": str(wordlist) if wordlist is not None else None,
            "timeout": timeout,
            "workers": workers,
            "limit": limit,
        },
        "note": (
            "Passive Certificate Transparency entries are historical candidates; "
            "wordlist resolution reflects live DNS lookup at run time."
        ),
    }
