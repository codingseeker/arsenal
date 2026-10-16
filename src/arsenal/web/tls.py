from __future__ import annotations

import datetime
import socket
import ssl

from arsenal.recon.hostname import parse_hostname
from arsenal.web.findings import assemble, make_finding

DEFAULT_PORT = 443
DEFAULT_TIMEOUT = 5.0
MAX_TIMEOUT = 60.0
EXPIRING_SOON_DAYS = 30

_OID_NAMES = {
    "2.5.4.3": "commonName",
    "2.5.4.6": "countryName",
    "2.5.4.7": "localityName",
    "2.5.4.8": "stateOrProvinceName",
    "2.5.4.10": "organizationName",
    "2.5.4.11": "organizationalUnitName",
    "1.2.840.113549.1.9.1": "emailAddress",
}
_SAN_OID = "2.5.29.17"
_WEAK_VERSIONS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")
_WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES", "MD5", "NULL", "EXPORT", "anon")


def _asn1_time(value: str) -> datetime.datetime:
    text = " ".join(value.split())
    parsed = datetime.datetime.strptime(text, "%b %d %H:%M:%S %Y %Z")
    return parsed.replace(tzinfo=datetime.timezone.utc)


def _tags(data: bytes, offset: int) -> tuple[int, bytes, int]:
    tag = data[offset]
    offset += 1
    first = data[offset]
    offset += 1
    if first & 0x80:
        length = 0
        for _ in range(first & 0x7F):
            length = (length << 8) | data[offset]
            offset += 1
    else:
        length = first
    return tag, data[offset:offset + length], offset + length


def _children(content: bytes) -> list[tuple[int, bytes]]:
    out: list[tuple[int, bytes]] = []
    offset = 0
    while offset < len(content):
        tag, inner, offset = _tags(content, offset)
        out.append((tag, inner))
    return out


def _oid_name(data: bytes) -> str:
    parts = [str(data[0] // 40), str(data[0] % 40)]
    value = 0
    for byte in data[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def _der_name(content: bytes) -> dict[str, str]:
    result: dict[str, str] = {}
    for _, rdn in _children(content):
        for _, attribute in _children(rdn):
            items = _children(attribute)
            name = _OID_NAMES.get(_oid_name(items[0][1]), _oid_name(items[0][1]))
            result[name] = items[1][1].decode("utf-8", "replace")
    return result


def _der_time(tag: int, content: bytes) -> datetime.datetime:
    text = content.decode("ascii")
    fmt = "%y%m%d%H%M%SZ" if tag == 0x17 else "%Y%m%d%H%M%SZ"
    return datetime.datetime.strptime(text, fmt).replace(
        tzinfo=datetime.timezone.utc
    )


def decode_der(der: bytes) -> dict[str, object] | None:
    try:
        _, certificate, _ = _tags(der, 0)
        fields = _children(_children(certificate)[0][1])
    except (IndexError, ValueError):
        return None
    index = 0
    version = 1
    if fields and fields[0][0] == 0xA0:
        version = int.from_bytes(fields[0][1][2:], "big") + 1
        index = 1
    try:
        serial = int.from_bytes(fields[index][1], "big")
        index += 1
        index += 1
        issuer = _der_name(fields[index][1])
        index += 1
        validity = _children(fields[index][1])
        index += 1
        not_before = _der_time(validity[0][0], validity[0][1])
        not_after = _der_time(validity[1][0], validity[1][1])
        subject = _der_name(fields[index][1])
        index += 1
        index += 1
    except (IndexError, ValueError):
        return None
    san_dns: list[str] = []
    san_ip: list[str] = []
    for tag, content in fields[index:]:
        if tag != 0xA3:
            continue
        try:
            extension_list = _children(content)[0][1]
        except (IndexError, ValueError):
            continue
        for _, extension in _children(extension_list):
            parts = _children(extension)
            if _oid_name(parts[0][1]) != _SAN_OID:
                continue
            _, san_body, _ = _tags(parts[-1][1], 0)
            for general_tag, general_value in _children(san_body):
                if general_tag == 0x82:
                    san_dns.append(general_value.decode("ascii", "replace"))
                elif general_tag == 0x87:
                    san_ip.append(".".join(str(byte) for byte in general_value))
    return {
        "version": version,
        "serial_number": format(serial, "X"),
        "subject": subject,
        "issuer": issuer,
        "not_before": not_before,
        "not_after": not_after,
        "san_dns": san_dns,
        "san_ip": san_ip,
    }


def _peer_name(pairs: object) -> dict[str, str]:
    result: dict[str, str] = {}
    for rdn in pairs:  # type: ignore[union-attr]
        for name, value in rdn:
            result[name] = value
    return result


def _peer_certificate(cert: dict[str, object]) -> dict[str, object]:
    san_dns: list[str] = []
    san_ip: list[str] = []
    for kind, value in cert.get("subjectAltName", ()):  # type: ignore[union-attr]
        if kind == "DNS":
            san_dns.append(value)
        elif kind == "IP Address":
            san_ip.append(value)
    return {
        "version": int(cert.get("version", 0)),
        "serial_number": str(cert.get("serialNumber", "")),
        "subject": _peer_name(cert.get("subject", ())),
        "issuer": _peer_name(cert.get("issuer", ())),
        "not_before": _asn1_time(str(cert.get("notBefore", ""))),
        "not_after": _asn1_time(str(cert.get("notAfter", ""))),
        "san_dns": san_dns,
        "san_ip": san_ip,
    }


def _tls_info(tls: ssl.SSLSocket) -> dict[str, object]:
    cipher = tls.cipher()
    return {
        "version": tls.version(),
        "cipher": (
            {"name": cipher[0], "protocol": cipher[1], "bits": cipher[2]}
            if cipher
            else None
        ),
    }


def _handshake(host: str, port: int, timeout: float, context: ssl.SSLContext) -> dict[str, object]:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        with context.wrap_socket(sock, server_hostname=host) as tls:
            info = _tls_info(tls)
            cert = tls.getpeercert()
    return {"tls": info, "certificate": _peer_certificate(cert) if cert else None}


def _handshake_unverified(host: str, port: int, timeout: float) -> dict[str, object]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        with context.wrap_socket(sock, server_hostname=host) as tls:
            info = _tls_info(tls)
            der = tls.getpeercert(binary_form=True)
    return {"tls": info, "certificate": decode_der(der) if der else None}


def _verify_message(exc: ssl.SSLCertVerificationError) -> str:
    message = getattr(exc, "verify_message", None)
    return message or str(exc)


def _hostname_matches(certificate: dict[str, object], host: str) -> bool:
    patterns = certificate.get("san_dns") or []
    if not patterns:
        common_name = certificate.get("subject", {}).get("commonName")  # type: ignore[union-attr]
        patterns = [common_name] if common_name else []
    return any(_dns_match(str(pattern), host) for pattern in patterns)


def _dns_match(pattern: str, host: str) -> bool:
    pattern = pattern.lower().rstrip(".")
    host = host.lower().rstrip(".")
    if pattern == host:
        return True
    if pattern.startswith("*."):
        remainder = pattern[2:]
        return host.endswith("." + remainder) and host.count(".") == remainder.count(".") + 1
    return False


def _certificate_findings(
    certificate: dict[str, object],
    host: str,
    verified: bool,
    verify_error: str | None,
    tls_info: dict[str, object] | None,
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    now = datetime.datetime.now(datetime.timezone.utc)
    not_after = certificate["not_after"]
    not_before = certificate["not_before"]
    assert isinstance(not_after, datetime.datetime)
    assert isinstance(not_before, datetime.datetime)
    expired = now > not_after
    days_remaining = int((not_after - now).total_seconds() // 86400)
    hostname_matches = _hostname_matches(certificate, host)

    if expired:
        findings.append(
            make_finding(
                "certificate-expired",
                "high",
                "Certificate has expired",
                f"The certificate expired on {not_after.date().isoformat()}.",
                "definite",
                "Install a renewed certificate.",
            )
        )
    elif 0 <= days_remaining <= EXPIRING_SOON_DAYS:
        findings.append(
            make_finding(
                "certificate-expiring-soon",
                "medium",
                "Certificate expires soon",
                f"The certificate expires in {days_remaining} day(s).",
                "definite",
                "Renew the certificate before it expires.",
            )
        )
    if now < not_before:
        findings.append(
            make_finding(
                "certificate-not-yet-valid",
                "medium",
                "Certificate is not yet valid",
                f"The certificate is not valid before {not_before.date().isoformat()}.",
                "definite",
                "Check the system clock and the certificate validity window.",
            )
        )
    if not hostname_matches:
        findings.append(
            make_finding(
                "hostname-mismatch",
                "high",
                "Hostname does not match the certificate",
                f"The certificate has no name matching {host!r}.",
                "definite",
                "Use a certificate whose subject/SAN covers the hostname.",
            )
        )
    if not verified and not expired and hostname_matches:
        findings.append(
            make_finding(
                "certificate-untrusted",
                "high",
                "Certificate chain could not be verified",
                f"TLS verification failed: {verify_error or 'unknown reason'}.",
                "definite",
                "Install a trusted certificate chain from a recognized CA.",
            )
        )

    if tls_info and tls_info.get("version") in _WEAK_VERSIONS:
        findings.append(
            make_finding(
                "weak-tls-version",
                "medium",
                "Weak TLS version negotiated",
                f"Negotiated protocol is {tls_info['version']}.",
                "definite",
                "Require TLS 1.2 or newer.",
            )
        )
    cipher = (tls_info or {}).get("cipher") or {}
    if cipher:
        name = str(cipher.get("name", ""))
        bits = int(cipher.get("bits", 0))
        if bits and bits < 128:
            findings.append(
                make_finding(
                    "weak-cipher",
                    "medium",
                    "Weak cipher negotiated",
                    f"Negotiated cipher {name} uses only {bits} bits.",
                    "definite",
                    "Restrict the server cipher suite to strong algorithms.",
                )
            )
        elif any(token in name for token in _WEAK_CIPHER_TOKENS):
            findings.append(
                make_finding(
                    "weak-cipher",
                    "medium",
                    "Weak cipher negotiated",
                    f"Negotiated cipher {name} uses a discouraged algorithm.",
                    "heuristic",
                    "Restrict the server cipher suite to strong algorithms.",
                )
            )
    return findings


def inspect(
    hostname: str,
    port: int = DEFAULT_PORT,
    timeout: float = DEFAULT_TIMEOUT,
    *,
    context: ssl.SSLContext | None = None,
) -> dict[str, object]:
    host = parse_hostname(hostname).canonical
    verify_context = context if context is not None else ssl.create_default_context()
    payload: dict[str, object] = {
        "command": "tls inspect",
        "host": host,
        "port": port,
        "server_name": host,
        "ok": False,
        "connected": False,
        "verified": False,
        "verify_error": None,
        "hostname_matches": None,
        "error": None,
        "error_kind": None,
        "tls": None,
        "certificate": None,
        "days_remaining": None,
        "expired": None,
        "expiring_soon": None,
        "findings": [],
        "finding_counts": {},
        "assessment": "none",
        "limits": {"timeout": timeout},
        "note": (
            "Certificate details come from a single TLS handshake. Verification "
            "uses the system trust store and failures are reported, never hidden."
        ),
    }

    tls_info: dict[str, object] | None = None
    certificate: dict[str, object] | None = None

    try:
        result = _handshake(host, port, timeout, verify_context)
        payload["connected"] = True
        payload["verified"] = True
        tls_info = result["tls"]
        certificate = result["certificate"]
    except ssl.SSLCertVerificationError as exc:
        payload["connected"] = True
        payload["verified"] = False
        payload["verify_error"] = _verify_message(exc)
        try:
            result = _handshake_unverified(host, port, timeout)
            tls_info = result["tls"]
            certificate = result["certificate"]
        except ssl.SSLError as inner:
            payload["error_kind"] = "tls"
            payload["error"] = f"TLS handshake failed: {inner}"
        except (TimeoutError, socket.timeout):
            payload["error_kind"] = "timeout"
            payload["error"] = "connection timed out"
        except socket.gaierror:
            payload["error_kind"] = "dns"
            payload["error"] = "DNS resolution failed"
        except OSError as inner:
            payload["error_kind"] = "connection"
            payload["error"] = f"connection failed: {inner.strerror or inner}"
    except ssl.SSLError as exc:
        payload["error_kind"] = "tls"
        payload["error"] = f"TLS handshake failed: {exc}"
    except (TimeoutError, socket.timeout):
        payload["error_kind"] = "timeout"
        payload["error"] = "connection timed out"
    except socket.gaierror:
        payload["error_kind"] = "dns"
        payload["error"] = "DNS resolution failed"
    except OSError as exc:
        payload["error_kind"] = "connection"
        payload["error"] = f"connection failed: {exc.strerror or exc}"

    if tls_info is not None:
        payload["tls"] = tls_info
    if certificate is not None:
        now = datetime.datetime.now(datetime.timezone.utc)
        not_after = certificate["not_after"]
        not_before = certificate["not_before"]
        assert isinstance(not_after, datetime.datetime)
        assert isinstance(not_before, datetime.datetime)
        days_remaining = int((not_after - now).total_seconds() // 86400)
        payload["certificate"] = {
            **certificate,
            "not_before": not_before.isoformat(),
            "not_after": not_after.isoformat(),
            "not_before_epoch": int(not_before.timestamp()),
            "not_after_epoch": int(not_after.timestamp()),
        }
        payload["days_remaining"] = days_remaining
        payload["expired"] = now > not_after
        payload["expiring_soon"] = 0 <= days_remaining <= EXPIRING_SOON_DAYS
        payload["hostname_matches"] = _hostname_matches(certificate, host)
        payload["ok"] = True

    findings = (
        _certificate_findings(
            certificate,
            host,
            bool(payload["verified"]),
            payload["verify_error"] if isinstance(payload["verify_error"], str) else None,
            tls_info,
        )
        if certificate is not None
        else []
    )
    findings, counts, assessment = assemble(findings)
    payload["findings"] = findings
    payload["finding_counts"] = counts
    payload["assessment"] = assessment
    return payload
