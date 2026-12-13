"""Tests for `arsenal recon well-known`."""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
import unittest

from arsenal.core.errors import EXIT_ERROR, EXIT_OK, EXIT_USAGE
from arsenal.recon import well_known as recon_well_known
from tests.support import run_cli


class _LocalWellKnownServer:
    def __init__(self, routes: dict[str, tuple[int, dict[str, str], bytes]]) -> None:
        self.routes = routes
        routes_ref = routes

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                entry = routes_ref.get(self.path)
                if entry is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                status, headers, body = entry
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args) -> None:
                return

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


class ReconWellKnownTests(unittest.TestCase):
    def test_fetches_and_parses_robots_sitemap_and_security_txt(self) -> None:
        server: _LocalWellKnownServer | None = None
        routes: dict[str, tuple[int, dict[str, str], bytes]] = {}

        def _make_routes(port: int) -> None:
            routes["/robots.txt"] = (
                200,
                {"Content-Type": "text/plain"},
                (
                    f"User-agent: *\n"
                    f"Disallow: /admin/ # internal\n"
                    f"Allow: /public/\n"
                    f"Sitemap: http://localhost:{port}/sitemap.xml\n"
                ).encode("utf-8"),
            )
            routes["/sitemap.xml"] = (
                200,
                {"Content-Type": "application/xml"},
                (
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
                    f"  <url><loc>http://localhost:{port}/docs</loc></url>\n"
                    f"  <url><loc>http://localhost:{port}/api/v1</loc></url>\n"
                    "</urlset>\n"
                ).encode("utf-8"),
            )
            routes["/.well-known/security.txt"] = (
                200,
                {"Content-Type": "text/plain"},
                (
                    "# Security policy\n"
                    "Contact: mailto:security@example.com\n"
                    "Expires: 2027-01-01T00:00:00Z\n"
                    f"Policy: http://localhost:{port}/security-policy\n"
                    f"Canonical: http://localhost:{port}/.well-known/security.txt\n"
                ).encode("utf-8"),
            )

        server = _LocalWellKnownServer(routes)
        try:
            _make_routes(server.port)
            base = f"http://localhost:{server.port}"
            code, stdout, stderr = run_cli(
                ["recon", "well-known", base, "--format", "json"]
            )
            self.assertEqual(code, EXIT_OK, stderr)
            payload = json.loads(stdout)
            self.assertEqual(payload["base_url"], base)
            self.assertTrue(payload["files"]["robots"]["found"])
            self.assertIn("/admin/", payload["files"]["robots"]["disallow"])
            self.assertIn("/public/", payload["files"]["robots"]["allow"])
            self.assertEqual(
                payload["files"]["security_txt"]["fields"]["Contact"],
                ["mailto:security@example.com"],
            )
            self.assertIn(f"{base}/admin/", payload["urls"])
            self.assertIn(f"{base}/docs", payload["urls"])
            self.assertIn(f"{base}/security-policy", payload["urls"])

            code_plain, stdout_plain, _ = run_cli(
                ["recon", "well-known", base, "--format", "plain"]
            )
            self.assertEqual(code_plain, EXIT_OK)
            lines = stdout_plain.splitlines()
            self.assertEqual(lines, payload["urls"])
        finally:
            server.close()

    def test_cross_host_redirect_stopped_by_default_and_malformed_xml_handled(self) -> None:
        other = _LocalWellKnownServer(
            {
                "/robots.txt": (
                    200,
                    {"Content-Type": "text/plain"},
                    b"Disallow: /secret-other\n",
                )
            }
        )
        primary = _LocalWellKnownServer(
            {
                "/robots.txt": (
                    302,
                    {"Location": f"http://other.localhost:{other.port}/robots.txt"},
                    b"",
                ),
                "/sitemap.xml": (
                    200,
                    {"Content-Type": "application/xml"},
                    b"<!DOCTYPE foo [<!ENTITY xxe 'bad'>]><urlset/>",
                ),
            }
        )
        try:
            base = f"http://localhost:{primary.port}"
            payload = recon_well_known.collect(base)
            robots = payload["files"]["robots"]
            self.assertFalse(robots["found"])
            self.assertIn("cross-host redirect stopped", robots["error"])
            self.assertIn("redirect_stopped", robots)

            sitemap = payload["files"]["sitemap"]
            self.assertTrue(sitemap["found"])
            self.assertIn("DOCTYPE", sitemap["parse_error"])
            self.assertFalse(payload["files"]["security_txt"]["found"])
            self.assertEqual(payload["files"]["security_txt"]["http_status"], 404)
        finally:
            primary.close()
            other.close()

    def test_max_bytes_truncation_and_validation_errors(self) -> None:
        server = _LocalWellKnownServer(
            {
                "/robots.txt": (
                    200,
                    {"Content-Type": "text/plain"},
                    b"Disallow: /" + (b"a" * 200) + b"\n",
                )
            }
        )
        try:
            payload = recon_well_known.collect(
                f"http://localhost:{server.port}", max_bytes=32
            )
            self.assertTrue(payload["files"]["robots"]["truncated"])
            self.assertTrue(any("truncated" in w for w in payload["warnings"]))
        finally:
            server.close()

        self.assertEqual(
            run_cli(["recon", "well-known", "example.com", "--timeout", "0"])[0],
            EXIT_USAGE,
        )
        self.assertEqual(
            run_cli(["recon", "well-known", "example.com", "--max-bytes", "0"])[0],
            EXIT_USAGE,
        )
        self.assertEqual(
            run_cli(["recon", "well-known", "192.0.2.1"])[0],
            EXIT_ERROR,
        )


if __name__ == "__main__":
    unittest.main()
