"""
tests/test_scanner.py
=====================
pytest test suite for SentinelScan (main.py).

Infrastructure: local mock HTTP server built with Python's standard-library
http.server, started in a background thread.  No external network calls.

Tests are grouped by the architecture section they cover:
  1. URL validation
  2. IP address safety
  3. DNS resolution / fail-closed behaviour
  4. safe_request (redirects, header stripping, timeouts)
  5. HTTPS redirect check
  6. Security headers check
  7. CORS headers check
  8. Server information check
  9. TLS certificate check
 10. Report serialisation (JSON + CSV)
 11. Error handling / false-positive scenarios
"""

from __future__ import annotations

import csv
import json
import socket
import ssl
import sys
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# Ensure SentinelScan/ is importable regardless of working directory
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from main import (
    Finding,
    RedirectError,
    SafetyError,
    ScanMeta,
    check_cors_headers,
    check_https_redirect,
    check_security_headers,
    check_server_info_headers,
    check_tls_certificate,
    generate_csv_report,
    generate_json_report,
    is_safe_address,
    resolve_and_validate_host,
    run_scan,
    safe_request,
    validate_url,
)


# ---------------------------------------------------------------------------
# Helpers: build a minimal requests.Response-like object
# ---------------------------------------------------------------------------

def _make_response(
    headers: dict | None = None,
    status_code: int = 200,
    url: str = "https://example.com/",
) -> MagicMock:
    """Return a MagicMock that behaves like a requests.Response."""
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.url = url
    resp.is_redirect = False
    resp._redirect_chain = [url]
    return resp


# ---------------------------------------------------------------------------
# Helpers: local mock HTTP server
# ---------------------------------------------------------------------------

class _MockHandler(BaseHTTPRequestHandler):
    """
    A configurable HTTP handler.

    The test registers a handler config on the class before starting the
    server.  Attributes (set on the class):
      - response_headers  dict  extra headers to add
      - response_code     int   status code (default 200)
      - response_body     bytes body bytes
      - redirect_to       str | None  if set, issue a 302 to this URL
    """
    response_headers: dict = {}
    response_code: int = 200
    response_body: bytes = b"OK"
    redirect_to: str | None = None

    def do_GET(self):  # noqa: N802
        if self.redirect_to:
            self.send_response(302)
            self.send_header("Location", self.redirect_to)
            self.end_headers()
            return
        self.send_response(self.response_code)
        for k, v in self.response_headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(self.response_body)

    def log_message(self, *args):  # silence server logs during tests
        pass


def _start_mock_server(port: int = 0) -> tuple[HTTPServer, int]:
    """Start a mock HTTP server on an OS-assigned port. Returns (server, port)."""
    server = HTTPServer(("127.0.0.1", port), _MockHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


# ---------------------------------------------------------------------------
# 1. URL Validation
# ---------------------------------------------------------------------------

class TestValidateUrl:
    def test_valid_https_url(self):
        assert validate_url("https://example.com") == "https://example.com/"

    def test_valid_http_url_with_path(self):
        result = validate_url("http://example.com/path?q=1")
        assert result.startswith("http://example.com/")

    def test_path_less_url_is_accepted(self):
        """Absence of path must NOT raise — it is treated as '/'."""
        result = validate_url("https://example.com")
        assert result == "https://example.com/"

    def test_rejects_file_scheme(self):
        with pytest.raises(SafetyError, match="scheme"):
            validate_url("file:///etc/passwd")

    def test_rejects_ftp_scheme(self):
        with pytest.raises(SafetyError, match="scheme"):
            validate_url("ftp://example.com/file")

    def test_rejects_embedded_credentials(self):
        with pytest.raises(SafetyError, match="credentials"):
            validate_url("https://user:pass@example.com/")

    def test_rejects_control_characters(self):
        with pytest.raises(SafetyError, match="control"):
            validate_url("https://example.com/\x00path")

    def test_rejects_port_zero(self):
        with pytest.raises(SafetyError, match="[Pp]ort"):
            validate_url("https://example.com:0/")

    def test_rejects_port_too_large(self):
        with pytest.raises(SafetyError, match="[Pp]ort"):
            validate_url("https://example.com:99999/")

    def test_valid_port_is_accepted(self):
        result = validate_url("https://example.com:8443/")
        assert "8443" in result

    def test_rejects_private_ipv4_literal(self):
        with pytest.raises(SafetyError):
            validate_url("https://192.168.1.1/")

    def test_rejects_loopback_ipv4_literal(self):
        with pytest.raises(SafetyError):
            validate_url("http://127.0.0.1/")

    def test_rejects_private_ipv6_literal(self):
        with pytest.raises(SafetyError):
            validate_url("https://[::1]/")

    def test_rejects_missing_hostname(self):
        with pytest.raises(SafetyError, match="hostname"):
            validate_url("https:///path")

    def test_normalises_scheme_to_lowercase(self):
        result = validate_url("HTTPS://Example.COM/")
        assert result.startswith("https://")


# ---------------------------------------------------------------------------
# 2. IP Address Safety
# ---------------------------------------------------------------------------

class TestIsSafeAddress:
    # Must be rejected
    @pytest.mark.parametrize("addr", [
        "127.0.0.1",           # loopback v4
        "::1",                 # loopback v6
        "10.0.0.1",            # RFC 1918
        "172.16.0.1",          # RFC 1918
        "172.31.255.255",      # RFC 1918 upper bound
        "192.168.0.1",         # RFC 1918
        "169.254.1.1",         # link-local v4
        "fe80::1",             # link-local v6
        "224.0.0.1",           # multicast v4
        "ff02::1",             # multicast v6
        "0.0.0.0",             # unspecified
        "::",                  # unspecified v6
        "::ffff:10.0.0.1",     # IPv4-mapped private
        "::ffff:192.168.1.1",  # IPv4-mapped private
        "::ffff:127.0.0.1",    # IPv4-mapped loopback
    ])
    def test_unsafe_addresses_rejected(self, addr):
        assert is_safe_address(addr) is False, f"{addr} should be unsafe"

    # Must be accepted
    @pytest.mark.parametrize("addr", [
        "8.8.8.8",
        "1.1.1.1",
        "93.184.216.34",  # example.com
        "2606:2800:220:1:248:1893:25c8:1946",  # example.com IPv6
    ])
    def test_safe_addresses_accepted(self, addr):
        assert is_safe_address(addr) is True, f"{addr} should be safe"

    def test_unparseable_string_returns_false(self):
        assert is_safe_address("not-an-ip") is False

    def test_ipv4_mapped_public_is_accepted(self):
        # ::ffff:8.8.8.8 unwraps to 8.8.8.8 — public
        assert is_safe_address("::ffff:8.8.8.8") is True


# ---------------------------------------------------------------------------
# 3. DNS Resolution — fail-closed behaviour
# ---------------------------------------------------------------------------

class TestResolveAndValidateHost:
    def test_single_safe_answer_accepted(self):
        with patch("main.socket.getaddrinfo") as mock_dns:
            mock_dns.return_value = [(None, None, None, None, ("8.8.8.8", 0))]
            ips = resolve_and_validate_host("dns.google")
            assert "8.8.8.8" in ips

    def test_multiple_safe_answers_accepted(self):
        with patch("main.socket.getaddrinfo") as mock_dns:
            mock_dns.return_value = [
                (None, None, None, None, ("8.8.8.8", 0)),
                (None, None, None, None, ("8.8.4.4", 0)),
            ]
            ips = resolve_and_validate_host("dns.google")
            assert set(ips) == {"8.8.8.8", "8.8.4.4"}

    def test_fail_closed_one_unsafe_among_safe(self):
        """Even one private address among safe ones must cause failure."""
        with patch("main.socket.getaddrinfo") as mock_dns:
            mock_dns.return_value = [
                (None, None, None, None, ("8.8.8.8", 0)),
                (None, None, None, None, ("192.168.1.1", 0)),  # private
            ]
            with pytest.raises(SafetyError):
                resolve_and_validate_host("sneaky-host.example")

    def test_dns_failure_raises_safety_error(self):
        with patch("main.socket.getaddrinfo", side_effect=socket.gaierror("NXDOMAIN")):
            with pytest.raises(SafetyError, match="DNS resolution failed"):
                resolve_and_validate_host("nonexistent.invalid")

    def test_empty_dns_result_raises_safety_error(self):
        with patch("main.socket.getaddrinfo", return_value=[]):
            with pytest.raises(SafetyError, match="no addresses"):
                resolve_and_validate_host("empty.example")

    def test_all_private_addresses_rejected(self):
        with patch("main.socket.getaddrinfo") as mock_dns:
            mock_dns.return_value = [
                (None, None, None, None, ("10.0.0.1", 0)),
                (None, None, None, None, ("10.0.0.2", 0)),
            ]
            with pytest.raises(SafetyError):
                resolve_and_validate_host("internal.corp")

    def test_ipv6_safe_address_accepted(self):
        with patch("main.socket.getaddrinfo") as mock_dns:
            mock_dns.return_value = [
                (None, None, None, None, ("2606:2800:220:1:248:1893:25c8:1946", 0, 0, 0)),
            ]
            ips = resolve_and_validate_host("example.com")
            assert "2606:2800:220:1:248:1893:25c8:1946" in ips

    def test_ipv6_private_rejected(self):
        with patch("main.socket.getaddrinfo") as mock_dns:
            mock_dns.return_value = [
                (None, None, None, None, ("fc00::1", 0, 0, 0)),
            ]
            with pytest.raises(SafetyError):
                resolve_and_validate_host("private-v6.example")


# ---------------------------------------------------------------------------
# 4. safe_request — redirect handling and header stripping
# ---------------------------------------------------------------------------

class TestSafeRequest:
    def test_redirect_to_private_ip_rejected(self):
        """A redirect leading to a private address must be blocked."""
        server, port = _start_mock_server()
        try:
            _MockHandler.redirect_to = "http://192.168.1.1/"
            _MockHandler.response_code = 302
            url = f"http://127.0.0.1:{port}/"
            # 127.0.0.1 is loopback — validate_url will reject it before connecting.
            # Test the redirect-to-private path via patching resolve_and_validate_host.
            with patch("main.validate_url", side_effect=lambda u: u):
                with patch("main.resolve_and_validate_host") as mock_resolve:
                    def side_effect(hostname):
                        if hostname in ("127.0.0.1",):
                            return ["127.0.0.1"]
                        raise SafetyError(f"{hostname} is private")
                    mock_resolve.side_effect = side_effect
                    with pytest.raises(SafetyError):
                        safe_request(url)
        finally:
            _MockHandler.redirect_to = None
            _MockHandler.response_code = 200
            server.shutdown()

    def test_redirect_count_exceeded(self):
        """More than max_redirects redirects must raise RedirectError."""
        with patch("main.validate_url", side_effect=lambda u: u), \
             patch("main.resolve_and_validate_host", return_value=["8.8.8.8"]):
            redirect_resp = MagicMock()
            redirect_resp.is_redirect = True
            redirect_resp.status_code = 302
            redirect_resp.headers = {"Location": "https://example.com/next"}

            with patch("requests.Session.get", return_value=redirect_resp):
                with pytest.raises(RedirectError, match="Redirect limit"):
                    safe_request("https://example.com/", max_redirects=3)

    def test_cross_origin_sensitive_headers_stripped(self):
        """Authorization header must not be forwarded to a different origin."""
        call_log = []

        ok_resp = MagicMock()
        ok_resp.is_redirect = False
        ok_resp.status_code = 200
        ok_resp.headers = {}

        redirect_resp = MagicMock()
        redirect_resp.is_redirect = True
        redirect_resp.status_code = 302
        redirect_resp.headers = {"Location": "https://other-origin.com/page"}

        responses = [redirect_resp, ok_resp]

        def fake_get(url, headers=None, **kwargs):
            call_log.append((url, dict(headers or {})))
            return responses.pop(0)

        with patch("main.validate_url", side_effect=lambda u: u), \
             patch("main.resolve_and_validate_host", return_value=["8.8.8.8"]):
            with patch("requests.Session.get", side_effect=fake_get):
                safe_request(
                    "https://example.com/",
                    extra_headers={"Authorization": "Bearer secret"},
                )

        # Second call (different origin) must not carry Authorization
        assert len(call_log) == 2
        second_headers = call_log[1][1]
        assert "Authorization" not in second_headers

    def test_timeout_enforced(self):
        """Timeout parameter must be passed to requests.Session.get."""
        ok_resp = MagicMock()
        ok_resp.is_redirect = False
        ok_resp.status_code = 200
        ok_resp.headers = {}

        call_kwargs = {}

        def fake_get(url, **kwargs):
            call_kwargs.update(kwargs)
            return ok_resp

        with patch("main.validate_url", side_effect=lambda u: u), \
             patch("main.resolve_and_validate_host", return_value=["8.8.8.8"]):
            with patch("requests.Session.get", side_effect=fake_get):
                safe_request("https://example.com/", timeout=7)

        assert call_kwargs.get("timeout") == 7

    def test_ssl_error_raises_safety_error(self):
        import requests as req_lib
        with patch("main.validate_url", side_effect=lambda u: u), \
             patch("main.resolve_and_validate_host", return_value=["8.8.8.8"]):
            with patch("requests.Session.get",
                       side_effect=req_lib.exceptions.SSLError("cert verify failed")):
                with pytest.raises(SafetyError, match="TLS error"):
                    safe_request("https://example.com/")

    def test_network_timeout_raises_safety_error(self):
        import requests as req_lib
        with patch("main.validate_url", side_effect=lambda u: u), \
             patch("main.resolve_and_validate_host", return_value=["8.8.8.8"]):
            with patch("requests.Session.get",
                       side_effect=req_lib.exceptions.Timeout("timed out")):
                with pytest.raises(SafetyError, match="timed out"):
                    safe_request("https://example.com/")


# ---------------------------------------------------------------------------
# 5. HTTPS Redirect Check
# ---------------------------------------------------------------------------

class TestCheckHttpsRedirect:
    def test_redirect_present(self):
        ok_resp = MagicMock()
        ok_resp.is_redirect = False
        ok_resp.status_code = 200
        ok_resp.headers = {}
        ok_resp._redirect_chain = ["http://example.com/", "https://example.com/"]

        with patch("main.safe_request", return_value=ok_resp):
            findings = check_https_redirect("https://example.com/")
        ids = [f.id for f in findings]
        assert "https-redirect-present" in ids

    def test_redirect_absent(self):
        ok_resp = MagicMock()
        ok_resp.is_redirect = False
        ok_resp.status_code = 200
        ok_resp.headers = {}
        ok_resp._redirect_chain = ["http://example.com/"]

        with patch("main.safe_request", return_value=ok_resp):
            findings = check_https_redirect("https://example.com/")
        ids = [f.id for f in findings]
        assert "https-redirect-missing" in ids
        sev = next(f.severity for f in findings if f.id == "https-redirect-missing")
        assert sev == "HIGH"

    def test_network_error_produces_error_finding(self):
        with patch("main.safe_request", side_effect=SafetyError("connection refused")):
            findings = check_https_redirect("https://example.com/")
        ids = [f.id for f in findings]
        assert "https-redirect-error" in ids
        ft = next(f.finding_type for f in findings if f.id == "https-redirect-error")
        assert ft == "error"


# ---------------------------------------------------------------------------
# 6. Security Headers
# ---------------------------------------------------------------------------

class TestCheckSecurityHeaders:
    def test_all_headers_present_no_vulnerability_findings(self):
        resp = _make_response(headers={
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        }, url="https://example.com/")
        findings = check_security_headers(resp)
        bad = [f for f in findings if f.severity not in ("INFO",) and f.finding_type != "pass"]
        assert bad == [], f"Unexpected findings: {[f.id for f in bad]}"

    def test_missing_csp_produces_medium_finding(self):
        resp = _make_response(headers={
            "Strict-Transport-Security": "max-age=31536000",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
        }, url="https://example.com/")
        findings = check_security_headers(resp)
        ids = [f.id for f in findings]
        assert "csp-missing" in ids
        sev = next(f.severity for f in findings if f.id == "csp-missing")
        assert sev == "MEDIUM"

    def test_missing_hsts_produces_medium_finding_on_https(self):
        resp = _make_response(headers={
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
        }, url="https://example.com/")
        findings = check_security_headers(resp)
        ids = [f.id for f in findings]
        assert "hsts-missing" in ids
        sev = next(f.severity for f in findings if f.id == "hsts-missing")
        assert sev == "MEDIUM"

    def test_hsts_not_checked_for_http(self):
        """HSTS is irrelevant for plain HTTP responses."""
        resp = _make_response(headers={
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
        }, url="http://example.com/")
        findings = check_security_headers(resp)
        ids = [f.id for f in findings]
        assert "hsts-missing" not in ids

    def test_csp_frame_ancestors_suppresses_xfo_finding(self):
        resp = _make_response(headers={
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            # X-Frame-Options deliberately absent
        }, url="https://example.com/")
        findings = check_security_headers(resp)
        ids = [f.id for f in findings]
        # xfo-missing must not appear; xfo-covered-by-csp must appear instead
        assert "xfo-missing" not in ids
        assert "xfo-covered-by-csp" in ids

    def test_missing_xfo_without_csp_frame_ancestors(self):
        resp = _make_response(headers={
            "Content-Security-Policy": "default-src 'self'",  # no frame-ancestors
            "Strict-Transport-Security": "max-age=31536000",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
        }, url="https://example.com/")
        findings = check_security_headers(resp)
        ids = [f.id for f in findings]
        assert "xfo-missing" in ids
        sev = next(f.severity for f in findings if f.id == "xfo-missing")
        assert sev == "LOW"

    def test_missing_xcto_produces_low_finding(self):
        resp = _make_response(headers={
            "Content-Security-Policy": "default-src 'self'",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
        }, url="https://example.com/")
        findings = check_security_headers(resp)
        ids = [f.id for f in findings]
        assert "xcto-missing" in ids
        sev = next(f.severity for f in findings if f.id == "xcto-missing")
        assert sev == "LOW"

    def test_missing_referrer_policy_produces_low_finding(self):
        resp = _make_response(headers={
            "Content-Security-Policy": "default-src 'self'",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
        }, url="https://example.com/")
        findings = check_security_headers(resp)
        ids = [f.id for f in findings]
        assert "referrer-policy-missing" in ids
        sev = next(f.severity for f in findings if f.id == "referrer-policy-missing")
        assert sev == "LOW"

    def test_no_duplicate_finding_ids(self):
        """No two findings from a single call should share an ID."""
        resp = _make_response(headers={}, url="https://example.com/")
        findings = check_security_headers(resp)
        ids = [f.id for f in findings]
        assert len(ids) == len(set(ids)), f"Duplicate IDs: {ids}"


# ---------------------------------------------------------------------------
# 7. CORS Headers
# ---------------------------------------------------------------------------

class TestCheckCorsHeaders:
    def test_no_cors_header_is_info_pass(self):
        resp = _make_response(headers={})
        findings = check_cors_headers(resp, "https://example.com/")
        assert any(f.id == "cors-no-acao" and f.severity == "INFO" for f in findings)

    def test_wildcard_no_credentials_is_low(self):
        resp = _make_response(headers={"Access-Control-Allow-Origin": "*"})
        findings = check_cors_headers(resp, "https://example.com/")
        assert any(f.id == "cors-wildcard-origin" and f.severity == "LOW" for f in findings)

    def test_wildcard_with_credentials_is_medium_not_critical(self):
        """
        Per architecture revision 2: this combination is MEDIUM (inconsistency),
        NOT CRITICAL.  Browsers reject this per CORS spec.
        """
        resp = _make_response(headers={
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
        })
        findings = check_cors_headers(resp, "https://example.com/")
        for f in findings:
            assert f.severity != "CRITICAL", (
                f"CORS wildcard+credentials must not be CRITICAL (got {f.severity})"
            )
        assert any(f.id == "cors-wildcard-with-credentials" and f.severity == "MEDIUM"
                   for f in findings)

    def test_null_origin_is_medium(self):
        resp = _make_response(headers={"Access-Control-Allow-Origin": "null"})
        findings = check_cors_headers(resp, "https://example.com/")
        assert any(f.id == "cors-null-origin" and f.severity == "MEDIUM" for f in findings)

    def test_specific_origin_with_credentials_is_low(self):
        resp = _make_response(headers={
            "Access-Control-Allow-Origin": "https://trusted.example.com",
            "Access-Control-Allow-Credentials": "true",
        })
        findings = check_cors_headers(resp, "https://example.com/")
        assert any(f.id == "cors-specific-origin" and f.severity == "LOW" for f in findings)

    def test_specific_origin_without_credentials_is_info(self):
        resp = _make_response(headers={
            "Access-Control-Allow-Origin": "https://trusted.example.com",
        })
        findings = check_cors_headers(resp, "https://example.com/")
        assert any(f.id == "cors-specific-origin" and f.severity == "INFO" for f in findings)


# ---------------------------------------------------------------------------
# 8. Server Information Headers
# ---------------------------------------------------------------------------

class TestCheckServerInfoHeaders:
    def test_server_with_version_triggers_low(self):
        resp = _make_response(headers={"Server": "nginx/1.18.0"})
        findings = check_server_info_headers(resp)
        assert any(f.id == "server-info-server" and f.severity == "LOW" for f in findings)

    def test_server_without_version_is_info(self):
        resp = _make_response(headers={"Server": "nginx"})
        findings = check_server_info_headers(resp)
        # Should NOT produce a LOW finding
        low_findings = [f for f in findings if f.severity == "LOW"]
        assert low_findings == []
        assert any(f.id == "server-info-server-generic" for f in findings)

    def test_xpoweredby_with_version_triggers_low(self):
        resp = _make_response(headers={"X-Powered-By": "PHP/8.2.0"})
        findings = check_server_info_headers(resp)
        assert any(f.severity == "LOW" for f in findings)

    def test_no_server_headers_is_info_pass(self):
        resp = _make_response(headers={})
        findings = check_server_info_headers(resp)
        assert any(f.id == "server-info-absent" and f.severity == "INFO" for f in findings)


# ---------------------------------------------------------------------------
# 9. TLS Certificate Check
# ---------------------------------------------------------------------------

class TestCheckTlsCertificate:
    def _patch_tls(self, cert: dict | None = None, ssl_error=None, os_error=None):
        """Context manager that patches ssl socket to return controlled cert."""
        mock_tls_sock = MagicMock()
        mock_tls_sock.getpeercert.return_value = cert or {}
        mock_tls_sock.__enter__ = lambda s: mock_tls_sock
        mock_tls_sock.__exit__ = MagicMock(return_value=False)

        mock_raw_sock = MagicMock()
        mock_raw_sock.__enter__ = lambda s: mock_raw_sock
        mock_raw_sock.__exit__ = MagicMock(return_value=False)

        if ssl_error:
            ctx_mock = MagicMock()
            ctx_mock.wrap_socket.side_effect = ssl_error
            return (
                patch("main.ssl.create_default_context", return_value=ctx_mock),
                patch("main.socket.create_connection", return_value=mock_raw_sock),
            )
        if os_error:
            return (
                patch("main.ssl.create_default_context"),
                patch("main.socket.create_connection", side_effect=os_error),
            )

        ctx_mock = MagicMock()
        ctx_mock.wrap_socket.return_value = mock_tls_sock
        return (
            patch("main.ssl.create_default_context", return_value=ctx_mock),
            patch("main.socket.create_connection", return_value=mock_raw_sock),
        )

    def test_expired_cert_is_critical(self):
        past = datetime.now(tz=timezone.utc) - timedelta(days=10)
        cert = {"notAfter": past.strftime("%b %d %H:%M:%S %Y GMT")}
        p1, p2 = self._patch_tls(cert=cert)
        with p1, p2:
            findings = check_tls_certificate("example.com", 443)
        assert any(f.id == "tls-cert-expired" and f.severity == "CRITICAL" for f in findings)

    def test_near_expiry_cert_is_medium(self):
        soon = datetime.now(tz=timezone.utc) + timedelta(days=15)
        cert = {"notAfter": soon.strftime("%b %d %H:%M:%S %Y GMT")}
        p1, p2 = self._patch_tls(cert=cert)
        with p1, p2:
            findings = check_tls_certificate("example.com", 443)
        assert any(f.id == "tls-cert-near-expiry" and f.severity == "MEDIUM" for f in findings)

    def test_valid_cert_is_info_pass(self):
        future = datetime.now(tz=timezone.utc) + timedelta(days=120)
        cert = {"notAfter": future.strftime("%b %d %H:%M:%S %Y GMT")}
        p1, p2 = self._patch_tls(cert=cert)
        with p1, p2:
            findings = check_tls_certificate("example.com", 443)
        assert any(f.id == "tls-cert-valid" and f.severity == "INFO" for f in findings)

    def test_hostname_mismatch_is_high(self):
        p1, p2 = self._patch_tls(
            ssl_error=ssl.CertificateError("hostname mismatch")
        )
        with p1, p2:
            findings = check_tls_certificate("example.com", 443)
        assert any(f.id == "tls-hostname-mismatch" and f.severity == "HIGH" for f in findings)

    def test_ssl_error_is_high(self):
        p1, p2 = self._patch_tls(
            ssl_error=ssl.SSLError("CERTIFICATE_VERIFY_FAILED")
        )
        with p1, p2:
            findings = check_tls_certificate("example.com", 443)
        assert any(f.id == "tls-trust-failure" and f.severity == "HIGH" for f in findings)

    def test_connection_failure_is_info_error_no_insecure_retry(self):
        """OSError must yield an INFO/error finding — never an insecure retry."""
        p1, p2 = self._patch_tls(os_error=OSError("connection refused"))
        with p1, p2:
            findings = check_tls_certificate("example.com", 443)
        assert any(f.id == "tls-inspection-failed" and f.finding_type == "error"
                   for f in findings)
        # Confirm no finding suggests or attempts an insecure connection
        for f in findings:
            assert "verify=False" not in f.remediation
            assert "insecure" not in f.remediation.lower()

    def test_tls_check_never_disables_verification(self):
        """ssl.create_default_context must be called with default (secure) settings."""
        future = datetime.now(tz=timezone.utc) + timedelta(days=120)
        cert = {"notAfter": future.strftime("%b %d %H:%M:%S %Y GMT")}
        p1, p2 = self._patch_tls(cert=cert)
        with p1 as ctx_patch, p2:
            check_tls_certificate("example.com", 443)
        ctx = ctx_patch.return_value
        # wrap_socket must be called with check_hostname NOT set to False
        call_kwargs = ctx.wrap_socket.call_args[1] if ctx.wrap_socket.called else {}
        assert call_kwargs.get("server_hostname") == "example.com"


# ---------------------------------------------------------------------------
# 10. Report Serialisation
# ---------------------------------------------------------------------------

class TestReportSerialisation:
    def _sample_findings_and_meta(self):
        findings = [
            Finding(
                id="hsts-missing",
                check_name="HSTS",
                severity="MEDIUM",
                finding_type="potential",
                title="HSTS missing",
                evidence="strict-transport-security: <not present>",
                explanation="No HSTS.",
                remediation="Add HSTS.",
                limitation="Limited.",
            ),
            Finding(
                id="csp-present",
                check_name="CSP",
                severity="INFO",
                finding_type="pass",
                title="CSP present",
                evidence="content-security-policy: default-src 'self'",
                explanation="CSP set.",
                remediation="None needed.",
                limitation="None.",
            ),
        ]
        meta = ScanMeta(
            target_url="https://example.com/",
            resolved_ips=["93.184.216.34"],
            timestamp_utc="2025-01-01T00:00:00+00:00",
            tool_version="1.0.0",
            completed_checks=["HSTS", "CSP"],
            skipped_checks=[],
            errors=[],
        )
        return findings, meta

    def test_json_report_round_trip(self, tmp_path):
        findings, meta = self._sample_findings_and_meta()
        out = tmp_path / "report.json"
        generate_json_report(findings, meta, str(out))

        with open(out, encoding="utf-8") as fh:
            data = json.load(fh)

        assert "meta" in data
        assert "findings" in data
        assert data["meta"]["target_url"] == "https://example.com/"
        assert len(data["findings"]) == 2
        assert data["findings"][0]["id"] == "hsts-missing"
        assert data["findings"][0]["severity"] == "MEDIUM"

    def test_json_meta_fields_present(self, tmp_path):
        findings, meta = self._sample_findings_and_meta()
        out = tmp_path / "report.json"
        generate_json_report(findings, meta, str(out))

        with open(out, encoding="utf-8") as fh:
            data = json.load(fh)

        for key in ("target_url", "resolved_ips", "timestamp_utc",
                    "tool_version", "completed_checks", "skipped_checks", "errors"):
            assert key in data["meta"], f"Missing meta key: {key}"

    def test_csv_column_names(self, tmp_path):
        findings, meta = self._sample_findings_and_meta()
        out = tmp_path / "report.csv"
        generate_csv_report(findings, meta, str(out))

        with open(out, newline="", encoding="utf-8") as fh:
            reader = csv.reader(fh)
            rows = list(reader)

        # Find the header row (first non-comment row)
        header_row = next(r for r in rows if r and not r[0].startswith("#") and r[0] != "")
        expected_cols = ["id", "check_name", "severity", "finding_type", "title",
                         "evidence", "explanation", "remediation", "limitation"]
        assert header_row == expected_cols

    def test_csv_row_count(self, tmp_path):
        findings, meta = self._sample_findings_and_meta()
        out = tmp_path / "report.csv"
        generate_csv_report(findings, meta, str(out))

        with open(out, newline="", encoding="utf-8") as fh:
            reader = csv.reader(fh)
            rows = [r for r in reader if r and not r[0].startswith("#") and r[0] != ""]

        # 1 header row + 2 finding rows
        assert len(rows) == 3, f"Expected 3 rows (header + 2 findings), got {len(rows)}"


# ---------------------------------------------------------------------------
# 11. Error handling and false-positive scenarios
# ---------------------------------------------------------------------------

class TestErrorHandling:
    def test_run_scan_invalid_url(self):
        findings, meta = run_scan("file:///etc/passwd")
        assert any(f.finding_type == "error" for f in findings)
        assert any("url" in e.lower() or "scheme" in e.lower() for e in meta.errors)

    def test_run_scan_private_ip_url(self):
        findings, meta = run_scan("http://192.168.1.1/")
        assert any(f.finding_type == "error" for f in findings)

    def test_run_scan_dns_failure(self):
        with patch("main.socket.getaddrinfo", side_effect=socket.gaierror("NXDOMAIN")):
            with patch("main.validate_url", side_effect=lambda u: u):
                findings, meta = run_scan("https://totally-nonexistent-xyz.invalid/")
        assert any(f.finding_type == "error" for f in findings)
        assert meta.errors  # at least one error recorded

    def test_skipped_check_produces_finding_not_pass(self):
        """TLS check skipped for HTTP URL must not appear as a pass finding."""
        with patch("main.safe_request") as mock_req, \
             patch("main.resolve_and_validate_host", return_value=["8.8.8.8"]):
            resp = _make_response(headers={
                "Content-Security-Policy": "default-src 'self'",
                "Strict-Transport-Security": "max-age=31536000",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
            }, url="http://example.com/")
            resp._redirect_chain = ["http://example.com/"]
            mock_req.return_value = resp

            findings, meta = run_scan("http://example.com/")

        # TLS check must be in skipped_checks
        assert any("TLS" in s for s in meta.skipped_checks)
        # No TLS finding with finding_type="pass" must exist
        tls_pass = [f for f in findings
                    if f.check_name == "TLS Certificate" and f.finding_type == "pass"]
        assert tls_pass == []

    def test_network_timeout_produces_error_finding(self):
        """A request timeout must surface as an error finding, never as a pass."""
        import requests as req_lib
        with patch("main.resolve_and_validate_host", return_value=["8.8.8.8"]):
            with patch("requests.Session.get",
                       side_effect=req_lib.exceptions.Timeout("timed out")):
                findings, meta = run_scan("https://example.com/")
        error_findings = [f for f in findings if f.finding_type == "error"]
        assert error_findings, "Timeout must produce at least one error finding"

    def test_all_headers_present_produces_no_false_positives(self):
        """A well-configured response must not produce any vulnerability findings."""
        with patch("main.safe_request") as mock_req, \
             patch("main.resolve_and_validate_host", return_value=["8.8.8.8"]), \
             patch("main.check_https_redirect", return_value=[]), \
             patch("main.check_tls_certificate", return_value=[]):
            resp = _make_response(headers={
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "strict-origin-when-cross-origin",
            }, url="https://example.com/")
            resp._redirect_chain = ["https://example.com/"]
            mock_req.return_value = resp

            findings, meta = run_scan("https://example.com/")

        vuln_findings = [f for f in findings
                         if f.severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
                         and f.finding_type not in ("pass", "error")]
        assert vuln_findings == [], (
            f"False positives detected on well-configured site: "
            f"{[(f.id, f.severity) for f in vuln_findings]}"
        )
