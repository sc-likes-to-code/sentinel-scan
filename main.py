"""
SentinelScan — Automated Web Security Configuration Scanner
============================================================
Educational tool for IBM SkillsBuild Cyber Security 2026.

Checks authorized websites for common HTTP security misconfigurations
and basic TLS certificate issues.  Read-only, non-destructive.

Usage:
    python main.py <URL> [--output json|csv|both] [--report-dir ./reports] [--timeout 10]
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import socket
import ssl
import urllib.parse
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import requests
from requests import Response

# ---------------------------------------------------------------------------
# Version
# ---------------------------------------------------------------------------
TOOL_VERSION = "1.0.0"

# ---------------------------------------------------------------------------
# Colour helpers (graceful fallback if colorama is absent)
# ---------------------------------------------------------------------------
try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)
    _COLOURS = {
        "CRITICAL": Fore.RED + Style.BRIGHT,
        "HIGH":     Fore.RED,
        "MEDIUM":   Fore.YELLOW,
        "LOW":      Fore.CYAN,
        "INFO":     Fore.GREEN,
        "RESET":    Style.RESET_ALL,
        "BOLD":     Style.BRIGHT,
    }
except ImportError:
    _COLOURS = {k: "" for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "RESET", "BOLD")}


def _c(level: str, text: str) -> str:
    return f"{_COLOURS.get(level, '')}{text}{_COLOURS['RESET']}"


# ---------------------------------------------------------------------------
# Custom exceptions
# ---------------------------------------------------------------------------
class SafetyError(ValueError):
    """Raised when a URL or resolved address fails a safety check."""


class RedirectError(ValueError):
    """Raised when a redirect chain exceeds the limit or fails validation."""


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass
class Finding:
    id: str           # stable slug, e.g. "hsts-missing"
    check_name: str   # human label, e.g. "HSTS"
    severity: str     # CRITICAL / HIGH / MEDIUM / LOW / INFO
    finding_type: str # "confirmed" | "potential" | "pass" | "error"
    title: str
    evidence: str     # exact header value or absence note
    explanation: str
    remediation: str
    limitation: str


@dataclass
class ScanMeta:
    target_url: str
    resolved_ips: list
    timestamp_utc: str
    tool_version: str
    completed_checks: list = field(default_factory=list)
    skipped_checks: list  = field(default_factory=list)
    errors: list          = field(default_factory=list)


# ---------------------------------------------------------------------------
# Section 1 — URL & Network Safety
# ---------------------------------------------------------------------------

# Regex: detect version strings in Server / X-Powered-By headers
_VERSION_RE = re.compile(r"\d+\.\d+")

# Control characters (0x00–0x1F and 0x7F)
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")

ALLOWED_SCHEMES = {"http", "https"}

# Headers that must not be forwarded to a different origin after a redirect
_SENSITIVE_HEADERS = {"authorization", "cookie", "x-api-key", "x-auth-token"}


def validate_url(url: str) -> str:
    """
    Parse and validate a URL.

    Rejects:
    - Non-HTTP/S schemes
    - URLs with embedded credentials (user:pass@host)
    - Control characters anywhere in the URL
    - Ports outside 1–65535
    - Missing hostname
    - IP address literals that resolve to non-public addresses

    Returns the normalised URL string on success.
    Raises SafetyError on any violation.
    """
    if _CTRL_RE.search(url):
        raise SafetyError("URL contains control characters and cannot be used safely.")

    # urlparse raises ValueError for ports > 65535; convert to SafetyError.
    try:
        parsed = urllib.parse.urlparse(url)
        _ = parsed.port  # force evaluation — raises ValueError if port is out of range
    except ValueError as exc:
        raise SafetyError(f"URL has an invalid port number: {exc}") from exc

    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise SafetyError(
            f"Unsupported scheme '{parsed.scheme}'. Only http:// and https:// are allowed."
        )

    if not parsed.hostname:
        raise SafetyError("URL has no hostname.")

    # Reject embedded credentials
    if parsed.username or parsed.password:
        raise SafetyError(
            "URL must not contain embedded credentials (user:password@host)."
        )

    # Validate port range if explicitly supplied (port=0 is also invalid)
    if parsed.port is not None and not (1 <= parsed.port <= 65535):
        raise SafetyError(
            f"Port {parsed.port} is outside the valid range 1–65535."
        )

    # If the hostname is an IP literal, run it through the address safety check now.
    # SafetyError is a subclass of ValueError, so we must NOT catch it in the
    # except clause — catch only pure ValueError (non-IP hostname strings).
    hostname = parsed.hostname
    try:
        addr = ipaddress.ip_address(hostname)
    except ValueError:
        addr = None  # Not an IP literal — a regular hostname, resolved later

    if addr is not None and not is_safe_address(str(addr)):
        raise SafetyError(
            f"URL contains a non-public IP address literal ({addr}) and cannot be scanned."
        )

    # Rebuild with a normalised scheme+host (lowercase)
    normalised = urllib.parse.urlunparse((
        parsed.scheme.lower(),
        parsed.netloc.lower(),
        parsed.path or "/",
        parsed.params,
        parsed.query,
        "",  # strip fragment — not sent to server
    ))
    return normalised


def is_safe_address(ip_str: str) -> bool:
    """
    Return True only if the IP address is a globally routable, public address.

    Rejects:
    - Loopback          (127.0.0.0/8, ::1)
    - Private           (10/8, 172.16/12, 192.168/16, fc00::/7)
    - Link-local        (169.254/16, fe80::/10)
    - Multicast         (224.0.0.0/4, ff00::/8)
    - Reserved / unspecified
    - IPv4-mapped IPv6  (::ffff:192.168.x.x etc.)
    """
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False  # Unparseable — fail closed

    # Unwrap IPv4-mapped IPv6 (e.g. ::ffff:10.0.0.1 → 10.0.0.1)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped

    return (
        not addr.is_loopback
        and not addr.is_private
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def resolve_and_validate_host(hostname: str) -> list:
    """
    Resolve all A and AAAA records for hostname.

    Fail-closed: if ANY resolved address is non-public, raises SafetyError.
    Returns a list of validated IP strings.

    Why fail-closed?  An attacker controlling DNS could return a mix of public
    and private addresses hoping the scanner picks the public one for validation
    but the OS picks the private one for the actual connection.
    """
    try:
        results = socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        raise SafetyError(f"DNS resolution failed for '{hostname}': {exc}") from exc

    if not results:
        raise SafetyError(f"DNS returned no addresses for '{hostname}'.")

    ips = list({r[4][0] for r in results})  # deduplicate

    unsafe = [ip for ip in ips if not is_safe_address(ip)]
    if unsafe:
        # Do not expose internal IPs in the error message
        raise SafetyError(
            f"'{hostname}' resolves to one or more non-public addresses "
            f"and cannot be scanned. ({len(unsafe)} unsafe address(es) found)"
        )

    return ips


def _origin(url: str) -> str:
    """Return scheme+host+port as an origin string."""
    p = urllib.parse.urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def safe_request(
    url: str,
    *,
    timeout: int = 10,
    max_redirects: int = 5,
    extra_headers: Optional[dict] = None,
) -> Response:
    """
    Issue a GET request with manual redirect following.

    Safety guarantees:
    - validate_url() called on every destination before connecting
    - resolve_and_validate_host() called on every destination before connecting
    - Sensitive headers (Authorization, Cookie, …) are stripped on cross-origin redirects
    - Redirect chain capped at max_redirects
    - TLS certificate verification always enabled (verify=True)
    - Timeout enforced on every hop

    Returns the final Response with a custom attribute `_redirect_chain` (list of URLs).
    """
    current_url = validate_url(url)
    headers = dict(extra_headers or {})
    chain: list = []
    session = requests.Session()
    session.max_redirects = 1  # We handle redirects manually

    for hop in range(max_redirects + 1):
        parsed = urllib.parse.urlparse(current_url)
        resolve_and_validate_host(parsed.hostname)

        # Strip sensitive headers on cross-origin hops
        if chain:
            if _origin(current_url) != _origin(chain[-1]):
                headers = {
                    k: v for k, v in headers.items()
                    if k.lower() not in _SENSITIVE_HEADERS
                }

        try:
            resp = session.get(
                current_url,
                headers=headers,
                allow_redirects=False,
                timeout=timeout,
                verify=True,
            )
        except requests.exceptions.SSLError as exc:
            raise SafetyError(f"TLS error connecting to {current_url}: {exc}") from exc
        except requests.exceptions.Timeout as exc:
            raise SafetyError(f"Request timed out connecting to {current_url}.") from exc
        except requests.exceptions.ConnectionError as exc:
            raise SafetyError(f"Connection failed for {current_url}: {exc}") from exc

        chain.append(current_url)

        if resp.is_redirect or resp.status_code in (301, 302, 303, 307, 308):
            if hop == max_redirects:
                raise RedirectError(
                    f"Redirect limit ({max_redirects}) exceeded. Last URL: {current_url}"
                )
            location = resp.headers.get("Location", "")
            if not location:
                break
            # Resolve relative redirects
            current_url = urllib.parse.urljoin(current_url, location)
            continue

        resp._redirect_chain = chain  # type: ignore[attr-defined]
        return resp

    resp._redirect_chain = chain  # type: ignore[attr-defined]
    return resp


# ---------------------------------------------------------------------------
# Section 2 — Security Checks
# ---------------------------------------------------------------------------

def check_https_redirect(base_url: str, timeout: int = 10) -> list:
    """
    Check whether plain-HTTP traffic is redirected to HTTPS.

    If the supplied URL is already HTTPS, we also test its HTTP equivalent.
    Returns a list of Finding objects.
    """
    findings = []
    parsed = urllib.parse.urlparse(base_url)
    http_url = urllib.parse.urlunparse(("http", parsed.netloc, parsed.path or "/",
                                        parsed.params, parsed.query, ""))

    try:
        resp = safe_request(http_url, timeout=timeout, max_redirects=5)
        final_url = resp._redirect_chain[-1] if resp._redirect_chain else http_url  # type: ignore[attr-defined]
        redirected_to_https = urllib.parse.urlparse(final_url).scheme == "https"

        if redirected_to_https:
            findings.append(Finding(
                id="https-redirect-present",
                check_name="HTTPS Redirect",
                severity="INFO",
                finding_type="pass",
                title="HTTP traffic is redirected to HTTPS",
                evidence=f"HTTP request to {http_url} ended at {final_url}",
                explanation="The server correctly redirects unencrypted HTTP requests to the secure HTTPS version.",
                remediation="No action required.",
                limitation="This check only follows the redirect chain; it does not verify HSTS preloading.",
            ))
        else:
            findings.append(Finding(
                id="https-redirect-missing",
                check_name="HTTPS Redirect",
                severity="HIGH",
                finding_type="confirmed",
                title="No HTTPS redirect detected",
                evidence=f"HTTP request to {http_url} ended at {final_url} (scheme: {urllib.parse.urlparse(final_url).scheme})",
                explanation=(
                    "Users who visit the site over plain HTTP are not automatically upgraded to HTTPS. "
                    "This means passwords, session tokens, and personal data can be intercepted by an "
                    "attacker on the same network (a 'man-in-the-middle' attack)."
                ),
                remediation=(
                    "Configure your web server to issue a 301 Permanent Redirect from http:// to https://. "
                    "In Apache use RewriteRule; in Nginx use 'return 301 https://$host$request_uri;'."
                ),
                limitation=(
                    "This check tests one HTTP path. Some servers redirect only the root path "
                    "or only respond differently behind a load balancer."
                ),
            ))
    except (SafetyError, RedirectError) as exc:
        findings.append(Finding(
            id="https-redirect-error",
            check_name="HTTPS Redirect",
            severity="INFO",
            finding_type="error",
            title="HTTPS redirect check could not be completed",
            evidence=str(exc),
            explanation="The check was skipped or failed due to a network or safety error.",
            remediation="Verify the target is reachable and that no redirect leads to a private address.",
            limitation="Check result is inconclusive.",
        ))
    return findings


def check_security_headers(response: Response) -> list:
    """
    Inspect important HTTP security headers.

    Headers checked: CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy.

    Deduplication: if CSP contains 'frame-ancestors', the X-Frame-Options finding
    is suppressed because CSP frame-ancestors supersedes X-Frame-Options in modern browsers.
    """
    findings = []
    headers = {k.lower(): v for k, v in response.headers.items()}
    is_https = response.url.startswith("https://")

    # --- Content-Security-Policy ---
    csp = headers.get("content-security-policy", "")
    if csp:
        findings.append(Finding(
            id="csp-present",
            check_name="Content-Security-Policy",
            severity="INFO",
            finding_type="pass",
            title="Content-Security-Policy header is present",
            evidence=f"content-security-policy: {csp[:200]}",
            explanation="CSP restricts which resources a browser is allowed to load, reducing XSS risk.",
            remediation="No action required. Review the policy periodically for overly broad directives.",
            limitation="Presence of the header does not guarantee the policy is effective. Policy auditing is outside this tool's scope.",
        ))
    else:
        findings.append(Finding(
            id="csp-missing",
            check_name="Content-Security-Policy",
            severity="MEDIUM",
            finding_type="potential",
            title="Content-Security-Policy header is missing",
            evidence="content-security-policy: <not present>",
            explanation=(
                "Without a CSP, browsers will load scripts and resources from any origin. "
                "This makes the site more susceptible to Cross-Site Scripting (XSS) attacks, "
                "where malicious scripts are injected into the page."
            ),
            remediation=(
                "Add a Content-Security-Policy response header. Start with "
                "'Content-Security-Policy: default-src \\'self\\';' and expand as needed. "
                "Use report-only mode during roll-out to avoid breaking functionality."
            ),
            limitation=(
                "Absence of CSP does not confirm XSS is possible — it is a missing defence layer. "
                "The actual risk depends on how the application handles untrusted input."
            ),
        ))
    csp_has_frame_ancestors = "frame-ancestors" in csp.lower()

    # --- Strict-Transport-Security ---
    hsts = headers.get("strict-transport-security", "")
    if is_https:
        if hsts:
            findings.append(Finding(
                id="hsts-present",
                check_name="HSTS",
                severity="INFO",
                finding_type="pass",
                title="Strict-Transport-Security header is present",
                evidence=f"strict-transport-security: {hsts}",
                explanation="HSTS tells browsers to always use HTTPS for this site, preventing protocol-downgrade attacks.",
                remediation="No action required. Ensure max-age is at least 31536000 (one year) for strong protection.",
                limitation="HSTS only protects users after the first visit unless the domain is preloaded.",
            ))
        else:
            findings.append(Finding(
                id="hsts-missing",
                check_name="HSTS",
                severity="MEDIUM",
                finding_type="potential",
                title="Strict-Transport-Security (HSTS) header is missing",
                evidence="strict-transport-security: <not present>",
                explanation=(
                    "Without HSTS, browsers may attempt the first connection over HTTP even when "
                    "HTTPS is available. An attacker on the network could intercept this initial "
                    "request before the HTTPS redirect happens (an 'SSL stripping' attack)."
                ),
                remediation=(
                    "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains\n"
                    "Consider submitting the domain for HSTS preloading at https://hstspreload.org/"
                ),
                limitation=(
                    "This check is only relevant for HTTPS sites. "
                    "HSTS cannot protect against a compromised CA or certificate misissuance."
                ),
            ))

    # --- X-Content-Type-Options ---
    xcto = headers.get("x-content-type-options", "")
    if xcto.lower().strip() == "nosniff":
        findings.append(Finding(
            id="xcto-present",
            check_name="X-Content-Type-Options",
            severity="INFO",
            finding_type="pass",
            title="X-Content-Type-Options: nosniff is set",
            evidence=f"x-content-type-options: {xcto}",
            explanation="Prevents browsers from MIME-sniffing a response away from its declared content type.",
            remediation="No action required.",
            limitation="Only effective in browsers that support MIME sniffing prevention.",
        ))
    else:
        findings.append(Finding(
            id="xcto-missing",
            check_name="X-Content-Type-Options",
            severity="LOW",
            finding_type="potential",
            title="X-Content-Type-Options header is missing or not set to 'nosniff'",
            evidence=f"x-content-type-options: {xcto if xcto else '<not present>'}",
            explanation=(
                "Browsers may try to 'sniff' the content type of a response. "
                "An attacker could serve a malicious script as a different MIME type and have it executed."
            ),
            remediation="Add: X-Content-Type-Options: nosniff",
            limitation="Impact depends on how the application serves user-uploaded or dynamic content.",
        ))

    # --- X-Frame-Options (suppressed if CSP has frame-ancestors) ---
    if not csp_has_frame_ancestors:
        xfo = headers.get("x-frame-options", "")
        if xfo:
            findings.append(Finding(
                id="xfo-present",
                check_name="X-Frame-Options",
                severity="INFO",
                finding_type="pass",
                title="X-Frame-Options header is present",
                evidence=f"x-frame-options: {xfo}",
                explanation="Prevents the page from being embedded in a frame on another site, mitigating clickjacking.",
                remediation="No action required. Consider migrating to CSP frame-ancestors for finer control.",
                limitation="X-Frame-Options is superseded by CSP frame-ancestors in modern browsers.",
            ))
        else:
            findings.append(Finding(
                id="xfo-missing",
                check_name="X-Frame-Options",
                severity="LOW",
                finding_type="potential",
                title="X-Frame-Options header is missing (no CSP frame-ancestors found)",
                evidence="x-frame-options: <not present>",
                explanation=(
                    "Without framing controls, the page could be embedded in an invisible iframe on "
                    "a malicious website to trick users into clicking hidden buttons — a clickjacking attack."
                ),
                remediation=(
                    "Add: X-Frame-Options: DENY (or SAMEORIGIN if framing within your own site is needed).\n"
                    "Alternatively, use Content-Security-Policy: frame-ancestors 'none';"
                ),
                limitation=(
                    "Clickjacking risk depends on whether the page contains sensitive actions. "
                    "Static informational pages are generally low-risk."
                ),
            ))
    else:
        # CSP frame-ancestors is present — log as INFO, no clickjacking finding raised
        findings.append(Finding(
            id="xfo-covered-by-csp",
            check_name="X-Frame-Options",
            severity="INFO",
            finding_type="pass",
            title="Framing controlled by CSP frame-ancestors (X-Frame-Options check skipped)",
            evidence=f"content-security-policy contains 'frame-ancestors': {csp[:200]}",
            explanation="CSP frame-ancestors provides equivalent or stronger framing protection than X-Frame-Options.",
            remediation="No action required.",
            limitation="Older browsers that do not support CSP will not respect frame-ancestors.",
        ))

    # --- Referrer-Policy ---
    rp = headers.get("referrer-policy", "")
    if rp:
        findings.append(Finding(
            id="referrer-policy-present",
            check_name="Referrer-Policy",
            severity="INFO",
            finding_type="pass",
            title="Referrer-Policy header is present",
            evidence=f"referrer-policy: {rp}",
            explanation="Controls how much referrer information is sent when navigating to other sites.",
            remediation="No action required. Prefer 'strict-origin-when-cross-origin' or stricter.",
            limitation="This check only confirms presence, not that the policy value is appropriately restrictive.",
        ))
    else:
        findings.append(Finding(
            id="referrer-policy-missing",
            check_name="Referrer-Policy",
            severity="LOW",
            finding_type="potential",
            title="Referrer-Policy header is missing",
            evidence="referrer-policy: <not present>",
            explanation=(
                "Without an explicit policy, browsers use their default behaviour, which may include "
                "sending the full URL (including query parameters) as the Referer header to third-party sites. "
                "This can inadvertently leak sensitive tokens or paths."
            ),
            remediation="Add: Referrer-Policy: strict-origin-when-cross-origin",
            limitation="Risk depends on whether URLs contain sensitive query parameters.",
        ))

    return findings


def check_cors_headers(response: Response, request_url: str) -> list:
    """
    Evaluate CORS-related response headers.

    Severity rationale:
    - Wildcard + credentials: MEDIUM (configuration inconsistency).
      Browsers reject credentialed requests when ACAO=*, so this is not
      directly browser-exploitable, but non-browser clients ignore CORS.
    - Wildcard only: LOW (read-only cross-origin access allowed).
    - Null origin: MEDIUM (file:// and sandboxed iframes can match 'null').
    - Specific origin + credentials: LOW / INFO (likely intentional, document it).
    """
    findings = []
    headers = {k.lower(): v for k, v in response.headers.items()}

    acao = headers.get("access-control-allow-origin", "")
    acac = headers.get("access-control-allow-credentials", "").lower() == "true"

    if not acao:
        findings.append(Finding(
            id="cors-no-acao",
            check_name="CORS",
            severity="INFO",
            finding_type="pass",
            title="No CORS Access-Control-Allow-Origin header present",
            evidence="access-control-allow-origin: <not present>",
            explanation="The server does not expose a CORS policy; cross-origin requests will be blocked by browsers by default.",
            remediation="No action required unless cross-origin access is intentional.",
            limitation="Absence of CORS headers does not prevent server-side access from non-browser clients.",
        ))
        return findings

    if acao == "*" and acac:
        findings.append(Finding(
            id="cors-wildcard-with-credentials",
            check_name="CORS",
            severity="MEDIUM",
            finding_type="potential",
            title="CORS wildcard origin combined with Allow-Credentials: true (configuration inconsistency)",
            evidence=f"access-control-allow-origin: {acao} | access-control-allow-credentials: true",
            explanation=(
                "The server sends both 'Access-Control-Allow-Origin: *' and "
                "'Access-Control-Allow-Credentials: true'. According to the CORS specification, "
                "browsers will REJECT credentialed cross-origin requests when the origin is a wildcard — "
                "so this combination is not exploitable by standard web browsers. "
                "However, non-browser HTTP clients (curl, server-side code) do not enforce CORS and "
                "may send credentials freely regardless of these headers. "
                "The configuration is inconsistent and should be tightened."
            ),
            remediation=(
                "If cross-origin credentialed access is required, replace '*' with the specific "
                "allowed origin(s). If no cross-origin access is needed, remove both headers."
            ),
            limitation=(
                "This check cannot determine whether non-browser clients are actually sending credentials. "
                "Exploitability requires additional evidence beyond the header configuration alone."
            ),
        ))

    elif acao == "*":
        findings.append(Finding(
            id="cors-wildcard-origin",
            check_name="CORS",
            severity="LOW",
            finding_type="potential",
            title="CORS allows any origin (wildcard)",
            evidence=f"access-control-allow-origin: {acao}",
            explanation=(
                "Any website can make cross-origin GET requests and read the response. "
                "For public APIs this is often intentional. For pages returning "
                "user-specific or sensitive data, this is a risk."
            ),
            remediation=(
                "If the resource is genuinely public, the wildcard is acceptable. "
                "Otherwise, specify the allowed origins explicitly."
            ),
            limitation=(
                "This check does not know whether the response body contains sensitive data. "
                "A wildcard on a truly public resource is a low risk."
            ),
        ))

    elif acao.strip().lower() == "null":
        findings.append(Finding(
            id="cors-null-origin",
            check_name="CORS",
            severity="MEDIUM",
            finding_type="potential",
            title="CORS allows 'null' origin",
            evidence=f"access-control-allow-origin: {acao}",
            explanation=(
                "The 'null' origin is sent by browsers for requests from local files (file://) "
                "and sandboxed iframes. Allowing it grants those contexts cross-origin access, "
                "which may not be intentional and can be abused via sandboxed iframe injection."
            ),
            remediation="Remove 'null' from the allowed origins unless there is a specific, documented requirement.",
            limitation="Exploitability depends on whether the site is targeted by sandboxed-iframe-based attacks.",
        ))

    else:
        # Specific origin
        cred_note = " (with credentials)" if acac else ""
        findings.append(Finding(
            id="cors-specific-origin",
            check_name="CORS",
            severity="LOW" if acac else "INFO",
            finding_type="potential" if acac else "pass",
            title=f"CORS allows specific origin{cred_note}",
            evidence=f"access-control-allow-origin: {acao}" + (" | access-control-allow-credentials: true" if acac else ""),
            explanation=(
                f"Cross-origin requests from '{acao}' are permitted{cred_note}. "
                "This appears intentional. Verify that the listed origin is a trusted domain you control."
            ),
            remediation=(
                f"Confirm that '{acao}' is a trusted origin you control. "
                "If credentials are shared, ensure the origin cannot be spoofed or taken over."
            ),
            limitation="This check cannot verify domain ownership or whether the origin has been compromised.",
        ))

    return findings


def check_server_info_headers(response: Response) -> list:
    """
    Flag Server and X-Powered-By headers that expose version strings.

    A header that names the software without a version (e.g. 'Server: nginx')
    is informational but not flagged as a vulnerability.
    """
    findings = []
    headers = {k.lower(): v for k, v in response.headers.items()}

    for header_name in ("server", "x-powered-by"):
        value = headers.get(header_name, "")
        if not value:
            continue
        if _VERSION_RE.search(value):
            findings.append(Finding(
                id=f"server-info-{header_name.replace('-', '')}",
                check_name="Server Information Disclosure",
                severity="LOW",
                finding_type="confirmed",
                title=f"'{header_name}' header exposes a version string",
                evidence=f"{header_name}: {value}",
                explanation=(
                    f"The '{header_name}' header reveals specific software version information ({value!r}). "
                    "Attackers can use this to identify known vulnerabilities for that version without "
                    "having to probe further."
                ),
                remediation=(
                    f"Configure the server to suppress or genericise the '{header_name}' header. "
                    "In Nginx: 'server_tokens off;'. In Apache: 'ServerTokens Prod; ServerSignature Off;'."
                ),
                limitation=(
                    "Removing version headers reduces reconnaissance ease but does not fix underlying "
                    "vulnerabilities. Keeping software patched is the primary control."
                ),
            ))
        else:
            # Present but no version number — low-value information only
            findings.append(Finding(
                id=f"server-info-{header_name.replace('-', '')}-generic",
                check_name="Server Information Disclosure",
                severity="INFO",
                finding_type="pass",
                title=f"'{header_name}' header present but does not expose a version string",
                evidence=f"{header_name}: {value}",
                explanation="The header names the software type but not a specific version. This is low-risk.",
                remediation="Optionally suppress the header entirely for defence-in-depth.",
                limitation="Software type alone provides limited reconnaissance value.",
            ))

    if not any(headers.get(h) for h in ("server", "x-powered-by")):
        findings.append(Finding(
            id="server-info-absent",
            check_name="Server Information Disclosure",
            severity="INFO",
            finding_type="pass",
            title="No server identification headers found",
            evidence="server: <not present> | x-powered-by: <not present>",
            explanation="The server does not advertise software identity or version.",
            remediation="No action required.",
            limitation="Absence of these headers does not prevent all fingerprinting techniques.",
        ))

    return findings


def check_tls_certificate(hostname: str, port: int = 443) -> list:
    """
    Inspect the TLS certificate for the given hostname using a raw SSL socket.

    Completely independent of the HTTP fetch layer.
    certificate verification is ALWAYS enabled — this function never
    retries with verification disabled.

    Five outcomes:
    1. Certificate expired          → CRITICAL
    2. Certificate near-expiry      → MEDIUM  (≤ 30 days)
    3. Hostname mismatch            → HIGH
    4. Trust / chain failure        → HIGH
    5. Inspection failure (network) → INFO / error
    6. Certificate valid            → INFO / pass
    """
    findings = []
    ctx = ssl.create_default_context()

    try:
        with socket.create_connection((hostname, port), timeout=10) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert()
    except ssl.CertificateError as exc:
        findings.append(Finding(
            id="tls-hostname-mismatch",
            check_name="TLS Certificate",
            severity="HIGH",
            finding_type="confirmed",
            title="TLS certificate hostname mismatch",
            evidence=str(exc),
            explanation=(
                "The certificate presented by the server does not match the hostname you requested. "
                "This could indicate a misconfigured server or, in a worst case, a man-in-the-middle attack."
            ),
            remediation=(
                "Ensure the certificate is issued for the correct domain name. "
                "Use a certificate that includes the hostname as a Subject Alternative Name (SAN)."
            ),
            limitation=(
                "This check uses the system trust store. It cannot assess whether the certificate "
                "was issued by a trusted CA for your specific organisation's requirements."
            ),
        ))
        return findings

    except ssl.SSLError as exc:
        findings.append(Finding(
            id="tls-trust-failure",
            check_name="TLS Certificate",
            severity="HIGH",
            finding_type="confirmed",
            title="TLS certificate trust or handshake failure",
            evidence=str(exc),
            explanation=(
                "The TLS handshake failed. This may mean the certificate is self-signed, "
                "issued by an untrusted CA, uses a deprecated cipher, or the server configuration is broken."
            ),
            remediation=(
                "Obtain a certificate from a trusted public CA (e.g. Let's Encrypt). "
                "Ensure the full certificate chain is served. Check TLS protocol and cipher configuration."
            ),
            limitation=(
                "This check uses the system trust store. Certificates trusted by your organisation's "
                "internal CA will fail this check on systems without that CA installed."
            ),
        ))
        return findings

    except OSError as exc:
        findings.append(Finding(
            id="tls-inspection-failed",
            check_name="TLS Certificate",
            severity="INFO",
            finding_type="error",
            title="TLS certificate inspection could not be completed",
            evidence=f"Network or socket error: {type(exc).__name__}",
            explanation="The TLS certificate could not be fetched due to a network or connection error.",
            remediation="Verify the host is reachable on port 443 and that no firewall is blocking the connection.",
            limitation="Check result is inconclusive. The certificate may be valid.",
        ))
        return findings

    # Parse expiry
    not_after_str = cert.get("notAfter", "")
    try:
        not_after = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        findings.append(Finding(
            id="tls-expiry-parse-error",
            check_name="TLS Certificate",
            severity="INFO",
            finding_type="error",
            title="Could not parse certificate expiry date",
            evidence=f"notAfter field: {not_after_str!r}",
            explanation="The certificate expiry date was returned in an unexpected format.",
            remediation="Inspect the certificate manually using: openssl s_client -connect hostname:443",
            limitation="Check result is inconclusive.",
        ))
        return findings

    now = datetime.now(tz=timezone.utc)
    days_remaining = (not_after - now).days

    if days_remaining < 0:
        findings.append(Finding(
            id="tls-cert-expired",
            check_name="TLS Certificate",
            severity="CRITICAL",
            finding_type="confirmed",
            title="TLS certificate has EXPIRED",
            evidence=f"Certificate expired on {not_after.date()} ({abs(days_remaining)} days ago)",
            explanation=(
                "An expired certificate causes browser warnings and breaks HTTPS for all users. "
                "It also means the server's identity is no longer cryptographically vouched for."
            ),
            remediation="Renew the certificate immediately. Consider using Let's Encrypt with auto-renewal.",
            limitation=(
                "This check inspects the certificate presented by the server using the system trust store. "
                "It cannot assess revocation status or certificate transparency logs."
            ),
        ))
    elif days_remaining <= 30:
        findings.append(Finding(
            id="tls-cert-near-expiry",
            check_name="TLS Certificate",
            severity="MEDIUM",
            finding_type="confirmed",
            title=f"TLS certificate expires in {days_remaining} day(s)",
            evidence=f"Certificate expires on {not_after.date()} ({days_remaining} days remaining)",
            explanation=(
                "The certificate is close to its expiry date. If not renewed before expiry, "
                "HTTPS will break and users will see security warnings."
            ),
            remediation="Renew the certificate now. Automate renewal (e.g. certbot --renew).",
            limitation=(
                "This check uses the system clock and trust store. "
                "It cannot assess revocation status."
            ),
        ))
    else:
        findings.append(Finding(
            id="tls-cert-valid",
            check_name="TLS Certificate",
            severity="INFO",
            finding_type="pass",
            title=f"TLS certificate is valid ({days_remaining} days remaining)",
            evidence=f"Certificate expires on {not_after.date()}",
            explanation="The certificate is valid, trusted by the system store, and not near expiry.",
            remediation="No action required.",
            limitation=(
                "This check inspects the certificate using the system trust store. "
                "It cannot assess certificate transparency, revocation status, or internal CA policies."
            ),
        ))

    return findings


# ---------------------------------------------------------------------------
# Section 3 — Report Generation
# ---------------------------------------------------------------------------

def generate_json_report(findings: list, meta: ScanMeta, path: str) -> None:
    """Write a JSON report containing scan metadata and all findings."""
    data = {
        "meta": asdict(meta),
        "findings": [asdict(f) for f in findings],
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, default=str)


def generate_csv_report(findings: list, meta: ScanMeta, path: str) -> None:
    """
    Write a CSV report.

    The first rows are meta-information (key, value pairs), separated from
    findings rows by a blank line.
    """
    fieldnames = ["id", "check_name", "severity", "finding_type", "title",
                  "evidence", "explanation", "remediation", "limitation"]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        # Meta block
        writer.writerow(["# SentinelScan Report"])
        for key, value in asdict(meta).items():
            writer.writerow([f"# {key}", str(value)])
        writer.writerow([])
        # Findings
        writer.writerow(fieldnames)
        for f in findings:
            d = asdict(f)
            writer.writerow([d[col] for col in fieldnames])


def print_terminal_summary(findings: list, meta: ScanMeta) -> None:
    """Print a colour-coded terminal summary grouped by severity."""
    severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    grouped: dict = {s: [] for s in severity_order}
    for f in findings:
        grouped.get(f.severity, grouped["INFO"]).append(f)

    print()
    print(_c("BOLD", "=" * 70))
    print(_c("BOLD", f"  SentinelScan Results — {meta.target_url}"))
    print(_c("BOLD", f"  Scanned at: {meta.timestamp_utc}"))
    print(_c("BOLD", "=" * 70))

    for sev in severity_order:
        for f in grouped[sev]:
            icon = {"CRITICAL": "✖", "HIGH": "✖", "MEDIUM": "⚠", "LOW": "ℹ", "INFO": "✔"}.get(sev, "·")
            print(f"\n  {_c(sev, icon + ' [' + sev + ']')}  {f.title}")
            print(f"     Check    : {f.check_name}")
            print(f"     Type     : {f.finding_type}")
            print(f"     Evidence : {f.evidence[:120]}")
            if f.finding_type not in ("pass", "error"):
                print(f"     Fix      : {f.remediation[:120]}")

    counts = {s: len(grouped[s]) for s in severity_order if grouped[s]}
    print()
    print(_c("BOLD", "  Summary: ") + "  ".join(
        _c(s, f"{s}: {c}") for s, c in counts.items()
    ))

    if meta.errors:
        print()
        print(_c("MEDIUM", "  Errors / skipped checks:"))
        for e in meta.errors:
            print(f"    - {e}")

    print()
    print(_c("BOLD", "-" * 70))
    print(
        "  DISCLAIMER: SentinelScan checks configuration signals only.\n"
        "  A clean scan does NOT mean the site is free of vulnerabilities.\n"
        "  Only scan websites you are authorised to test."
    )
    print(_c("BOLD", "-" * 70))
    print()


# ---------------------------------------------------------------------------
# Section 4 — Orchestration
# ---------------------------------------------------------------------------

def run_scan(url: str, timeout: int = 10) -> tuple:
    """
    Orchestrate all checks for a given URL.

    Returns (findings, meta).
    """
    timestamp = datetime.now(tz=timezone.utc).isoformat()
    meta = ScanMeta(
        target_url=url,
        resolved_ips=[],
        timestamp_utc=timestamp,
        tool_version=TOOL_VERSION,
    )

    all_findings: list = []

    # Step 1 — Validate URL
    try:
        validated_url = validate_url(url)
    except SafetyError as exc:
        meta.errors.append(f"URL validation failed: {exc}")
        all_findings.append(Finding(
            id="url-validation-error",
            check_name="URL Validation",
            severity="INFO",
            finding_type="error",
            title="URL failed safety validation",
            evidence=str(exc),
            explanation="The supplied URL did not pass basic safety checks.",
            remediation="Supply a valid http:// or https:// URL pointing to a public host.",
            limitation="No checks were performed.",
        ))
        return all_findings, meta

    # Step 2 — DNS resolve and validate
    parsed = urllib.parse.urlparse(validated_url)
    try:
        resolved_ips = resolve_and_validate_host(parsed.hostname)
        meta.resolved_ips = resolved_ips
    except SafetyError as exc:
        meta.errors.append(f"DNS validation failed: {exc}")
        all_findings.append(Finding(
            id="dns-validation-error",
            check_name="DNS Validation",
            severity="INFO",
            finding_type="error",
            title="Target hostname failed DNS/IP safety check",
            evidence=str(exc),
            explanation="The hostname resolved to a non-public or unsafe address.",
            remediation="Only scan publicly reachable hosts you are authorised to test.",
            limitation="No checks were performed.",
        ))
        return all_findings, meta

    # Step 3 — Fetch the target page
    try:
        response = safe_request(validated_url, timeout=timeout)
        meta.completed_checks.append("HTTP fetch")
    except (SafetyError, RedirectError) as exc:
        meta.errors.append(f"HTTP fetch failed: {exc}")
        all_findings.append(Finding(
            id="http-fetch-error",
            check_name="HTTP Fetch",
            severity="INFO",
            finding_type="error",
            title="Could not fetch the target URL",
            evidence=str(exc),
            explanation="The HTTP request could not be completed.",
            remediation="Check network connectivity and whether the URL is reachable.",
            limitation="Header-based checks could not be performed.",
        ))
        # Still attempt TLS and HTTPS redirect checks below
        response = None

    # Step 4 — HTTPS redirect check
    https_findings = check_https_redirect(validated_url, timeout=timeout)
    all_findings.extend(https_findings)
    meta.completed_checks.append("HTTPS Redirect")

    # Step 5 — TLS certificate check
    is_https_target = validated_url.startswith("https://")
    hostname = parsed.hostname
    port = parsed.port or (443 if is_https_target else 80)

    if is_https_target:
        tls_findings = check_tls_certificate(hostname, port)
        all_findings.extend(tls_findings)
        meta.completed_checks.append("TLS Certificate")
    else:
        meta.skipped_checks.append("TLS Certificate: target URL uses HTTP, not HTTPS")

    # Steps 6–8 require a successful HTTP response
    if response is not None:
        header_findings = check_security_headers(response)
        all_findings.extend(header_findings)
        meta.completed_checks.append("Security Headers")

        cors_findings = check_cors_headers(response, validated_url)
        all_findings.extend(cors_findings)
        meta.completed_checks.append("CORS Headers")

        server_findings = check_server_info_headers(response)
        all_findings.extend(server_findings)
        meta.completed_checks.append("Server Information")
    else:
        for check in ("Security Headers", "CORS Headers", "Server Information"):
            meta.skipped_checks.append(f"{check}: HTTP fetch failed")

    return all_findings, meta


# ---------------------------------------------------------------------------
# Section 5 — CLI Entry Point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="sentinelscan",
        description=(
            "SentinelScan — Automated Web Security Configuration Scanner\n"
            "Educational tool. Only scan websites you are authorised to test."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("url", help="Target URL (e.g. https://example.com)")
    parser.add_argument(
        "--output",
        choices=["json", "csv", "both"],
        default="both",
        help="Report format (default: both)",
    )
    parser.add_argument(
        "--report-dir",
        default="./reports",
        help="Directory for report files (default: ./reports)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="Request timeout in seconds (default: 10)",
    )
    args = parser.parse_args()

    print(_c("BOLD", "\nSentinelScan starting…"))
    print(f"  Target  : {args.url}")
    print(f"  Timeout : {args.timeout}s")
    print()

    findings, meta = run_scan(args.url, timeout=args.timeout)
    print_terminal_summary(findings, meta)

    # Ensure report directory exists
    report_dir = Path(args.report_dir)
    report_dir.mkdir(parents=True, exist_ok=True)

    parsed = urllib.parse.urlparse(meta.target_url)
    safe_hostname = re.sub(r"[^\w\-.]", "_", parsed.hostname or "unknown")
    ts = datetime.now(tz=timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base_name = f"{safe_hostname}_{ts}"

    if args.output in ("json", "both"):
        json_path = report_dir / f"{base_name}.json"
        generate_json_report(findings, meta, str(json_path))
        print(f"  JSON report: {json_path}")

    if args.output in ("csv", "both"):
        csv_path = report_dir / f"{base_name}.csv"
        generate_csv_report(findings, meta, str(csv_path))
        print(f"  CSV report : {csv_path}")

    print()


if __name__ == "__main__":
    main()
