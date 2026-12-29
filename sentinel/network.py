"""Scope-checked TCP, TLS and HTTP primitives (standard library only)."""

from __future__ import annotations

import datetime as dt
import ipaddress
import http.client
import json
import socket
import ssl
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

from .proxy import ProxyConfig, proxy_connect
from .scope import ResolvedTarget, Scope, ScopeError

USER_AGENT = "Sentinel/0.1 (authorized-security-assessment)"


@dataclass
class TlsInfo:
    version: str = ""
    cipher: str = ""
    subject: str = ""
    issuer: str = ""
    not_before: str = ""
    not_after: str = ""
    verification: str = "unknown"
    expired: bool = False
    expires_in_days: int | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "version": self.version,
            "cipher": self.cipher,
            "subject": self.subject,
            "issuer": self.issuer,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "verification": self.verification,
            "expired": self.expired,
            "expires_in_days": self.expires_in_days,
        }


@dataclass
class HttpResponse:
    target: str
    path: str
    scheme: str
    port: int
    status: int
    reason: str
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    tls: TlsInfo | None = None
    final_url: str = ""
    redirect_chain: list[str] = field(default_factory=list)
    error: str = ""


def scope_connect(
    scope: Scope,
    target: ResolvedTarget,
    timeout: float,
    proxy: ProxyConfig | None = None,
) -> socket.socket:
    """Open a TCP connection to an already-validated IP; re-checks scope first.

    When proxy.enabled is true, traffic is routed through the configured proxy
    and a failed proxy handshake never falls back to a direct connection.
    """
    scope.check_ip(target.ip)
    scope.check_port(target.port)
    if proxy is not None and proxy.enabled:
        if not proxy.active:
            raise ScopeError("Proxy is enabled but host/port is missing; refusing a direct connection")
        connect_host = target.host if proxy.resolve_via_proxy else target.ip
        sock = proxy_connect(proxy, connect_host, target.port, max(0.1, timeout))
        if sock is None:
            raise ScopeError("Proxy is enabled but no proxy connection was established")
        return sock
    return socket.create_connection((target.ip, target.port), timeout=max(0.1, timeout))


def _permissive_tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    # Allow older TLS versions so Sentinel can detect and report them.
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    return ctx


def _tls_details(
    sock: ssl.SSLSocket,
    scope: Scope,
    target: ResolvedTarget,
    proxy: ProxyConfig | None = None,
) -> TlsInfo:
    info = TlsInfo(version=sock.version() or "", cipher=str(sock.cipher()[0]) if sock.cipher() else "")
    try:
        der = sock.getpeercert(binary_form=True)
    except (OSError, ValueError):
        der = None
    if der:
        dates, strings = _parse_der_hints(der)
        if len(dates) >= 2:
            info.not_before, info.not_after = dates[0], dates[1]
            try:
                expires = dt.datetime.strptime(info.not_after, "%Y%m%d%H%M%SZ").replace(tzinfo=dt.timezone.utc)
                delta = expires - dt.datetime.now(dt.timezone.utc)
                info.expires_in_days = delta.days
                info.expired = delta.days < 0
            except ValueError:
                pass
        if strings:
            info.subject = strings[0]
        if len(strings) > 1:
            info.issuer = strings[1]
    # Separate strict handshake to determine chain/hostname trust status.
    try:
        strict = ssl.create_default_context()
        with strict.wrap_socket(
            scope_connect(scope, target, 2.0, proxy),
            server_hostname=target.host,
        ):
            info.verification = "trusted"
    except ssl.SSLCertVerificationError as exc:
        info.verification = f"untrusted: {exc.reason}"
    except (OSError, ssl.SSLError) as exc:
        info.verification = f"unverified: {type(exc).__name__}"
    return info


def _parse_der_hints(der: bytes) -> tuple[list[str], list[str]]:
    """Extract time and printable-string hints from a DER certificate without deps."""
    times: list[str] = []
    strings: list[str] = []
    i = 0
    n = len(der)
    while i + 2 <= n:
        tag = der[i]
        length = der[i + 1]
        i += 2
        if length & 0x80:
            count = length & 0x7F
            if count == 0 or count > 4 or i + count > n:
                break
            length = int.from_bytes(der[i:i + count], "big")
            i += count
        if length < 0 or i + length > n:
            break
        payload = der[i:i + length]
        i += length
        if tag in (0x17, 0x18):  # UTCTime / GeneralizedTime
            try:
                text = payload.decode("ascii")
                if len(text) in (13, 15) and text.endswith("Z") and text[:-1].isdigit():
                    times.append(text)
            except UnicodeDecodeError:
                pass
        elif tag in (0x0C, 0x13, 0x14, 0x16):  # UTF8/Printable/Teletex/IA5 string
            try:
                text = payload.decode("utf-8", errors="ignore").strip()
                if text and len(text) < 120 and any(c.isalnum() for c in text):
                    strings.append(text)
            except UnicodeDecodeError:
                pass
    return times, strings


def http_request(
    scope: Scope,
    target: ResolvedTarget,
    path: str = "/",
    *,
    scheme: str = "http",
    timeout: float = 2.0,
    max_bytes: int = 65536,
    max_redirects: int = 2,
    redirect_chain: list[str] | None = None,
    proxy: ProxyConfig | None = None,
) -> HttpResponse:
    """Perform a single GET request with strict redirect scope enforcement."""
    chain = list(redirect_chain or [])
    clean_path = path if path.startswith("/") else "/" + path
    url = f"{scheme}://{target.host}:{target.port}{clean_path}"
    result = HttpResponse(target=target.label, path=clean_path, scheme=scheme, port=target.port, status=0, reason="", final_url=url, redirect_chain=chain)
    raw_sock = None
    try:
        raw_sock = scope_connect(scope, target, timeout, proxy)
        tls_info = None
        if scheme == "https":
            tls_sock = _permissive_tls_context().wrap_socket(raw_sock, server_hostname=target.host)
            raw_sock = tls_sock
            tls_info = _tls_details(tls_sock, scope, target, proxy)
        result.tls = tls_info
        host_literal = f"[{target.host}]" if ":" in target.host else target.host
        host_header = f"{host_literal}:{target.port}"
        request = (
            f"GET {clean_path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        ).encode("latin-1", errors="replace")
        raw_sock.sendall(request)
        resp = http.client.HTTPResponse(raw_sock)
        resp.begin()
        result.status = resp.status
        result.reason = resp.reason or ""
        result.headers = {k.lower(): v for k, v in resp.getheaders()}
        body = resp.read(max_bytes)
        result.body = body.decode("utf-8", errors="replace")
        resp.close()
    except (OSError, ssl.SSLError, http.client.HTTPException, ScopeError) as exc:
        result.error = f"{type(exc).__name__}: {exc}"
        return result
    finally:
        if raw_sock is not None:
            try:
                raw_sock.close()
            except OSError:
                pass

    if result.status in (301, 302, 303, 307, 308) and "location" in result.headers and len(chain) < max_redirects:
        location = urljoin(url, result.headers["location"])
        parts = urlsplit(location)
        new_host = parts.hostname
        new_port = parts.port or (443 if parts.scheme == "https" else 80)
        if not new_host:
            return result
        try:
            next_target = scope.resolve(new_host, new_port)
        except ScopeError as exc:
            result.error = f"Redirect blocked by scope: {exc}"
            return result
        next_scheme = parts.scheme or scheme
        if next_scheme not in ("http", "https"):
            result.error = f"Unsupported redirect scheme: {next_scheme}"
            return result
        nested = http_request(
            scope, next_target, parts.path or "/", scheme=next_scheme,
            timeout=timeout, max_bytes=max_bytes, max_redirects=max_redirects,
            redirect_chain=chain + [url], proxy=proxy,
        )
        nested.redirect_chain = chain + [url]
        return nested
    return result


def http_post_json(
    scope: Scope,
    target: ResolvedTarget,
    path: str,
    payload: dict[str, Any],
    *,
    scheme: str = "http",
    timeout: float = 2.0,
    max_bytes: int = 65536,
    proxy: ProxyConfig | None = None,
) -> HttpResponse:
    """Single scope-checked JSON POST without redirects (read-only introspection)."""
    clean_path = path if path.startswith("/") else "/" + path
    url = f"{scheme}://{target.host}:{target.port}{clean_path}"
    result = HttpResponse(target=target.label, path=clean_path, scheme=scheme, port=target.port, status=0, reason="", final_url=url)
    raw_sock = None
    try:
        raw_sock = scope_connect(scope, target, timeout, proxy)
        if scheme == "https":
            raw_sock = _permissive_tls_context().wrap_socket(raw_sock, server_hostname=target.host)
            result.tls = _tls_details(raw_sock, scope, target, proxy)
        body = json.dumps(payload).encode("utf-8")
        host_literal = f"[{target.host}]" if ":" in target.host else target.host
        request = (
            f"POST {clean_path} HTTP/1.1\r\n"
            f"Host: {host_literal}:{target.port}\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Accept: application/json\r\n"
            "Connection: close\r\n\r\n"
        ).encode("latin-1", errors="replace") + body
        raw_sock.sendall(request)
        resp = http.client.HTTPResponse(raw_sock)
        resp.begin()
        result.status = resp.status
        result.reason = resp.reason or ""
        result.headers = {k.lower(): v for k, v in resp.getheaders()}
        result.body = resp.read(max_bytes).decode("utf-8", errors="replace")
        resp.close()
    except (OSError, ssl.SSLError, http.client.HTTPException, ScopeError) as exc:
        result.error = f"{type(exc).__name__}: {exc}"
    finally:
        if raw_sock is not None:
            try:
                raw_sock.close()
            except OSError:
                pass
    return result


def http_options_origin(
    scope: Scope,
    target: ResolvedTarget,
    path: str = "/",
    origin: str = "https://sentinel-check.invalid",
    *,
    scheme: str = "http",
    timeout: float = 1.0,
    proxy: ProxyConfig | None = None,
) -> HttpResponse:
    """Read-only OPTIONS probe to observe CORS Origin reflection (no mutations)."""
    clean_path = path if path.startswith("/") else "/" + path
    url = f"{scheme}://{target.host}:{target.port}{clean_path}"
    result = HttpResponse(target=target.label, path=clean_path, scheme=scheme, port=target.port, status=0, reason="", final_url=url)
    raw_sock = None
    try:
        raw_sock = scope_connect(scope, target, timeout, proxy)
        if scheme == "https":
            raw_sock = _permissive_tls_context().wrap_socket(raw_sock, server_hostname=target.host)
        host_literal = f"[{target.host}]" if ":" in target.host else target.host
        request = (
            f"OPTIONS {clean_path} HTTP/1.1\r\n"
            f"Host: {host_literal}:{target.port}\r\n"
            f"Origin: {origin}\r\n"
            "Access-Control-Request-Method: GET\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("latin-1", errors="replace")
        raw_sock.sendall(request)
        resp = http.client.HTTPResponse(raw_sock)
        resp.begin()
        result.status = resp.status
        result.reason = resp.reason or ""
        result.headers = {k.lower(): v for k, v in resp.getheaders()}
        result.body = resp.read(512).decode("utf-8", errors="replace")
        resp.close()
    except (OSError, ssl.SSLError, http.client.HTTPException, ScopeError) as exc:
        result.error = f"{type(exc).__name__}: {exc}"
    finally:
        if raw_sock is not None:
            try:
                raw_sock.close()
            except OSError:
                pass
    return result


HTTP_PROBE_PORTS = {80, 8000, 8080, 8888}
TLS_PROBE_PORTS = {443, 8443, 9443}


def banner_grab(
    scope: Scope,
    target: ResolvedTarget,
    timeout: float = 1.0,
    max_bytes: int = 512,
    proxy: ProxyConfig | None = None,
) -> str:
    """Passively read a service banner (or send a minimal HTTP GET on web ports)."""
    raw_sock = None
    try:
        raw_sock = scope_connect(scope, target, min(timeout, 1.5), proxy)
        raw_sock.settimeout(min(timeout, 1.0))
        if target.port in TLS_PROBE_PORTS:
            raw_sock = _permissive_tls_context().wrap_socket(raw_sock, server_hostname=target.host)
            raw_sock.sendall(b"GET / HTTP/1.0\r\n\r\n")
        elif target.port in HTTP_PROBE_PORTS:
            raw_sock.sendall(b"GET / HTTP/1.0\r\n\r\n")
        data = raw_sock.recv(max_bytes)
        return data.decode("latin-1", errors="replace").strip()
    except (OSError, ssl.SSLError, ScopeError):
        return ""
    finally:
        if raw_sock is not None:
            try:
                raw_sock.close()
            except OSError:
                pass


def banner_to_lines(banner: str) -> dict[str, str]:
    """Extract useful first-line / Server / X-Powered-By fields from a banner."""
    lines = [line.strip() for line in banner.splitlines() if line.strip()]
    fields: dict[str, str] = {"first_line": lines[0][:200] if lines else ""}
    for line in lines[:20]:
        lower = line.lower()
        for key in ("server:", "x-powered-by:", "x-aspnet-version:"):
            if lower.startswith(key) and key[:-1] not in fields:
                fields[key[:-1]] = line[len(key):].strip()[:200]
    return fields


# Pinned, read-only advisory data sources used only when explicitly opted in.
ALLOWED_LOOKUP_HOSTS = frozenset({
    "api.osv.dev",
    "services.nvd.nist.gov",
    "api.first.org",
    "crt.sh",
    "web.archive.org",
})


def external_https_json(
    host: str,
    path: str,
    *,
    payload: dict[str, object] | None = None,
    timeout: float = 6.0,
    max_bytes: int = 512_000,
    proxy: ProxyConfig | None = None,
    expect_object: bool = True,
) -> Any:
    """Pinned, SSRF-safe HTTPS JSON request for optional advisory enrichment.

    This bypasses the *target* allowlist on purpose (advisory APIs are data
    sources, not scan targets) but restricts destinations to a hardcoded host
    list, requires global IPs, and always uses strict TLS verification.
    """
    if host not in ALLOWED_LOOKUP_HOSTS:
        raise ScopeError(f"External lookup host not permitted: {host}")
    infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    ips = list({str(info[4][0]) for info in infos})
    if not ips:
        raise OSError(f"No addresses for {host}")
    for ip in ips:
        addr = ipaddress.ip_address(ip)
        if not addr.is_global:
            raise ScopeError(f"Refusing non-global address for {host}: {ip}")
    if proxy is not None and proxy.enabled:
        if not proxy.active:
            raise ScopeError("Proxy is enabled but host/port is missing; refusing a direct connection")
        raw = proxy_connect(proxy, host, 443, timeout)
        if raw is None:
            raise ScopeError("Proxy is enabled but no proxy connection was established")
    else:
        raw = socket.create_connection((ips[0], 443), timeout=timeout)
    try:
        sock = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
        raw = sock
        body = json.dumps(payload).encode("utf-8") if payload is not None else b""
        method = "POST" if payload is not None else "GET"
        headers = [
            f"{method} {path} HTTP/1.1",
            f"Host: {host}",
            f"User-Agent: {USER_AGENT}",
            "Accept: application/json",
            "Connection: close",
        ]
        if body:
            headers.append("Content-Type: application/json")
            headers.append(f"Content-Length: {len(body)}")
        sock.sendall(("\r\n".join(headers) + "\r\n\r\n").encode("ascii") + body)
        resp = http.client.HTTPResponse(sock)
        resp.begin()
        if not (200 <= resp.status < 300):
            raise OSError(f"HTTP {resp.status} from {host}")
        data = resp.read(max_bytes)
        resp.close()
    finally:
        try:
            raw.close()
        except OSError:
            pass
    parsed = json.loads(data.decode("utf-8", errors="replace"))
    if expect_object and not isinstance(parsed, dict):
        raise ValueError("Expected a JSON object")
    return parsed
