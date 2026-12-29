"""Optional SOCKS5 / HTTP CONNECT proxy routing for Sentinel traffic.

Use a user-operated VPN, Tor SOCKS port, or dedicated jump host. Scope
enforcement still runs locally on every target before a proxy connection is
made; this module only changes the network path, never target authorization.
"""

from __future__ import annotations

import base64
import ipaddress
import socket
from dataclasses import dataclass

from .errors import ScopeError


@dataclass
class ProxyConfig:
    enabled: bool = False
    kind: str = "socks5"  # socks5 | http
    host: str = ""
    port: int = 9050
    username: str = ""
    password: str = ""
    resolve_via_proxy: bool = False

    @property
    def active(self) -> bool:
        return self.enabled and bool(self.host) and 1 <= self.port <= 65535


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        part = sock.recv(remaining)
        if not part:
            raise OSError("Proxy closed the connection")
        chunks.append(part)
        remaining -= len(part)
    return b"".join(chunks)


def _socks5_address(host: str) -> tuple[int, bytes]:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raw = host.encode("idna")
        if len(raw) > 255:
            raise ScopeError(f"Hostname too long for SOCKS5: {host}") from None
        return 0x03, bytes([len(raw)]) + raw
    if ip.version == 4:
        return 0x01, ip.packed
    return 0x04, ip.packed


def _connect_socks5(proxy: ProxyConfig, host: str, port: int, timeout: float) -> socket.socket:
    sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        auth = bool(proxy.username)
        methods = bytes([0x02, 0x00]) if auth else bytes([0x01, 0x00])
        sock.sendall(b"\x05" + methods)
        version, method = _recv_exact(sock, 2)
        if version != 0x05 or method == 0xFF:
            raise OSError("SOCKS5 proxy rejected authentication methods")
        if method == 0x02:
            if not auth:
                raise OSError("SOCKS5 proxy requires authentication")
            user = proxy.username.encode("utf-8")
            pw = proxy.password.encode("utf-8")
            sock.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(pw)]) + pw)
            auth_ver, auth_status = _recv_exact(sock, 2)
            if auth_ver != 0x01 or auth_status != 0x00:
                raise OSError("SOCKS5 username/password authentication failed")
        elif method != 0x00:
            raise OSError(f"Unsupported SOCKS5 auth method: {method}")
        atyp, addr = _socks5_address(host)
        sock.sendall(b"\x05\x01\x00" + bytes([atyp]) + addr + port.to_bytes(2, "big"))
        reply_version, reply_code, _ = _recv_exact(sock, 3)
        if reply_version != 0x05 or reply_code != 0x00:
            raise OSError(f"SOCKS5 CONNECT failed (reply code {reply_code})")
        atyp_reply = _recv_exact(sock, 1)[0]
        if atyp_reply == 0x01:
            bound = _recv_exact(sock, 4)
        elif atyp_reply == 0x04:
            bound = _recv_exact(sock, 16)
        elif atyp_reply == 0x03:
            length = _recv_exact(sock, 1)[0]
            bound = _recv_exact(sock, length)
        else:
            raise OSError("Invalid SOCKS5 reply address type")
        _recv_exact(sock, 2)
        _ = bound
        return sock
    except Exception:
        sock.close()
        raise


def _connect_http_connect(proxy: ProxyConfig, host: str, port: int, timeout: float) -> socket.socket:
    sock = socket.create_connection((proxy.host, proxy.port), timeout=timeout)
    sock.settimeout(timeout)
    try:
        target = f"{host}:{port}"
        headers = [
            f"CONNECT {target} HTTP/1.1",
            f"Host: {target}",
            "User-Agent: Sentinel/0.1",
            "Proxy-Connection: keep-alive",
        ]
        if proxy.username:
            token = base64.b64encode(f"{proxy.username}:{proxy.password}".encode("utf-8")).decode("ascii")
            headers.append(f"Proxy-Authorization: Basic {token}")
        sock.sendall(("\r\n".join(headers) + "\r\n\r\n").encode("ascii"))
        response = bytearray()
        while b"\r\n\r\n" not in response:
            chunk = sock.recv(4096)
            if not chunk:
                raise OSError("HTTP proxy closed the connection")
            response.extend(chunk)
            if len(response) > 65536:
                raise OSError("HTTP proxy response headers too large")
        status_line = bytes(response).split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        if " 200 " not in status_line:
            raise OSError(f"HTTP proxy CONNECT failed: {status_line}")
        return sock
    except Exception:
        sock.close()
        raise


def proxy_connect(proxy: ProxyConfig | None, host: str, port: int, timeout: float) -> socket.socket | None:
    """Return a connected socket through the proxy, or None if no proxy is active."""
    if proxy is None or not proxy.active:
        return None
    kind = proxy.kind.lower()
    if kind == "socks5":
        return _connect_socks5(proxy, host, port, timeout)
    if kind == "http":
        return _connect_http_connect(proxy, host, port, timeout)
    raise ScopeError(f"Unsupported proxy kind: {proxy.kind!r}")
