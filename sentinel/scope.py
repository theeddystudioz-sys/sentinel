"""Strict, deny-by-default authorization and target scope enforcement."""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field
from typing import Iterable
from urllib.parse import urlsplit

from .config import ScopeConfig
from .errors import ScopeError

# Networks that should never be touched unless the operator explicitly lists
# them in the allowlist (e.g. an intentionally vulnerable local lab).
SENSITIVE_NETWORKS = [
    ipaddress.ip_network("169.254.0.0/16"),   # link-local / cloud metadata
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),    # CGNAT
    ipaddress.ip_network("224.0.0.0/4"),      # multicast
    ipaddress.ip_network("240.0.0.0/4"),      # reserved
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
]

HOSTNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.?$", re.I)


@dataclass(frozen=True)
class ResolvedTarget:
    """A target whose hostname and every resolved IP have passed scope checks."""

    host: str
    ip: str
    addresses: tuple[str, ...]
    port: int

    @property
    def label(self) -> str:
        return self.host if self.host == self.ip else f"{self.host} ({self.ip})"

    @property
    def netloc(self) -> str:
        return f"[{self.ip}]" if ":" in self.ip else self.ip


@dataclass
class Scope:
    config: ScopeConfig
    allowed_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(default_factory=list)
    denied_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(default_factory=list)
    allowed_hosts: set[str] = field(default_factory=set)
    denied_hosts: set[str] = field(default_factory=set)
    allowed_suffixes: set[str] = field(default_factory=set)
    denied_suffixes: set[str] = field(default_factory=set)
    _explicit_ip_networks: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        for entry in self.config.allow:
            self._add_entry(entry, allow=True)
        for entry in self.config.deny:
            self._add_entry(entry, allow=False)

    def _add_entry(self, entry: str, *, allow: bool) -> None:
        cleaned = normalize_target(entry)
        if not cleaned:
            raise ScopeError(f"Invalid scope entry: {entry!r}")
        try:
            net = ipaddress.ip_network(cleaned, strict=False)
        except ValueError:
            if cleaned.startswith("*."):
                suffix = cleaned[2:].lower().rstrip(".")
                if not HOSTNAME_RE.match(suffix):
                    raise ScopeError(f"Invalid scope wildcard: {entry!r}") from None
                (self.allowed_suffixes if allow else self.denied_suffixes).add(suffix)
                return
            if not HOSTNAME_RE.match(cleaned):
                raise ScopeError(f"Invalid scope hostname/IP: {entry!r}") from None
            (self.allowed_hosts if allow else self.denied_hosts).add(cleaned.lower().rstrip("."))
            return
        (self.allowed_networks if allow else self.denied_networks).append(net)
        if allow:
            self._explicit_ip_networks.add(str(net))

    @property
    def is_authorized(self) -> bool:
        return self.config.is_acknowledged and bool(self.config.allow)

    def require_authorization(self) -> None:
        if not self.config.is_acknowledged:
            raise ScopeError(
                "Missing authorization acknowledgement. Set scope.authorization_ack "
                "to 'I AM AUTHORIZED' only if you have written permission to test these systems."
            )
        if not self.config.allow:
            raise ScopeError("Empty allowlist: refusing to run (deny by default).")

    def check_hostname(self, host: str) -> str:
        """Validate the literal hostname/IP against the allowlist before any DNS lookup."""
        self.require_authorization()
        name = normalize_target(host)
        if not name:
            raise ScopeError(f"Invalid target: {host!r}")
        lowered = name.lower().rstrip(".")
        if lowered in self.denied_hosts or self._suffix_matches(lowered, self.denied_suffixes):
            raise ScopeError(f"Target denied by config: {name}")
        try:
            ip = ipaddress.ip_address(name)
        except ValueError:
            if not HOSTNAME_RE.match(name):
                raise ScopeError(f"Invalid hostname: {host!r}") from None
            if lowered not in self.allowed_hosts and not self._suffix_matches(lowered, self.allowed_suffixes):
                raise ScopeError(f"Host not in allowlist: {name}")
            return lowered
        self.check_ip(ip)
        return str(ip)

    @staticmethod
    def _suffix_matches(host: str, suffixes: set[str]) -> bool:
        return any(host.endswith("." + s) for s in suffixes)

    def _check_ip_basics(self, addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        """Enforce denylist and sensitive ranges; return True if explicitly allowlisted."""
        if any(addr in net for net in self.denied_networks):
            raise ScopeError(f"IP denied by config: {addr}")
        explicit_nets = [ipaddress.ip_network(cidr, strict=False) for cidr in self._explicit_ip_networks]
        sensitive = next((net for net in SENSITIVE_NETWORKS if addr in net), None)
        if sensitive is not None:
            # A broad range like 0.0.0.0/0 must never implicitly unlock sensitive ranges;
            # only an explicit allow entry inside that sensitive range may do so.
            if not any(net.subnet_of(sensitive) for net in explicit_nets):
                raise ScopeError(f"IP is in a sensitive/reserved range and not explicitly allowed: {addr}")
        return any(addr in net for net in explicit_nets)

    def check_ip(self, ip: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
        """Validate a concrete IP; all resolved addresses must pass this check."""
        addr = ipaddress.ip_address(str(ip))
        if not self._check_ip_basics(addr) and not any(addr in net for net in self.allowed_networks):
            raise ScopeError(f"IP not in allowlist: {addr}")

    def check_port(self, port: int) -> int:
        if not isinstance(port, int) or not (1 <= port <= 65535):
            raise ScopeError(f"Invalid port: {port!r}")
        ranges = self.config.port_ranges()
        if ranges and not any(lo <= port <= hi for lo, hi in ranges):
            raise ScopeError(f"Port {port} not in allowed_ports")
        return port

    def resolve(self, host: str, port: int = 80, *, resolver=None) -> ResolvedTarget:
        """Resolve a target and validate *every* returned IP, then pick one."""
        name = self.check_hostname(host)
        self.check_port(port)
        lookup = resolver or socket.getaddrinfo
        try:
            infos = lookup(name, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ScopeError(f"Could not resolve {name}: {exc}") from exc
        addresses: list[str] = []
        for info in infos:
            ip = str(info[4][0])
            if ip not in addresses:
                addresses.append(ip)
        if not addresses:
            raise ScopeError(f"No addresses resolved for {name}")
        hostname_allowed = name in self.allowed_hosts or self._suffix_matches(name, self.allowed_suffixes)
        for ip in addresses:
            addr = ipaddress.ip_address(ip)
            if hostname_allowed:
                self._check_ip_basics(addr)  # explicit hostname allow; still block sensitive/mixed answers
            else:
                self.check_ip(addr)  # blocks DNS rebinding / mixed-answer bypasses
        return ResolvedTarget(host=name, ip=addresses[0], addresses=tuple(addresses), port=port)


def normalize_target(value: str) -> str:
    """Strip URL scheme, credentials, path, query and brackets from a target."""
    text = str(value).strip()
    if not text:
        return ""
    if "://" in text:
        parts = urlsplit(text)
        text = parts.hostname or ""
    else:
        # Handle host:port IPv4/hostname and [IPv6]:port
        if text.startswith("["):
            end = text.find("]")
            if end == -1:
                return ""
            text = text[1:end]
        elif text.count(":") == 1:
            text = text.split(":", 1)[0]
        elif text.count(":") > 1:
            # Bare IPv6
            try:
                return str(ipaddress.ip_address(text))
            except ValueError:
                return ""
    return text.strip().strip(".")


def summarize_scope(scope: Scope) -> dict[str, object]:
    return {
        "authorized": scope.is_authorized,
        "allow": list(scope.config.allow),
        "deny": list(scope.config.deny),
        "allowed_ports": list(scope.config.allowed_ports),
    }


def targets_within(scope: Scope, targets: Iterable[str], *, default_port: int = 80) -> list[ResolvedTarget]:
    """Validate an iterable of targets (host or host:port) up front."""
    resolved: list[ResolvedTarget] = []
    for raw in targets:
        text = str(raw).strip()
        port = default_port
        host = normalize_target(text)
        # Preserve an explicitly specified port for web targets
        if "://" in text:
            parts = urlsplit(text)
            if parts.port:
                port = parts.port
        elif text.startswith("["):
            end = text.find("]")
            if end != -1 and text[end + 1:].startswith(":"):
                try:
                    port = int(text[end + 2:])
                except ValueError:
                    raise ScopeError(f"Invalid port in target: {text}") from None
        elif text.count(":") == 1:
            try:
                port = int(text.split(":", 1)[1])
            except ValueError:
                raise ScopeError(f"Invalid port in target: {text}") from None
        resolved.append(scope.resolve(host, port))
    return resolved
