"""Shared helpers for skills that inspect authorized HTTP services."""

from __future__ import annotations

from typing import Any, Iterator

from ..scope import ResolvedTarget, ScopeError

WEB_PORTS = (80, 443, 8080, 8443, 8000, 8888, 9443)
TLS_PORTS = (443, 8443, 9443)


def web_targets(ctx: Any, args: dict[str, Any]) -> Iterator[tuple[str, int, str, ResolvedTarget]]:
    """Yield (host, port, scheme, resolved_target) for authorized web endpoints."""
    hosts = [args["host"]] if "host" in args else list(ctx.config.targets)
    for raw_host in hosts:
        host = ctx.scope.check_hostname(raw_host)
        open_ports = [p["port"] for p in ctx.get_list("ports", host)]
        if "ports" in args:
            ports = [ctx.scope.check_port(int(p)) for p in args["ports"]]
        else:
            ranges = ctx.scope.config.port_ranges()

            def allowed(port: int) -> bool:
                return any(lo <= port <= hi for lo, hi in ranges)

            ports = (
                [p for p in open_ports if p in WEB_PORTS]
                or [p for p in (80, 443) if allowed(p)]
                or [p for p in open_ports if allowed(p)]
            )
        for port in ports:
            ctx.scope.check_port(port)
            try:
                target = ctx.scope.resolve(host, port)
            except ScopeError:
                continue
            yield host, port, ("https" if port in TLS_PORTS else "http"), target
