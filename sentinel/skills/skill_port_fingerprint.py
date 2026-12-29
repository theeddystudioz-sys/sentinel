"""Skill: Port & Service Fingerprinting (configurable up to full 1-65535 sweep)."""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from ..models import Finding, SkillResult
from ..network import banner_grab, banner_to_lines, scope_connect
from ..scope import ResolvedTarget, ScopeError
from .base import Skill, SkillSpec

RISKY_PORTS = {
    21: ("FTP service (cleartext credentials)", "medium", "Disable FTP or enforce FTPS/SFTP; restrict source IPs."),
    23: ("Telnet service (cleartext remote shell)", "high", "Disable Telnet and use SSH with key-based authentication."),
    445: ("SMB service", "high", "Block TCP 445 at the perimeter; enable SMB signing and restrict shares."),
    3389: ("RDP service", "high", "Put RDP behind VPN/bastion, enable MFA and Network Level Authentication."),
    5900: ("VNC service", "high", "Do not expose VNC directly; use SSH tunneling and authentication."),
    6379: ("Redis service", "critical", "Bind Redis to localhost/private interface, enable AUTH and firewall it."),
    9200: ("Elasticsearch service", "high", "Enable authentication/TLS and block public access to port 9200."),
    27017: ("MongoDB service", "critical", "Enable authentication, bind to private interface and firewall TCP 27017."),
    1433: ("MSSQL service", "high", "Restrict TCP 1433 to application hosts; enforce TLS and strong auth."),
    3306: ("MySQL service", "high", "Restrict TCP 3306 to application hosts; enforce TLS and strong auth."),
    5432: ("PostgreSQL service", "high", "Restrict TCP 5432 to application hosts; enforce TLS and strong auth."),
}


def _service_hint(port: int, banner: str) -> str:
    lower = banner.lower()
    hints = [
        ("ssh-", "SSH"), ("http/", "HTTP"), ("https/", "HTTPS"),
        ("220 ", "FTP/SMTP"), ("smtp", "SMTP"), ("mysql", "MySQL"),
        ("redis", "Redis"), ("mongodb", "MongoDB"), ("elasticsearch", "Elasticsearch"),
        ("microsoft", "Microsoft services"), ("apache", "Apache"), ("nginx", "nginx"),
    ]
    for token, hint in hints:
        if token in lower:
            return hint
    if port == 443:
        return "HTTPS/TLS"
    return ""


class PortFingerprintSkill(Skill):
    spec = SkillSpec(
        name="port_fingerprint",
        title="Port & Service Fingerprinting",
        description="TCP connect scan over configured ports (or full 1-65535 range) with passive banner grabs.",
        category="recon",
        parameters={
            "host": {"type": "string", "description": "Single authorized host (defaults to all configured targets)"},
            "ports": {"type": "array", "description": "Explicit list of ports to check (must be inside allowed_ports)"},
            "full_range": {"type": "boolean", "description": "Sweep the entire authorized port range (1-65535 if allowed)"},
            "workers": {"type": "integer", "description": "Concurrent connection workers"},
        },
    )

    def run(self, ctx, args: dict[str, Any]) -> SkillResult:
        hosts = [args["host"]] if "host" in args else list(ctx.config.targets)
        workers = min(256, max(1, int(args.get("workers", ctx.config.scan.workers))))
        observations: dict[str, list[dict[str, Any]]] = {}
        findings: list[Finding] = []

        for raw_host in hosts:
            host = ctx.scope.check_hostname(raw_host)
            if "ports" in args:
                ports = [ctx.scope.check_port(int(p)) for p in args["ports"]]
            elif args.get("full_range"):
                ports = list(range(1, 65536))
            else:
                ranges = ctx.config.scope.port_ranges()
                ports = [p for lo, hi in ranges for p in range(lo, hi + 1)]
            # Single DNS resolution, then validate every returned IP.
            base_target = ctx.scope.resolve(host, ports[0] if ports else 80)
            connect_timeout = min(ctx.config.scan.timeout, 0.6 if len(ports) > 100 else ctx.config.scan.timeout)
            open_ports: list[dict[str, Any]] = []

            def probe(port: int) -> dict[str, Any] | None:
                ctx.scope.check_port(port)
                target = ResolvedTarget(base_target.host, base_target.ip, base_target.addresses, port)
                sock = None
                try:
                    sock = scope_connect(ctx.scope, target, connect_timeout, ctx.config.proxy)
                    sock.settimeout(connect_timeout)
                except (OSError, ScopeError):
                    return None
                finally:
                    if sock is not None:
                        try:
                            sock.close()
                        except OSError:
                            pass
                banner = ""
                if ctx.config.scan.banner_grab:
                    banner = banner_grab(
                        ctx.scope, target,
                        timeout=min(ctx.config.scan.timeout, 1.0),
                        proxy=ctx.config.proxy,
                    )[:400]
                fields = banner_to_lines(banner)
                return {
                    "port": port,
                    "state": "open",
                    "service_hint": _service_hint(port, banner) or fields.get("first_line", "")[:80],
                    "banner": fields.get("first_line", "")[:200],
                    "server": fields.get("server", ""),
                    "x_powered_by": fields.get("x-powered-by", ""),
                    "x_aspnet_version": fields.get("x-aspnet-version", ""),
                }

            chunk_size = max(64, workers * 20)
            with ThreadPoolExecutor(max_workers=workers) as pool:
                for start in range(0, len(ports), chunk_size):
                    if ctx.cancel_requested():
                        break
                    futures = [pool.submit(probe, port) for port in ports[start:start + chunk_size]]
                    for future in as_completed(futures):
                        item = future.result()
                        if item:
                            open_ports.append(item)
            open_ports.sort(key=lambda item: item["port"])
            observations[host] = open_ports
            ctx.set_list("ports", host, open_ports)

            for item in open_ports:
                port = item["port"]
                if port in RISKY_PORTS:
                    title, severity, remediation = RISKY_PORTS[port]
                    findings.append(Finding(
                        id=f"port-exposed-{host}-{port}",
                        skill=self.spec.name,
                        target=f"{host}:{port}",
                        title=f"Exposed {title} on port {port}",
                        severity=severity,
                        category="exposed-service",
                        evidence=f"TCP connect to {host}:{port} succeeded. Banner: {item['banner'] or '(none)'}",
                        remediation=remediation,
                        impact="A remote attacker may reach this service directly if network controls are weak.",
                        confidence="high",
                    ))
        return SkillResult(
            skill=self.spec.name,
            status="ok",
            data={"hosts": observations, "ports_scanned": len(ports) if hosts else 0},
            findings=findings,
        )
