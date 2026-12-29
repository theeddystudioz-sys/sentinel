"""Skill: Tunnel & Remote-Access Discovery (read-only protocol greeting checks).

Detects exposed remote-access and tunnel endpoints and checks whether they
respond to minimal, non-authenticated protocol greetings. It does NOT perform
credential attacks, establish tunnels, bypass authentication, or relay traffic
through discovered proxies.
"""

from __future__ import annotations

import math
import socket
from collections import Counter
from typing import Any

from ..models import Finding, SkillResult
from ..network import scope_connect
from ..scope import ResolvedTarget, ScopeError
from .base import Skill, SkillSpec

# Minimal, read-only greetings per port. No credentials, no commands, no relay.
TCP_PROBES: dict[int, tuple[str, bytes | None]] = {
    22: ("ssh", None),          # SSH server speaks first with SSH-2.0-...
    23: ("telnet", None),       # Telnet server speaks first with IAC negotiation
    1080: ("socks5", b"\x05\x01\x00"),
    9050: ("socks5", b"\x05\x01\x00"),
    3128: ("http_proxy", b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
    3389: ("rdp", bytes.fromhex(
        "03000013"          # TPKT: version 3, length 19
        "0ee00000000000"   # X.224 Connection Request
        "0100000000000000" # RDP Negotiation Request
    )),
    5900: ("vnc", None),        # RFB server speaks first with RFB 003.00x
}

TUNNEL_DOMAINS = [
    ("ngrok", ".ngrok.io", "ngrok"),
    ("Cloudflare Tunnel", ".trycloudflare.com", "cloudflared|cf-ray"),
    ("Tailscale", ".tailscale.net", "tailscale"),
    ("Cloudflare Tunnel (custom)", ".cfargotunnel.com", "cloudflared"),
]

TUNNEL_HTTP_MARKERS = ["ngrok", "cloudflared", "tailscale", "x-tunnel", "wireguard"]


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text.lower())
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _probe(scope, target: ResolvedTarget, kind: str, payload: bytes | None, timeout: float, proxy) -> str:
    sock = None
    try:
        sock = scope_connect(scope, target, max(0.2, timeout), proxy)
        sock.settimeout(max(0.2, timeout))
        if payload:
            sock.sendall(payload)
        data = sock.recv(512)
        return data.decode("latin-1", errors="replace").strip()
    except (OSError, ScopeError):
        return ""
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _interpret(kind: str, response: str, port: int) -> tuple[str, str, str, str] | None:
    """Return (title, severity, impact, remediation) when a service responds."""
    lower = response.lower()
    if kind == "ssh" and lower.startswith("ssh-"):
        return (
            "SSH service responding on port %d" % port, "medium",
            "Remote shell access is reachable; weak authentication or exposed keys would allow administrative login.",
            "Restrict SSH to trusted networks/VPN, disable password auth, enforce MFA and keep OpenSSH patched.",
        )
    if kind == "telnet" and ("\xff" in response or "login" in lower or "telnet" in lower):
        return (
            "Telnet service responding on port %d (cleartext)" % port, "high",
            "Credentials and session data are transmitted in cleartext and remote shell access is exposed.",
            "Disable Telnet and replace with SSH over a restricted network.",
        )
    if kind == "vnc" and lower.startswith("rfb "):
        return (
            "VNC/RFB service responding on port %d" % port, "high",
            "Remote desktop access is exposed; VNC often has weak or no authentication.",
            "Do not expose VNC directly; use SSH tunneling/VPN and strong authentication.",
        )
    if kind == "rdp" and response.startswith("\x03\x00"):
        return (
            "RDP endpoint responding on port %d" % port, "high",
            "Remote desktop negotiation succeeded, exposing a potential entry point for credential attacks.",
            "Place RDP behind VPN/bastion, enforce MFA and Network Level Authentication.",
        )
    if kind == "socks5" and response.startswith("\x05"):
        method = response[1:2]
        if method == "\x00":
            return (
                "Open SOCKS5 proxy responding on port %d (no authentication offered)" % port, "critical",
                "An unauthenticated proxy may be abused to relay traffic from the internet.",
                "Require SOCKS5 username/password authentication and restrict source IPs; no relay was performed during validation.",
            )
        if method == "\x02":
            return (
                "SOCKS5 proxy responding on port %d (authentication required)" % port, "low",
                "A proxy listener is reachable; authentication reduces but does not eliminate abuse risk.",
                "Restrict source IPs and monitor proxy authentication logs.",
            )
    if kind == "http_proxy" and ("http/1" in lower):
        if "connect" in lower or "proxy-agent" in lower or " 200 " in response[:30]:
            return (
                "HTTP proxy responding on port %d" % port, "medium",
                "A proxy listener is reachable and may accept CONNECT requests if unauthenticated.",
                "Require proxy authentication, restrict allowed destinations and bind to internal interfaces.",
            )
    return None


class TunnelDiscoverySkill(Skill):
    spec = SkillSpec(
        name="tunnel_discovery",
        title="Tunnel & Remote-Access Discovery",
        description="Detect exposed remote-access/tunnel endpoints and check read-only protocol greetings for responses.",
        category="recon",
        parameters={
            "host": {"type": "string", "description": "Limit to one authorized host"},
            "ports": {"type": "array", "description": "Additional TCP ports to probe for tunnel protocols"},
            "timeout": {"type": "integer", "description": "Per-probe timeout in seconds"},
        },
    )

    def run(self, ctx, args: dict[str, Any]) -> SkillResult:
        hosts = [args["host"]] if "host" in args else list(ctx.config.targets)
        timeout = float(args.get("timeout", min(ctx.config.scan.timeout, 2.0)))
        extra_ports = [ctx.scope.check_port(int(p)) for p in args.get("ports", [])]
        probes = dict(TCP_PROBES)
        for port in extra_ports:
            probes.setdefault(port, ("generic", None))
        results: list[dict[str, Any]] = []
        findings: list[Finding] = []

        for raw_host in hosts:
            host = ctx.scope.check_hostname(raw_host)
            open_ports = {item["port"] for item in ctx.get_list("ports", host)}
            candidate_ports = sorted(set(probes) | (open_ports if not args.get("ports") else set(extra_ports)))

            for port in candidate_ports:
                try:
                    ctx.scope.check_port(port)
                    target = ctx.scope.resolve(host, port)
                except ScopeError:
                    continue
                kind, payload = probes.get(port, ("generic", None))
                ctx.audit.record("tunnel_probe", target=target.label, protocol=kind)
                response = _probe(ctx.scope, target, kind, payload, timeout, ctx.config.proxy)
                if not response:
                    continue
                results.append({"host": host, "port": port, "protocol": kind, "response_snippet": response[:160]})
                interpreted = _interpret(kind, response, port)
                if interpreted:
                    title, severity, impact, remediation = interpreted
                    findings.append(Finding(
                        id=f"tunnel-{kind}-{host}-{port}",
                        skill=self.spec.name,
                        target=f"{host}:{port}",
                        title=title,
                        severity=severity,
                        category="exposed-tunnel",
                        confirmed=True,
                        confidence="high",
                        evidence=f"Protocol greeting on {host}:{port} returned: {response[:200]!r}",
                        impact=impact,
                        reproduction_steps=[
                            f"Connect to {host}:{port} and send the minimal {kind} protocol greeting (no credentials).",
                            "Observe that the service returns a protocol response.",
                        ],
                        remediation=remediation,
                    ))
                elif kind == "generic":
                    findings.append(Finding(
                        id=f"tunnel-banner-{host}-{port}",
                        skill=self.spec.name,
                        target=f"{host}:{port}",
                        title=f"Service responded on non-standard port {port}",
                        severity="info",
                        category="exposed-tunnel",
                        evidence=f"Read-only connection returned: {response[:200]!r}",
                        remediation="Verify whether this service is intentional and restrict access as needed.",
                    ))

            # DNS / HTTP indicators of tunnel services (ngrok, Cloudflare Tunnel, Tailscale)
            dns_records = ctx.get_list("dns_records", host) + ctx.get_list("subdomains", host)
            for rec in dns_records:
                cname = str(rec.get("value", "")).rstrip(".").lower()
                if not cname:
                    continue
                for name, suffix, _ in TUNNEL_DOMAINS:
                    if cname.endswith(suffix):
                        findings.append(Finding(
                            id=f"tunnel-dns-{host}-{name.replace(' ', '_')}",
                            skill=self.spec.name,
                            target=host,
                            title=f"Exposed {name} endpoint indicated by DNS",
                            severity="high",
                            category="exposed-tunnel",
                            confidence="high",
                            evidence=f"{host} points to {cname}",
                            impact="A third-party tunnel may expose an internal service to the internet without perimeter controls.",
                            remediation="Confirm ownership of the tunnel and restrict access with authentication or retire it.",
                        ))
            for obs in ctx.get_list("http", host):
                for resp in obs.get("responses", []):
                    body = ctx.state.get("http_bodies", {}).get(f"{host}:{obs['port']}{resp.get('path', '/')}", "")
                    blob = (" ".join(f"{k}: {v}" for k, v in resp.get("headers", {}).items()) + "\n" + body).lower()
                    for marker in TUNNEL_HTTP_MARKERS:
                        if marker in blob:
                            findings.append(Finding(
                                id=f"tunnel-http-{host}-{obs['port']}-{marker}",
                                skill=self.spec.name,
                                target=f"{host}:{obs['port']}",
                                title=f"Tunnel technology indicator ({marker}) in HTTP response",
                                severity="info",
                                category="exposed-tunnel",
                                evidence=f"Marker {marker!r} observed in HTTP response from {host}:{obs['port']}",
                                remediation="Verify whether this tunnel is authorized and protected by access controls.",
                            ))
                            break

            # Possible DNS tunneling via unusually long / high-entropy labels
            suspect_labels = []
            for rec in ctx.get_list("dns_records", host):
                name = str(rec.get("name", ""))
                for label in name.split("."):
                    if len(label) >= 50 or (len(label) >= 24 and _entropy(label) >= 4.0):
                        suspect_labels.append(label[:80])
            if suspect_labels:
                findings.append(Finding(
                    id=f"dns-tunnel-indicator-{host}",
                    skill=self.spec.name,
                    target=host,
                    title="Possible DNS tunneling indicator (long/high-entropy labels)",
                    severity="medium",
                    category="exposed-tunnel",
                    confidence="low",
                    evidence=f"Observed labels: {', '.join(sorted(set(suspect_labels))[:5])}",
                    impact="Encoded DNS queries can be used for covert data exfiltration or command channels.",
                    remediation="Inspect authoritative DNS logs for abnormal query volume/entropy and restrict outbound DNS.",
                ))

        return SkillResult(
            skill=self.spec.name,
            status="ok",
            data={"responses": results},
            findings=findings,
            message=f"Probed {len(results)} responding endpoint(s)",
        )
