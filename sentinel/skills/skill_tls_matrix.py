"""Skill: TLS Protocol & Cipher Matrix + DNSSEC/CAA checks."""

from __future__ import annotations

import ssl
from typing import Any

from ..models import Finding, SkillResult
from ..network import scope_connect
from ..scope import ScopeError
from .base import Skill, SkillSpec
from .skill_dns_recon import dns_query, get_system_resolvers

TLS_VERSIONS = [
    ("TLSv1.0", ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
]

CIPHER_PROBES = [
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES256-SHA",
    "DHE-RSA-AES256-SHA",
    "AES256-SHA",
    "RC4-SHA",
    "DES-CBC3-SHA",
    "NULL-SHA",
]

WEAK_CIPHER_TOKENS = ("RC4", "3DES", "DES-CBC3", "NULL", "EXPORT", "MD5", "AES256-SHA", "DHE-RSA-AES256-SHA")


def _probe_version(scope, target, version, proxy, timeout):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = version
        ctx.maximum_version = version
    except ValueError:
        return None  # OpenSSL build refuses this legacy protocol
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    except (AttributeError, ValueError):
        pass
    sock = None
    try:
        sock = scope_connect(scope, target, timeout, proxy)
        tls = ctx.wrap_socket(sock, server_hostname=target.host)
        sock = tls
        return {
            "negotiated": tls.version(),
            "cipher": tls.cipher()[0] if tls.cipher() else "",
            "alpn": tls.selected_alpn_protocol() or "",
        }
    except (OSError, ssl.SSLError, ScopeError):
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _probe_cipher(scope, target, cipher_name, proxy, timeout):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers(cipher_name)
    except ssl.SSLError:
        return False
    sock = None
    try:
        sock = scope_connect(scope, target, timeout, proxy)
        tls = ctx.wrap_socket(sock, server_hostname=target.host)
        sock = tls
        return True
    except (OSError, ssl.SSLError, ScopeError):
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


class TlsMatrixSkill(Skill):
    spec = SkillSpec(
        name="tls_matrix",
        title="TLS Protocol & Cipher Matrix",
        description="Probe supported TLS versions/ciphers, ALPN negotiation, and DNSSEC/CAA DNS records.",
        category="audit",
        parameters={
            "host": {"type": "string", "description": "Limit to one authorized host"},
            "ports": {"type": "array", "description": "TLS ports to probe (defaults to discovered web TLS ports)"},
        },
    )

    def run(self, ctx, args: dict[str, Any]) -> SkillResult:
        hosts = [args["host"]] if "host" in args else list(ctx.config.targets)
        timeout = min(ctx.config.scan.timeout, 2.0)
        matrix: dict[str, Any] = {}
        findings: list[Finding] = []
        resolvers = get_system_resolvers()

        for raw_host in hosts:
            host = ctx.scope.check_hostname(raw_host)
            if "ports" in args:
                ports = [ctx.scope.check_port(int(p)) for p in args["ports"]]
            else:
                open_ports = [p["port"] for p in ctx.get_list("ports", host)]
                ports = [p for p in open_ports if p in (443, 8443, 9443)] or [p for p in (443, 8443) if _port_allowed(ctx, p)]
            host_matrix: dict[str, Any] = {}
            for port in ports:
                try:
                    target = ctx.scope.resolve(host, port)
                except ScopeError:
                    continue
                supported: list[str] = []
                alpn = ""
                for label, version in TLS_VERSIONS:
                    result = _probe_version(ctx.scope, target, version, ctx.config.proxy, timeout)
                    if result:
                        supported.append(label)
                        alpn = alpn or result.get("alpn", "")
                        if label in ("TLSv1.0", "TLSv1.1"):
                            findings.append(Finding(
                                id=f"tls-matrix-version-{host}-{port}-{label}",
                                skill=self.spec.name,
                                target=f"{host}:{port}",
                                title=f"Obsolete {label} protocol accepted",
                                severity="high",
                                category="tls",
                                confidence="high",
                                evidence=f"Handshake with {label} succeeded; negotiated {result['negotiated']} ({result['cipher']})",
                                impact="Legacy TLS versions are vulnerable to downgrade and known protocol weaknesses.",
                                remediation=f"Disable {label} and require TLS 1.2+ (prefer TLS 1.3).",
                            ))
                accepted_ciphers = [
                    name for name in CIPHER_PROBES
                    if _probe_cipher(ctx.scope, target, name, ctx.config.proxy, timeout)
                ]
                weak = [name for name in accepted_ciphers if any(tok.upper() in name.upper() for tok in WEAK_CIPHER_TOKENS)]
                if weak:
                    findings.append(Finding(
                        id=f"tls-matrix-ciphers-{host}-{port}",
                        skill=self.spec.name,
                        target=f"{host}:{port}",
                        title="Weak TLS cipher suites accepted",
                        severity="high",
                        category="tls",
                        confidence="high",
                        evidence=f"Accepted weak suites: {', '.join(weak)}",
                        impact="Weak ciphers can weaken confidentiality or permit downgrade attacks.",
                        remediation="Disable RC4, 3DES, NULL, EXPORT and static CBC suites; prefer AEAD suites.",
                    ))
                host_matrix[str(port)] = {
                    "supported_versions": supported, "alpn": alpn,
                    "accepted_ciphers": accepted_ciphers, "weak_ciphers": weak,
                }
            # DNSSEC / CAA (only for domain names)
            if resolvers and any(c.isalpha() for c in host):
                dnssec = bool(dns_query(host, "DNSKEY", resolvers[0], timeout=1.0))
                caa = dns_query(host, "CAA", resolvers[0], timeout=1.0)
                host_matrix["dns"] = {
                    "dnskey_present": dnssec,
                    "caa_records": [r["value"] for r in caa],
                }
                if not dnssec:
                    findings.append(Finding(
                        id=f"tls-dnssec-{host}",
                        skill=self.spec.name,
                        target=host,
                        title="DNSSEC not observed for domain",
                        severity="info",
                        category="dns",
                        confidence="low",
                        evidence=f"No DNSKEY record returned by {resolvers[0]}",
                        impact="Without DNSSEC, DNS responses can be spoofed in networks that do not enforce validation.",
                        remediation="Consider enabling DNSSEC with your DNS provider if supported.",
                    ))
                if caa:
                    findings.append(Finding(
                        id=f"tls-caa-{host}",
                        skill=self.spec.name,
                        target=host,
                        title="CAA records present",
                        severity="info",
                        category="dns",
                        confidence="high",
                        evidence=f"CAA: {'; '.join(str(r['value']) for r in caa)[:240]}",
                        impact="CAA limits which certificate authorities may issue certificates for this domain.",
                        remediation="Keep CAA records aligned with authorized certificate providers.",
                    ))
            matrix[host] = host_matrix
        return SkillResult(
            skill=self.spec.name,
            status="ok",
            data={"matrix": matrix},
            findings=findings,
            message=f"TLS matrix complete for {len(matrix)} host(s)",
        )


def _port_allowed(ctx, port: int) -> bool:
    try:
        ctx.scope.check_port(port)
        return True
    except ScopeError:
        return False
