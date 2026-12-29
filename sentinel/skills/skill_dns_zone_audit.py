"""Skill: DNS Zone & Email-Auth Audit (read-only AXFR, SPF/DMARC, wildcard)."""

from __future__ import annotations

import random
import socket
import struct
from typing import Any

from ..models import Finding, SkillResult
from .base import Skill, SkillSpec
from .skill_dns_recon import dns_query, encode_name, get_system_resolvers, parse_dns_packet

AXFR_QTYPE = 252


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        try:
            chunk = sock.recv(count - len(buf))
        except OSError:
            return bytes(buf)
        if not chunk:
            return bytes(buf)
        buf.extend(chunk)
    return bytes(buf)


def axfr_probe(zone: str, server_ip: str, timeout: float = 1.5) -> list[dict[str, Any]]:
    """Attempt a read-only TCP DNS zone transfer against an authoritative nameserver."""
    packet = (
        struct.pack("!HHHHHH", random.randint(0, 65535), 0x0100, 1, 0, 0, 0)
        + encode_name(zone)
        + struct.pack("!HH", AXFR_QTYPE, 1)
    )
    sock = None
    records: list[dict[str, Any]] = []
    try:
        sock = socket.create_connection((server_ip, 53), timeout=max(0.2, timeout))
        sock.settimeout(max(0.2, timeout))
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        for _ in range(20):
            size_bytes = _recv_exact(sock, 2)
            if len(size_bytes) < 2:
                break
            size = struct.unpack("!H", size_bytes)[0]
            if size == 0 or size > 65535:
                break
            message = _recv_exact(sock, size)
            if len(message) < size:
                break
            parsed = parse_dns_packet(message)
            if not parsed:
                break
            records.extend(parsed)
            # AXFR ends with a second SOA record.
            if len(records) > 1 and any(r["type"] == "SOA" for r in parsed):
                break
    except OSError:
        return []
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    return records


class DnsZoneAuditSkill(Skill):
    spec = SkillSpec(
        name="dns_zone_audit",
        title="DNS Zone & Email-Auth Audit",
        description="Check for open AXFR zone transfers, missing/permissive SPF and DMARC, and wildcard DNS.",
        category="audit",
        parameters={
            "host": {"type": "string", "description": "Single authorized hostname (IP literals are skipped)"},
            "check_axfr": {"type": "boolean", "description": "Attempt read-only AXFR against authoritative nameservers"},
        },
    )

    def run(self, ctx, args: dict[str, Any]) -> SkillResult:
        hosts = [args["host"]] if "host" in args else list(ctx.config.targets)
        resolvers = get_system_resolvers()
        check_axfr = bool(args.get("check_axfr", True))
        timeout = min(1.5, ctx.config.scan.timeout)
        observations: dict[str, Any] = {}
        findings: list[Finding] = []

        if not resolvers:
            return SkillResult(
                skill=self.spec.name, status="skipped",
                message="No system DNS resolvers found (/etc/resolv.conf or ipconfig).",
            )

        for raw_host in hosts:
            try:
                host = ctx.scope.check_hostname(raw_host)
            except Exception:  # noqa: BLE001 - skip invalid/out-of-scope entries safely
                continue
            if ":" in host or host.replace(".", "").isdigit():
                continue  # IP literal: no zone/email-auth records to audit
            resolver = resolvers[0]
            parts = host.rstrip(".").split(".")
            # Best-effort zone selection: handles common public suffixes like co.ke/co.uk.
            if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "gov", "ac", "edu") and len(parts[-1]) == 2:
                zone = ".".join(parts[-3:])
            elif len(parts) >= 2:
                zone = ".".join(parts[-2:])
            else:
                zone = host

            txt = dns_query(host, "TXT", resolver, timeout=timeout)
            spf = [str(r["value"]) for r in txt if "v=spf1" in str(r["value"]).lower()]
            dmarc = dns_query(f"_dmarc.{zone}", "TXT", resolver, timeout=timeout)
            dmarc_records = [str(r["value"]) for r in dmarc if "v=dmarc1" in str(r["value"]).lower()]
            wildcard_label = f"sentinel-wildcard-{random.randint(100000, 999999)}"
            wildcard = dns_query(f"{wildcard_label}.{zone}", "A", resolver, timeout=timeout)

            obs: dict[str, Any] = {
                "zone": zone,
                "spf": spf[:3],
                "dmarc": dmarc_records[:3],
                "wildcard_dns": bool(wildcard),
                "axfr": [],
                "ns_servers": [],
            }

            if not spf:
                findings.append(Finding(
                    id=f"dns-spf-missing-{host}",
                    skill=self.spec.name,
                    target=host,
                    title="No SPF record found for domain",
                    severity="low",
                    category="email-security",
                    evidence=f"TXT query for {host} via {resolver} returned no v=spf1 record.",
                    impact="Without SPF, mail servers cannot validate authorized senders for the domain.",
                    remediation="Publish a restrictive SPF TXT record ending in '-all' or '~all'.",
                    confidence="medium",
                ))
            elif any("+all" in record.lower() for record in spf):
                findings.append(Finding(
                    id=f"dns-spf-permissive-{host}",
                    skill=self.spec.name,
                    target=host,
                    title="Permissive SPF record (+all) allows any sender",
                    severity="medium",
                    category="email-security",
                    evidence=f"SPF record includes '+all': {spf[0][:180]}",
                    impact="Attackers can spoof email from the domain because every sending host is authorized.",
                    remediation="Replace '+all' with '-all' (after enumerating legitimate senders) and enable DMARC.",
                    confidence="high",
                ))

            if not dmarc_records:
                findings.append(Finding(
                    id=f"dns-dmarc-missing-{zone}",
                    skill=self.spec.name,
                    target=zone,
                    title="No DMARC policy found for domain",
                    severity="low",
                    category="email-security",
                    evidence=f"TXT query for _dmarc.{zone} returned no v=DMARC1 record.",
                    impact="Without DMARC, domain owners cannot enforce SPF/DKIM alignment or receive abuse reports.",
                    remediation="Publish a _dmarc TXT record starting at p=none, then progress to p=quarantine/p=reject.",
                    confidence="medium",
                ))
            elif any("p=none" in record.lower() for record in dmarc_records):
                findings.append(Finding(
                    id=f"dns-dmarc-none-{zone}",
                    skill=self.spec.name,
                    target=zone,
                    title="DMARC policy is set to p=none (monitor only)",
                    severity="info",
                    category="email-security",
                    evidence=f"_dmarc.{zone}: {dmarc_records[0][:180]}",
                    impact="A monitor-only DMARC policy does not block spoofed mail.",
                    remediation="After reviewing aggregate reports, enforce p=quarantine or p=reject.",
                    confidence="high",
                ))

            if wildcard:
                findings.append(Finding(
                    id=f"dns-wildcard-{zone}",
                    skill=self.spec.name,
                    target=zone,
                    title="Wildcard DNS resolution enabled",
                    severity="info",
                    category="dns-hygiene",
                    evidence=f"Random non-existent label {wildcard_label}.{zone} resolved to A: {wildcard[0]['value']}.",
                    impact="Wildcard DNS can cause dangling subdomains and takeover indicators to resolve unexpectedly.",
                    remediation="Remove wildcard records unless required and ensure default wildcard target is safe.",
                    confidence="high",
                ))

            if check_axfr and not ctx.config.proxy.enabled:
                ns_records = dns_query(zone, "NS", resolver, timeout=timeout)
                for rec in ns_records[:3]:
                    ns_host = str(rec["value"]).rstrip(".")
                    obs["ns_servers"].append(ns_host)
                    try:
                        infos = socket.getaddrinfo(ns_host, 53, type=socket.SOCK_STREAM)
                    except OSError:
                        continue
                    ips = list(dict.fromkeys(str(info[4][0]) for info in infos))
                    for ip in ips[:2]:
                        transferred = axfr_probe(zone, ip, timeout=timeout)
                        if len(transferred) >= 2:
                            obs["axfr"].append({"server": ns_host, "ip": ip, "records": len(transferred)})
                            findings.append(Finding(
                                id=f"dns-axfr-{zone}-{ip}",
                                skill=self.spec.name,
                                target=zone,
                                title="DNS zone transfer (AXFR) permitted",
                                severity="critical",
                                category="dns-exposure",
                                evidence=f"AXFR from {ns_host} ({ip}) returned {len(transferred)} DNS resource records.",
                                impact="A full zone transfer discloses all internal hostnames, subdomains and often infrastructure hints.",
                                remediation="Restrict AXFR to authenticated secondary nameservers (TSIG / ACL) and disable public transfers.",
                                confidence="high",
                            ))
                            break
            elif check_axfr and ctx.config.proxy.enabled:
                obs["axfr_skipped"] = "Proxy enabled: authoritative AXFR skipped to preserve fail-closed routing."

            observations[host] = obs
            ctx.set_list("dns_zone", host, obs)

        return SkillResult(
            skill=self.spec.name,
            status="ok",
            data={"hosts": observations},
            findings=findings,
            message=f"Audited {len(observations)} hostname(s); {len(findings)} finding(s)",
        )
