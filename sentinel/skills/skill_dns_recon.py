"""Skill: DNS & Subdomain Recon (stdlib DNS queries + in-scope subdomain checks)."""

from __future__ import annotations

import ipaddress
import os
import random
import re
import socket
import struct
import subprocess
from typing import Any

from ..models import SkillResult
from ..scope import ScopeError
from .base import Skill, SkillSpec

QTYPE = {"A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "NS": 2, "TXT": 16, "CAA": 257, "DNSKEY": 48, "DS": 43}
QTYPE_NAME = {v: k for k, v in QTYPE.items()}


def encode_name(name: str) -> bytes:
    out = bytearray()
    for label in name.strip(".").split("."):
        raw = label.encode("idna")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def decode_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    next_offset = offset
    seen: set[int] = set()
    while True:
        if offset >= len(packet) or offset in seen:
            break
        seen.add(offset)
        length = packet[offset]
        if length == 0:
            if not jumped:
                next_offset = offset + 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                break
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                next_offset = offset + 2
            jumped = True
            offset = pointer
            continue
        if length & 0xC0:
            break
        end = offset + 1 + length
        if end > len(packet):
            break
        labels.append(packet[offset + 1:end].decode("utf-8", errors="replace"))
        offset = end
        if not jumped:
            next_offset = offset
    return ".".join(labels), next_offset


def parse_dns_packet(packet: bytes) -> list[dict[str, Any]]:
    if len(packet) < 12:
        return []
    _, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if flags & 0x8000 == 0:
        return []
    offset = 12
    for _ in range(qdcount):
        _, offset = decode_name(packet, offset)
        offset += 4
    records: list[dict[str, Any]] = []
    for _ in range(ancount):
        try:
            name, offset = decode_name(packet, offset)
            rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", packet[offset:offset + 10])
            offset += 10
            rdata_offset = offset
            rdata = packet[offset:offset + rdlength]
            offset += rdlength
        except (struct.error, IndexError):
            break
        value = _decode_rdata(rtype, rdata, packet, rdata_offset)
        records.append({
            "name": name,
            "type": QTYPE_NAME.get(rtype, str(rtype)),
            "ttl": ttl,
            "value": value,
        })
    return records


def _decode_rdata(rtype: int, rdata: bytes, packet: bytes, rdata_offset: int = 0) -> str:
    try:
        if rtype == 1 and len(rdata) == 4:
            return str(ipaddress.IPv4Address(rdata))
        if rtype == 28 and len(rdata) == 16:
            return str(ipaddress.IPv6Address(rdata))
        if rtype in (2, 5, 12):
            return decode_name(packet, rdata_offset)[0]
        if rtype == 15 and len(rdata) >= 3:
            pref = struct.unpack("!H", rdata[:2])[0]
            return f"{pref} {decode_name(packet, rdata_offset + 2)[0]}"
        if rtype == 16:
            parts = []
            i = 0
            while i < len(rdata):
                size = rdata[i]
                parts.append(rdata[i + 1:i + 1 + size].decode("utf-8", errors="replace"))
                i += 1 + size
            return " ".join(parts)
    except (ValueError, IndexError, struct.error):
        pass
    return rdata.hex()


def get_system_resolvers() -> list[str]:
    if os.name != "nt":
        try:
            text = open("/etc/resolv.conf", encoding="utf-8").read()
            return re.findall(r"^\s*nameserver\s+([0-9a-fA-F:.]+)", text, re.M)
        except OSError:
            return []
    try:
        output = subprocess.run(["ipconfig", "/all"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    resolvers: list[str] = []
    in_block = False
    for line in output.splitlines():
        if "DNS Servers" in line:
            in_block = True
            match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line.split("DNS Servers", 1)[1])
            if match:
                resolvers.append(match.group(1))
            continue
        if in_block:
            if line.startswith(" ") and re.search(r"\d{1,3}(?:\.\d{1,3}){3}", line):
                match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
                if match:
                    resolvers.append(match.group(1))
            elif line.strip():
                in_block = False
    return list(dict.fromkeys(resolvers))


def dns_query(name: str, record_type: str, resolver: str, timeout: float = 1.0) -> list[dict[str, Any]]:
    qtype = QTYPE[record_type]
    packet = (
        struct.pack("!HHHHHH", random.randint(0, 65535), 0x0100, 1, 0, 0, 0)
        + encode_name(name)
        + struct.pack("!HH", qtype, 1)
    )
    family = socket.AF_INET6 if ":" in resolver else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (resolver, 53))
        response, _ = sock.recvfrom(4096)
    except OSError:
        return []
    finally:
        sock.close()
    return [r for r in parse_dns_packet(response) if r["type"] == record_type]


class DnsReconSkill(Skill):
    spec = SkillSpec(
        name="dns_recon",
        title="DNS & Subdomain Recon",
        description="Resolve A/AAAA/CNAME/MX/NS/TXT records, reverse DNS and optional in-scope subdomain checks.",
        category="recon",
        parameters={
            "host": {"type": "string", "description": "Single authorized host (defaults to all configured targets)"},
            "record_types": {"type": "array", "description": "DNS record types to query"},
            "check_subdomains": {"type": "boolean", "description": "Probe configured subdomain wordlist on allowed wildcard domains"},
        },
    )

    def run(self, ctx, args: dict[str, Any]) -> SkillResult:
        hosts = [args["host"]] if "host" in args else list(ctx.config.targets)
        record_types = [str(t).upper() for t in args.get("record_types", ["A", "AAAA", "CNAME", "MX", "NS", "TXT"])]
        record_types = [t for t in record_types if t in QTYPE]
        check_subdomains = bool(args.get("check_subdomains", True))
        resolvers = get_system_resolvers()
        observations: dict[str, Any] = {}

        for raw_host in hosts:
            host = ctx.scope.check_hostname(raw_host)
            records: list[dict[str, Any]] = []
            # System resolver for A/AAAA (handles hosts file and search domains)
            if "A" in record_types or "AAAA" in record_types:
                try:
                    infos = socket.getaddrinfo(host, None)
                except OSError:
                    infos = []
                seen: set[tuple[str, str]] = set()
                for info in infos:
                    ip = str(info[4][0])
                    rtype = "AAAA" if ":" in ip else "A"
                    key = (rtype, ip)
                    if key not in seen:
                        seen.add(key)
                        records.append({"name": host, "type": rtype, "ttl": None, "value": ip})
            # All resolved IPs must be in scope (prevents rebinding / alias escape).
            # If the hostname itself is explicitly allowlisted, allow its public resolved
            # IPs but still block sensitive/reserved and denied ranges (same rule as resolve()).
            hostname_allowed = host in ctx.scope.allowed_hosts or ctx.scope._suffix_matches(host, ctx.scope.allowed_suffixes)
            for rec in records:
                if rec["type"] in ("A", "AAAA"):
                    if hostname_allowed:
                        ctx.scope._check_ip_basics(ipaddress.ip_address(rec["value"]))
                    else:
                        ctx.scope.check_ip(rec["value"])
            for rtype in record_types:
                if rtype in ("A", "AAAA") or not resolvers:
                    continue
                for resolver in resolvers[:2]:
                    records.extend(dns_query(host, rtype, resolver, timeout=min(1.0, ctx.config.scan.timeout)))
            # De-duplicate records
            deduped = list({(r["name"], r["type"], str(r["value"])): r for r in records}.values())
            reverse: list[str] = []
            for rec in deduped:
                if rec["type"] in ("A", "AAAA"):
                    try:
                        ptr = socket.gethostbyaddr(rec["value"])[0]
                        reverse.append(ptr)
                    except OSError:
                        pass
            subdomains: list[dict[str, Any]] = []
            if check_subdomains and ctx.scope.allowed_suffixes:
                ranges = ctx.scope.config.port_ranges()
                probe_port = 80 if any(lo <= 80 <= hi for lo, hi in ranges) else (ranges[0][0] if ranges else 80)
                for word in ctx.config.skills.subdomain_wordlist[:ctx.config.skills.max_subdomain_checks]:
                    candidate = f"{word}.{host}"
                    try:
                        resolved = ctx.scope.resolve(candidate, probe_port)
                    except ScopeError:
                        continue
                    subdomains.append({"name": candidate, "addresses": list(resolved.addresses)})
            observations[host] = {
                "records": deduped,
                "reverse_dns": list(dict.fromkeys(reverse)),
                "subdomains": subdomains,
            }
            ctx.set_list("dns_records", host, deduped)
            ctx.set_list("subdomains", host, subdomains)
        return SkillResult(skill=self.spec.name, status="ok", data={"hosts": observations})
