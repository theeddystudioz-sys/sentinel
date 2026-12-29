"""Skill: Certificate Transparency + Wayback URL recon (opt-in pinned APIs)."""

from __future__ import annotations

import ipaddress
import json
from typing import Any
from urllib.parse import quote

from ..models import Finding, SkillResult
from ..network import external_https_json
from ..scope import ScopeError
from .base import Skill, SkillSpec

INTERESTING_PATH_TOKENS = ("admin", "config", "backup", ".env", "api", "login", "phpmyadmin", "actuator", ".git")


def _is_domain(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        return "." in host


class CtWaybackSkill(Skill):
    spec = SkillSpec(
        name="ct_wayback",
        title="CT Subdomain + Wayback Recon",
        description="Discover in-scope subdomains from Certificate Transparency logs and archived URLs from Wayback Machine.",
        category="recon",
        parameters={
            "host": {"type": "string", "description": "Limit to one authorized domain"},
            "max_results": {"type": "integer", "description": "Maximum discovered subdomains/URLs to record"},
        },
        external_access=True,
    )

    def run(self, ctx, args: dict[str, Any]) -> SkillResult:
        hosts = [args["host"]] if "host" in args else list(ctx.config.targets)
        max_results = int(args.get("max_results", 50))
        ranges = ctx.scope.config.port_ranges()
        probe_port = 80 if any(lo <= 80 <= hi for lo, hi in ranges) else (ranges[0][0] if ranges else 80)
        discovered_subs: dict[str, list[str]] = {}
        archived_urls: dict[str, list[str]] = {}
        findings: list[Finding] = []
        errors: list[str] = []

        for raw_host in hosts:
            host = ctx.scope.check_hostname(raw_host)
            if not _is_domain(host):
                continue
            # Certificate Transparency (crt.sh)
            try:
                data = external_https_json(
                    "crt.sh", f"/?q={quote('%.' + host)}&output=json",
                    timeout=10.0, proxy=ctx.config.proxy, expect_object=False,
                )
                entries = data if isinstance(data, list) else []
            except Exception as exc:  # noqa: BLE001 - optional external API
                errors.append(f"crt.sh for {host}: {type(exc).__name__}: {exc}")
                entries = []
            subs: list[str] = []
            if isinstance(entries, list):
                for entry in entries:
                    raw_name = str(entry.get("name_value", "")) if isinstance(entry, dict) else ""
                    for line in raw_name.splitlines():
                        candidate = line.strip().lower().lstrip("*.")
                        if not candidate or candidate in subs or candidate == host:
                            continue
                        try:
                            ctx.scope.check_hostname(candidate)
                            ctx.scope.resolve(candidate, probe_port)
                        except ScopeError:
                            continue
                        subs.append(candidate)
                        if len(subs) >= max_results:
                            break
                    if len(subs) >= max_results:
                        break
            discovered_subs[host] = subs
            existing = ctx.state.setdefault("subdomains", {}).setdefault(host, [])
            existing.extend({"name": name, "source": "crt.sh"} for name in subs)
            for name in subs[:10]:
                findings.append(Finding(
                    id=f"ct-subdomain-{name}",
                    skill=self.spec.name,
                    target=name,
                    title=f"In-scope subdomain discovered via Certificate Transparency: {name}",
                    severity="info",
                    category="subdomain-discovery",
                    confidence="high",
                    evidence=f"crt.sh reported a certificate for {name}; resolved IPs passed scope validation.",
                    remediation="Inventory this host and confirm it is intended, patched and monitored.",
                ))

            # Wayback Machine CDX
            try:
                cdx = external_https_json(
                    "web.archive.org",
                    f"/cdx/search/cdx?url={quote(host + '/*')}&output=json&filter=statuscode:200&collapse=urlkey&limit={min(max_results, 100)}",
                    timeout=10.0, proxy=ctx.config.proxy, expect_object=False,
                )
                rows = cdx if isinstance(cdx, list) else []
            except Exception as exc:  # noqa: BLE001 - optional external API
                errors.append(f"Wayback for {host}: {type(exc).__name__}: {exc}")
                rows = []
            urls = [str(row[0]) for row in rows if isinstance(row, list) and row][1:] if rows else []
            archived_urls[host] = urls
            interesting = [
                url for url in urls
                if any(token in url.lower() for token in INTERESTING_PATH_TOKENS)
            ][:8]
            for url in interesting:
                findings.append(Finding(
                    id=f"wayback-{hash(url) & 0xFFFFFFFF:x}",
                    skill=self.spec.name,
                    target=host,
                    title="Interesting archived endpoint discovered",
                    severity="info",
                    category="archived-endpoint",
                    confidence="medium",
                    evidence=f"Wayback CDX (HTTP 200): {url[:200]}",
                    remediation="Verify whether this endpoint still exists and is intentionally accessible.",
                ))
        if errors:
            ctx.errors.extend(errors)
        return SkillResult(
            skill=self.spec.name,
            status="ok" if not errors else "error",
            data={"subdomains": discovered_subs, "wayback_urls": archived_urls, "errors": errors},
            findings=findings,
            message=f"Discovered {sum(len(v) for v in discovered_subs.values())} subdomain(s) and "
                    f"{sum(len(v) for v in archived_urls.values())} archived URL(s)",
        )
