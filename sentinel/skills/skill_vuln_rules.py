"""Skill: Offline Vulnerability Rule Matching against a local catalog."""

from __future__ import annotations

import json
import re
from typing import Any

from ..models import Finding, SkillResult
from .base import Skill, SkillSpec


class VulnRulesSkill(Skill):
    spec = SkillSpec(
        name="vuln_rules",
        title="Vuln Rule Matching & Reporting",
        description="Match observed banners, headers and versions against the local rules catalog to produce findings.",
        category="analysis",
        parameters={
            "host": {"type": "string", "description": "Limit analysis to one authorized host"},
        },
    )

    def run(self, ctx, args: dict[str, Any]) -> SkillResult:
        catalog_path = ctx.config.rules_path
        if not catalog_path.is_file():
            return SkillResult(skill=self.spec.name, status="error", message=f"Rules catalog missing: {catalog_path}")
        try:
            catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return SkillResult(skill=self.spec.name, status="error", message=f"Could not load rules: {exc}")

        hosts = [args["host"]] if "host" in args else list(ctx.state.get("ports", {}).keys())
        findings: list[Finding] = []
        for host in hosts:
            ports = ctx.get_list("ports", host)
            http_obs = ctx.get_list("http", host)
            headers: dict[str, str] = {}
            for obs in http_obs:
                for resp in obs.get("responses", []):
                    if resp.get("path") == "/" and resp.get("status"):
                        headers = {k.lower(): v for k, v in resp.get("headers", {}).items()}
                        break

            for port_info in ports:
                banner = " ".join(str(port_info.get(k, "")) for k in ("banner", "server", "x_powered_by", "x_aspnet_version", "service_hint"))
                if not banner.strip():
                    continue
                for rule in catalog.get("banner_rules", []):
                    pattern = rule.get("pattern", "")
                    if not re.search(pattern, banner, re.I):
                        continue
                    findings.append(Finding(
                        id=f"rule-{rule['id']}-{host}-{port_info['port']}",
                        skill=self.spec.name,
                        target=f"{host}:{port_info['port']}",
                        title=rule["title"],
                        severity=rule.get("severity", "medium"),
                        category=rule.get("category", "outdated-software"),
                        evidence=f"Observed banner: {banner.strip()[:300]}",
                        remediation=rule.get("remediation", "Upgrade to a supported, patched version."),
                        cve=rule.get("cve", ""),
                        confidence="medium" if rule.get("cve") else "low",
                        references=rule.get("references", []),
                    ))

            for rule in catalog.get("header_rules", []):
                key = rule.get("header", "").lower()
                if key in headers:
                    findings.append(Finding(
                        id=f"rule-{rule['id']}-{host}",
                        skill=self.spec.name,
                        target=host,
                        title=rule["title"],
                        severity=rule.get("severity", "info"),
                        category=rule.get("category", "information-disclosure"),
                        evidence=f"{key}: {headers[key][:240]}",
                        remediation=rule.get("remediation", "Remove or harden this header."),
                        confidence="high",
                    ))
        return SkillResult(
            skill=self.spec.name,
            status="ok",
            data={"hosts_analyzed": hosts, "rules_loaded": len(catalog.get("banner_rules", [])) + len(catalog.get("header_rules", []))},
            findings=findings,
        )
