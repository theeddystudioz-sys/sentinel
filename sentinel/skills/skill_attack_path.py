"""Skill: Attack-Path Correlator + EPSS exploit-probability enrichment."""

from __future__ import annotations

import re
from typing import Any

from ..models import Finding, SEVERITY_ORDER, SkillResult
from ..network import external_https_json
from .base import Skill, SkillSpec

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)


def _epss_lookup(cve_id: str, proxy=None) -> float | None:
    data = external_https_json(
        "api.first.org", f"/data/v1/epss?cve={cve_id}", timeout=6.0, proxy=proxy
    )
    entries = data.get("data", [])
    if entries:
        return float(entries[0].get("epss", 0) or 0)
    return None


class AttackPathSkill(Skill):
    spec = SkillSpec(
        name="attack_path",
        title="Attack-Path Correlator + EPSS Priority",
        description="Link related findings into risk chains and optionally enrich CVEs with FIRST EPSS exploit probability.",
        category="analysis",
        parameters={
            "host": {"type": "string", "description": "Limit correlation to one authorized host"},
            "max_epss_queries": {"type": "integer", "description": "Maximum EPSS lookups to perform"},
        },
        external_access=False,
    )

    def run(self, ctx, args: dict[str, Any]) -> SkillResult:
        findings = [
            f for f in ctx.findings
            if "host" not in args or f.target.startswith(args["host"])
        ]
        by_host: dict[str, list[Finding]] = {}
        for f in findings:
            host = f.target.split(":", 1)[0].split("/", 1)[0]
            by_host.setdefault(host, []).append(f)

        paths: list[dict[str, Any]] = []
        path_findings: list[Finding] = []

        def add_path(host: str, key: str, title: str, severity: str, steps: list[Finding],
                     summary: str, remediation: str) -> None:
            if not steps:
                return
            paths.append({
                "host": host, "key": key, "title": title, "severity": severity,
                "summary": summary,
                "steps": [{"id": f.id, "title": f.title, "severity": f.severity} for f in steps],
                "remediation_order": remediation,
            })
            path_findings.append(Finding(
                id=f"attack-path-{key}-{host}",
                skill=self.spec.name,
                target=host,
                title=title,
                severity=severity,
                category="attack-path",
                confidence="medium",
                evidence=summary + "\n" + "\n".join(f"- {f.title} ({f.id})" for f in steps[:8]),
                impact="Combined exposure can increase the likelihood or impact of unauthorized access.",
                remediation=remediation,
                reproduction_steps=[],
            ))

        for host, host_findings in by_host.items():
            def matches(terms: tuple[str, ...], *, confirmed_only: bool = False) -> list[Finding]:
                out = []
                for f in host_findings:
                    if confirmed_only and not f.confirmed:
                        continue
                    blob = (f.title + " " + f.category + " " + f.evidence).lower()
                    if any(term in blob for term in terms):
                        out.append(f)
                return out

            remote = matches(("ssh service responding", "rdp endpoint responding", "vnc/rfb", "telnet service responding", "tunnel", "exposed-tunnel"))
            creds = matches(("default credentials accepted", "weak credentials", "secret exposure", "credential assignment"), confirmed_only=True)
            if remote and creds:
                add_path(
                    host, "remote-access-credential", "Remote access exposed alongside confirmed credential/secret weakness",
                    "critical", remote + creds,
                    f"An exposed remote-access or tunnel service on {host} coincides with a confirmed credential/secret issue.",
                    "1) Block or VPN-gate remote access; 2) Rotate exposed/default credentials; 3) Enforce MFA and audit logs.",
                )

            exposed_path = matches(("exposed-path", "appears accessible", "api specification", "actuator"))
            if exposed_path and creds:
                add_path(
                    host, "data-exposure-chain", "Exposed sensitive endpoint combined with credential exposure",
                    "high", exposed_path + creds,
                    f"Unauthenticated data/configuration endpoints on {host} plus leaked credentials may enable direct compromise.",
                    "1) Remove exposed files/endpoints; 2) Rotate leaked secrets; 3) Add authentication and network restrictions.",
                )

            cves = [f for f in host_findings if f.category == "cve" and f.severity in ("critical", "high")]
            outdated = matches(("end-of-life", "outdated", "unsupported php", "obsolete tls"))
            if cves and outdated:
                add_path(
                    host, "known-vuln-chain", "Outdated stack with matching high-severity CVE advisories",
                    "high", cves + outdated,
                    f"{host} runs an outdated component with published high-impact advisories.",
                    "1) Verify exploitability of listed CVEs; 2) Patch/upgrade to supported versions; 3) Add virtual patching/WAF rules if upgrade is delayed.",
                )

            open_proxy = matches(("open socks5 proxy", "http proxy responding"))
            internal = matches(("redis exposed", "elasticsearch exposed", "mongodb exposed", "mysql exposed", "mssql exposed", "postgresql exposed"))
            if open_proxy and internal:
                add_path(
                    host, "proxy-pivot", "Open proxy alongside exposed internal data services",
                    "high", open_proxy + internal,
                    f"An unauthenticated proxy on {host} may allow reaching internal services exposed on the same host.",
                    "1) Disable or authenticate the proxy; 2) Bind data services to private interfaces; 3) Segment networks.",
                )

        # Optional EPSS enrichment for CVE findings
        epss_results: list[dict[str, Any]] = []
        cve_ids: list[str] = []
        for finding in findings:
            if finding.category == "cve" or finding.cve:
                for match in CVE_RE.findall(finding.cve + " " + finding.title):
                    cve_id = match.upper()
                    if cve_id not in cve_ids:
                        cve_ids.append(cve_id)
        errors: list[str] = []
        if ctx.config.skills.allow_external_lookups:
            for cve_id in cve_ids[:int(args.get("max_epss_queries", 10))]:
                try:
                    score = _epss_lookup(cve_id, proxy=ctx.config.proxy)
                except Exception as exc:  # noqa: BLE001 - optional enrichment
                    errors.append(f"EPSS {cve_id}: {type(exc).__name__}: {exc}")
                    continue
                if score is not None:
                    epss_results.append({"cve": cve_id, "epss": score})
                    for finding in findings:
                        if cve_id in (finding.cve + " " + finding.title):
                            finding.evidence += f"\nFIRST EPSS exploit probability: {score:.4f}"
                            if score >= 0.5 and SEVERITY_ORDER.get(finding.severity, 9) > 1:
                                finding.severity = "high"
        if errors:
            ctx.errors.extend(errors)
        ctx.state["epss"] = epss_results
        return SkillResult(
            skill=self.spec.name,
            status="ok" if not errors else "error",
            data={"attack_paths": paths, "epss": epss_results, "errors": errors},
            findings=path_findings,
            message=f"Correlated {len(paths)} attack path(s); EPSS for {len(epss_results)} CVE(s)",
        )
