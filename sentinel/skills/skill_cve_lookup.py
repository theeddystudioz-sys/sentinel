"""Skill: Optional CVE / Advisory Lookup via pinned read-only NVD & OSV APIs."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

from ..models import Finding, SkillResult
from ..network import external_https_json
from .base import Skill, SkillSpec

VERSION_PATTERNS = [
    ("Apache HTTP Server", r"Apache/(\d+\.\d+\.\d+)"),
    ("nginx", r"nginx/(\d+\.\d+\.\d+)"),
    ("OpenSSH", r"OpenSSH_(\d+\.\d+)"),
    ("PHP", r"PHP/(\d+\.\d+\.\d+)"),
    ("Microsoft IIS", r"Microsoft-IIS/(\d+\.\d+)"),
    ("Apache Tomcat", r"(?:Tomcat|Apache-Coyote/?)[\s/]*(?:(\d+\.\d+\.\d+))?"),
    ("jQuery", r"jQuery/(\d+\.\d+\.\d+)"),
    ("Redis", r"Redis(?:-server)?[=\s/](\d+\.\d+\.\d+)"),
]


def extract_versions(ctx) -> list[dict[str, str]]:
    found: dict[tuple[str, str], dict[str, str]] = {}
    for candidate in ctx.state.get("version_candidates", []):
        key = (str(candidate.get("host", "")), str(candidate.get("product", "")), str(candidate.get("version", "")))
        if key[1] and key[2]:
            found[key] = {k: str(v) for k, v in candidate.items()}
    for host, ports in ctx.state.get("ports", {}).items():
        for item in ports:
            banner = " ".join(str(item.get(k, "")) for k in ("banner", "server", "x_powered_by", "x_aspnet_version", "service_hint"))
            for product, pattern in VERSION_PATTERNS:
                match = re.search(pattern, banner, re.I)
                if match and match.group(1):
                    found[(host, product, match.group(1))] = {
                        "host": host, "port": str(item["port"]),
                        "product": product, "version": match.group(1),
                        "banner": banner.strip()[:200],
                    }
    for host, obs_list in ctx.state.get("http", {}).items():
        for obs in obs_list:
            for resp in obs.get("responses", []):
                if resp.get("path") != "/" or not resp.get("status"):
                    continue
                header_blob = " ".join(f"{k}: {v}" for k, v in resp.get("headers", {}).items())
                for product, pattern in VERSION_PATTERNS:
                    match = re.search(pattern, header_blob, re.I)
                    if match and match.group(1):
                        found[(host, product, match.group(1))] = {
                            "host": host, "port": str(obs["port"]),
                            "product": product, "version": match.group(1),
                            "banner": header_blob[:200],
                        }
    return list(found.values())


def _nvd_query(product: str, version: str, proxy=None) -> list[dict[str, Any]]:
    query = quote(f"{product} {version}")
    path = f"/rest/json/cves/2.0?keywordSearch={query}&resultsPerPage=20"
    data = external_https_json("services.nvd.nist.gov", path, timeout=8.0, proxy=proxy)
    return data.get("vulnerabilities", [])


def _osv_query(ecosystem: str, package: str, version: str, proxy=None) -> list[dict[str, Any]]:
    data = external_https_json(
        "api.osv.dev", "/v1/query",
        payload={"package": {"ecosystem": ecosystem, "name": package}, "version": version},
        timeout=8.0, proxy=proxy,
    )
    return data.get("vulns", [])


class CveLookupSkill(Skill):
    spec = SkillSpec(
        name="cve_lookup",
        title="CVE / Advisory Lookup",
        description="Enrich detected product versions with NVD/OSV advisories and severity (opt-in, pinned read-only APIs).",
        category="enrichment",
        parameters={
            "host": {"type": "string", "description": "Limit enrichment to one authorized host"},
            "max_queries": {"type": "integer", "description": "Maximum advisory queries to perform"},
        },
        external_access=True,
    )

    def run(self, ctx, args: dict[str, Any]) -> SkillResult:
        candidates = extract_versions(ctx)
        if "host" in args:
            candidates = [c for c in candidates if c["host"] == args["host"]]
        max_queries = int(args.get("max_queries", 6))
        findings: list[Finding] = []
        looked_up: list[dict[str, Any]] = []
        errors: list[str] = []

        for candidate in candidates[:max_queries]:
            product, version = candidate["product"], candidate["version"]
            try:
                vulns = _nvd_query(product, version, proxy=ctx.config.proxy)
            except Exception as exc:  # noqa: BLE001 - advisory API is optional
                errors.append(f"NVD {product} {version}: {type(exc).__name__}: {exc}")
                continue
            matched = 0
            for entry in vulns:
                cve = entry.get("cve", {})
                cve_id = cve.get("id", "")
                descriptions = cve.get("descriptions", [])
                summary = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")
                # Require the exact version to appear in the description or CPE match
                # to avoid noisy false positives from broad keyword searches.
                criteria = [
                    node.get("cpeMatch", [])
                    for node in cve.get("configurations", [])
                ]
                cpe_blob = " ".join(
                    str(m.get("criteria", "")) for group in criteria for m in group
                )
                if version not in summary and version not in cpe_blob:
                    continue
                metrics = cve.get("metrics", {})
                metric = (metrics.get("cvssMetricV31") or metrics.get("cvssMetricV30") or metrics.get("cvssMetricV2") or [{}])[0]
                cvss_data = metric.get("cvssData", {})
                score = float(cvss_data.get("baseScore", 0) or 0)
                severity = str(cvss_data.get("baseSeverity", "medium")).lower()
                if score < 7.0 and severity not in ("high", "critical"):
                    continue
                refs = [r.get("url", "") for r in cve.get("references", [])[:4] if r.get("url")]
                findings.append(Finding(
                    id=f"cve-{cve_id}-{candidate['host']}-{candidate['port']}",
                    skill=self.spec.name,
                    target=f"{candidate['host']}:{candidate['port']}",
                    title=f"{cve_id}: {product} {version} advisory",
                    severity=severity if severity in ("critical", "high", "medium", "low") else "medium",
                    category="cve",
                    cve=cve_id,
                    confidence="low",
                    evidence=(
                        f"Observed: {candidate['banner']}\n"
                        f"Advisory match (exact version {version}): {summary[:400]}\n"
                        f"CVSS: {score}"
                    ),
                    remediation="Verify applicability against the installed vendor build, then apply the vendor patch or upgrade.",
                    impact="A matching published vulnerability may affect this service if the version and configuration are applicable.",
                    references=refs,
                ))
                matched += 1
                if matched >= 5:
                    break
            looked_up.append({"product": product, "version": version, "advisories_matched": matched})
        if errors:
            ctx.errors.extend(errors)
        return SkillResult(
            skill=self.spec.name,
            status="ok" if not errors else "error",
            data={"looked_up": looked_up, "errors": errors},
            findings=findings,
            message=f"Checked {len(looked_up)} product/version candidates against NVD",
        )
