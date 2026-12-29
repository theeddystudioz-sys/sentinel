"""Skill: WAF / CDN Detection from observed HTTP headers."""

from __future__ import annotations

from typing import Any

from ..models import Finding, SkillResult
from .base import Skill, SkillSpec

SIGNATURES = [
    ("Cloudflare", ["cf-ray", "cf-cache-status", "__cf_bm"]),
    ("Akamai", ["x-akamai-transformed", "akamai-grn"]),
    ("Imperva / Incapsula", ["x-incapsula-requestid", "incap_ses_"]),
    ("AWS WAF / CloudFront", ["x-amzn-waf-action", "x-cache", "x-amz-cf-id"]),
    ("Fastly", ["x-fastly-request-id", "fastly-cache-status"]),
    ("Sucuri", ["x-sucuri-id", "x-sucuri-cache"]),
    ("F5 BIG-IP / ASM", ["x-wa-info", "bigipserver"]),
    ("Barracuda WAF", ["x-barracuda-appid"]),
    ("Wordfence", ["wordfence"]),
    ("ModSecurity", ["mod_security"]),
]


class WafCdnDetectionSkill(Skill):
    spec = SkillSpec(
        name="waf_cdn_detection",
        title="WAF / CDN Detection",
        description="Identify WAF and CDN layers from headers, cookies and server banners to contextualize findings.",
        category="recon",
        parameters={
            "host": {"type": "string", "description": "Limit to one authorized host"},
        },
        network_access=False,
    )

    def run(self, ctx, args: dict[str, Any]) -> SkillResult:
        hosts = [args["host"]] if "host" in args else list(ctx.state.get("http", {}).keys())
        detected: list[dict[str, Any]] = []
        findings: list[Finding] = []
        for host in hosts:
            seen: set[tuple[str, int, str]] = set()
            for obs in ctx.get_list("http", host):
                for resp in obs.get("responses", []):
                    if resp.get("path") != "/" or not resp.get("status"):
                        continue
                    blob = " ".join(f"{k}: {v}" for k, v in resp.get("headers", {}).items()).lower()
                    for name, markers in SIGNATURES:
                        if any(marker.lower() in blob for marker in markers):
                            key = (host, obs["port"], name)
                            if key in seen:
                                continue
                            seen.add(key)
                            matched = [m for m in markers if m.lower() in blob]
                            detected.append({"host": host, "port": obs["port"], "product": name, "markers": matched})
                            findings.append(Finding(
                                id=f"waf-{host}-{obs['port']}-{name.replace(' ', '_').replace('/', '_')}",
                                skill=self.spec.name,
                                target=f"{host}:{obs['port']}",
                                title=f"{name} detected",
                                severity="info",
                                category="waf-cdn",
                                confidence="high",
                                evidence=f"Header/cookie markers: {', '.join(matched[:4])}",
                                remediation="Keep the WAF/CDN rules current and ensure origin IPs are not directly reachable.",
                                impact="Protective filtering or rate limiting may affect active validation results.",
                            ))
        return SkillResult(
            skill=self.spec.name,
            status="ok",
            data={"detected": detected},
            findings=findings,
            message=f"Detected {len(detected)} WAF/CDN layer(s)",
        )
