"""Skill: Technology Fingerprinting (CMS/framework detection + version candidates)."""

from __future__ import annotations

import re
from typing import Any

from ..models import Finding, SkillResult
from .base import Skill, SkillSpec

SIGNATURES = [
    ("WordPress", r"wp-content|wp-includes|wordpress", r"WordPress\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
    ("Drupal", r"drupal|sites/default/files|x-drupal", r"Drupal\s*([0-9]+\.[0-9]+)"),
    ("Joomla", r"joomla|media/jui", r"Joomla!?\s*([0-9]+\.[0-9]+)"),
    ("Laravel", r"laravel_session|laravel", r"Laravel\s*([0-9]+\.[0-9]+)"),
    ("Django", r"csrftoken|django", r"Django\s*([0-9]+\.[0-9]+)"),
    ("ASP.NET", r"__viewstate|asp.net|aspnet", r"ASP\.NET\s*([0-9]+\.[0-9]+)"),
    ("React", r"__react|react-dom", None),
    ("Angular", r"ng-version|angular", r"ng-version=[\"']([0-9]+\.[0-9]+)"),
    ("jQuery", r"jquery", r"jQuery[/\s]v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
    ("PHP", r"phpsessid|php/|x-powered-by:\s*php", r"PHP/([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
    ("nginx", r"nginx", r"nginx/([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
    ("Apache", r"apache", r"Apache/([0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
]

COOKIE_HINTS = {
    "phpsessid": "PHP",
    "jsessionid": "Java / JSP",
    "laravel_session": "Laravel",
    "csrftoken": "Django",
    "wordpress_logged_in": "WordPress",
    "asp.net_sessionid": "ASP.NET",
}


class TechFingerprintSkill(Skill):
    spec = SkillSpec(
        name="tech_fingerprint",
        title="Technology Fingerprinting",
        description="Identify CMS/frameworks from headers, cookies and HTML, feeding version candidates into CVE lookup.",
        category="analysis",
        parameters={
            "host": {"type": "string", "description": "Limit to one authorized host"},
        },
        network_access=False,
    )

    def run(self, ctx, args: dict[str, Any]) -> SkillResult:
        hosts = [args["host"]] if "host" in args else list(ctx.state.get("http", {}).keys())
        detected: dict[str, list[dict[str, Any]]] = {}
        findings: list[Finding] = []
        candidates: list[dict[str, str]] = list(ctx.state.get("version_candidates", []))

        for host in hosts:
            techs: dict[str, dict[str, Any]] = {}
            for obs in ctx.get_list("http", host):
                port = obs["port"]
                for resp in obs.get("responses", []):
                    if resp.get("path") != "/" or not resp.get("status"):
                        continue
                    blob = " ".join(f"{k}: {v}" for k, v in resp.get("headers", {}).items())
                    cookies = resp.get("headers", {}).get("set-cookie", "").lower()
                    body = ctx.state.get("http_bodies", {}).get(f"{host}:{port}/", "")[:32768]
                    haystack = f"{blob}\n{body}".lower()
                    for name, detect_re, version_re in SIGNATURES:
                        if not re.search(detect_re, haystack, re.I):
                            continue
                        version = ""
                        if version_re:
                            match = re.search(version_re, haystack, re.I)
                            if match:
                                version = match.group(1)
                        entry = techs.setdefault(name, {"name": name, "versions": [], "ports": []})
                        if version and version not in entry["versions"]:
                            entry["versions"].append(version)
                            candidates.append({
                                "host": host, "port": str(port),
                                "product": name, "version": version,
                                "banner": f"{name} {version} (fingerprinted from HTTP response)",
                            })
                        if port not in entry["ports"]:
                            entry["ports"].append(port)
                    for cookie, name in COOKIE_HINTS.items():
                        if cookie in cookies and name not in techs:
                            techs[name] = {"name": name, "versions": [], "ports": [port]}
            detected[host] = list(techs.values())
            for tech in techs.values():
                findings.append(Finding(
                    id=f"tech-{host}-{tech['name'].replace(' ', '_').replace('.', '_')}",
                    skill=self.spec.name,
                    target=host,
                    title=f"Technology identified: {tech['name']}"
                          + (f" {', '.join(tech['versions'])}" if tech["versions"] else ""),
                    severity="info",
                    category="technology",
                    confidence="medium",
                    evidence=f"Observed on port(s) {', '.join(str(p) for p in tech['ports'])}",
                    remediation="Track installed versions and apply security patches promptly.",
                ))
        ctx.state["technologies"] = detected
        ctx.state["version_candidates"] = candidates
        return SkillResult(
            skill=self.spec.name,
            status="ok",
            data={"technologies": detected},
            findings=findings,
            message=f"Fingerprinted {sum(len(v) for v in detected.values())} technology indicator(s)",
        )
