"""Skill: Subdomain Takeover Indicators (dangling CNAME + provider fingerprints)."""

from __future__ import annotations

from typing import Any

from ..models import Finding, SkillResult
from ..network import http_request
from ..scope import ScopeError
from .base import Skill, SkillSpec

PROVIDERS = [
    ("GitHub Pages", ".github.io", "There isn't a GitHub Pages site here"),
    ("Heroku", ".herokuapp.com", "No such app"),
    ("Fastly", ".fastly.net", "Fastly error: unknown domain"),
    ("Shopify", ".myshopify.com", "Sorry, this shop is currently unavailable"),
    ("Tumblr", ".tumblr.com", "Whatever you were looking for doesn't currently exist"),
    ("WordPress.com", ".wordpress.com", "Do you want to register"),
    ("AWS S3", ".s3.amazonaws.com", "NoSuchBucket"),
    ("Azure", ".azurewebsites.net", "404 Web Site not found"),
    ("Netlify", ".netlify.app", "Not Found - Request ID"),
    ("Pantheon", ".pantheonsite.io", "404 error unknown site"),
    ("Feedburner", "feedburner.com", "The requested URL was not found"),
]


class SubdomainTakeoverSkill(Skill):
    spec = SkillSpec(
        name="subdomain_takeover",
        title="Subdomain Takeover Indicators",
        description="Detect CNAME records pointing to third-party services with unclaimed-resource fingerprints.",
        category="analysis",
        parameters={
            "host": {"type": "string", "description": "Limit to one authorized host"},
            "verify_http": {"type": "boolean", "description": "Perform a read-only HTTP check for provider fingerprints"},
        },
    )

    def run(self, ctx, args: dict[str, Any]) -> SkillResult:
        hosts = [args["host"]] if "host" in args else list(ctx.state.get("dns_records", {}).keys())
        verify_http = bool(args.get("verify_http", True))
        findings: list[Finding] = []
        checked: list[dict[str, Any]] = []

        for host in hosts:
            records = ctx.get_list("dns_records", host)
            cnames = [str(r["value"]).rstrip(".") for r in records if r.get("type") == "CNAME"]
            for cname in cnames:
                for provider, suffix, fingerprint in PROVIDERS:
                    if not cname.lower().endswith(suffix.lower()):
                        continue
                    evidence = f"CNAME: {host} -> {cname} (provider: {provider})"
                    confirmed = False
                    if verify_http:
                        for port in (80, 443):
                            try:
                                ctx.scope.check_port(port)
                                target = ctx.scope.resolve(host, port)
                            except ScopeError:
                                continue
                            response = http_request(
                                ctx.scope, target, "/",
                                scheme="https" if port == 443 else "http",
                                timeout=ctx.config.scan.timeout,
                                max_bytes=8192, max_redirects=0,
                                proxy=ctx.config.proxy,
                            )
                            if response.status == 404 and fingerprint.lower() in response.body.lower():
                                confirmed = True
                                evidence += f"\nHTTP {response.status} on port {port} contains provider fingerprint: {fingerprint!r}"
                                break
                    checked.append({"subdomain": host, "cname": cname, "provider": provider, "fingerprint_matched": confirmed})
                    findings.append(Finding(
                        id=f"takeover-{host}-{provider.replace(' ', '_')}",
                        skill=self.spec.name,
                        target=host,
                        title=f"Potential {provider} subdomain takeover ({host})",
                        severity="high" if confirmed else "medium",
                        category="subdomain-takeover",
                        confirmed=confirmed,
                        confidence="high" if confirmed else "low",
                        evidence=evidence,
                        impact="An unclaimed third-party resource bound to this CNAME could be claimed to serve content on the authorized domain.",
                        remediation=f"Remove the dangling CNAME for {host} or provision/claim the {provider} resource.",
                        references=["https://github.com/EdOverflow/can-i-take-over-xyz"],
                    ))
        return SkillResult(
            skill=self.spec.name,
            status="ok",
            data={"checked": checked},
            findings=findings,
            message=f"Checked {len(checked)} third-party CNAME(s)",
        )
