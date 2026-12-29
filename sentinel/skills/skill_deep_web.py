"""Skill: JS / Source-Map & Deep Web Checks (CSP, CORS, TRACE, listings, backups)."""

from __future__ import annotations

import http.client
import re
from typing import Any
from urllib.parse import urljoin, urlsplit

from ..models import Finding, SkillResult
from ..network import http_request, scope_connect
from ..scope import ResolvedTarget, ScopeError
from .base import Skill, SkillSpec

SCRIPT_RE = re.compile(r"<script[^>]+src=['\"]([^'\"]+)['\"]", re.I)
SOURCEMAP_RE = re.compile(r"sourceMappingURL=([^\s]+)")
API_PATH_RE = re.compile(r"['\"](/api/[A-Za-z0-9_./-]{2,80}|/v[1-9]/[A-Za-z0-9_./-]{2,80})['\"]")
LISTING_MARKERS = ("index of /", "directory listing", "<title>index of")
BACKUP_PATHS = [
    "/backup.zip", "/backup.sql.gz", "/db.sql.gz", "/config.bak",
    "/.env.bak", "/web.config.bak", "/site.tar.gz", "/config.old",
]


def _raw_method(
    scope,
    target: ResolvedTarget,
    method: str,
    path: str,
    extra_headers: dict[str, str] | None = None,
    *,
    timeout: float = 2.0,
    proxy=None,
) -> tuple[int, dict[str, str], str]:
    sock = None
    try:
        sock = scope_connect(scope, target, timeout, proxy)
        sock.settimeout(timeout)
        host_literal = f"[{target.host}]" if ":" in target.host else target.host
        headers = [
            f"{method} {path} HTTP/1.1",
            f"Host: {host_literal}:{target.port}",
            "User-Agent: Sentinel/0.1 (authorized-assessment)",
            "Connection: close",
        ]
        for key, value in (extra_headers or {}).items():
            headers.append(f"{key}: {value}")
        sock.sendall(("\r\n".join(headers) + "\r\n\r\n").encode("latin-1"))
        resp = http.client.HTTPResponse(sock)
        resp.begin()
        status = resp.status
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        body = resp.read(4096).decode("utf-8", errors="replace")
        resp.close()
        return status, resp_headers, body
    except (OSError, ScopeError, http.client.HTTPException):
        return 0, {}, ""
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _csp_findings(csp: str, host: str, port: int) -> list[Finding]:
    out: list[Finding] = []
    directives = {}
    for part in csp.split(";"):
        tokens = part.strip().split()
        if tokens:
            directives[tokens[0].lower()] = tokens[1:]
    checks = [
        ("unsafe-inline", "'unsafe-inline'" in csp, "medium",
         "CSP allows inline scripts/styles ('unsafe-inline'), weakening XSS protection.",
         "Use nonces or hashes instead of 'unsafe-inline'."),
        ("unsafe-eval", "'unsafe-eval'" in csp, "medium",
         "CSP allows dynamic code evaluation ('unsafe-eval').",
         "Remove 'unsafe-eval' and avoid eval/new Function in application code."),
        ("wildcard-script", "*" in directives.get("script-src", []), "high",
         "CSP script-src allows any origin ('*').",
         "Restrict script-src to trusted origins/self with nonces."),
        ("frame-ancestors", "frame-ancestors" not in directives, "low",
         "CSP lacks a frame-ancestors directive (clickjacking protection).",
         "Add 'frame-ancestors none' or an explicit allowlist."),
        ("object-src", "object-src" not in directives, "low",
         "CSP lacks an object-src directive.",
         "Add 'object-src none' to block plugin-based content."),
    ]
    for key, triggered, severity, impact, remediation in checks:
        if triggered:
            out.append(Finding(
                id=f"deep-web-csp-{key}-{host}-{port}",
                skill="deep_web",
                target=f"{host}:{port}",
                title=f"CSP weakness: {key.replace('-', ' ')}",
                severity=severity,
                category="http-config",
                confidence="high",
                evidence=f"Content-Security-Policy: {csp[:300]}",
                impact=impact,
                remediation=remediation,
            ))
    return out


class DeepWebSkill(Skill):
    spec = SkillSpec(
        name="deep_web",
        title="JS / Source-Map & Deep Web Checks",
        description="Analyze scripts, source maps, CSP, CORS reflection, TRACE/OPTIONS, directory listings and backup paths.",
        category="audit",
        parameters={
            "host": {"type": "string", "description": "Limit to one authorized host"},
            "max_scripts": {"type": "integer", "description": "Maximum same-origin scripts to fetch"},
            "check_backups": {"type": "boolean", "description": "Probe common backup file paths"},
        },
    )

    def run(self, ctx, args: dict[str, Any]) -> SkillResult:
        hosts = [args["host"]] if "host" in args else list(ctx.state.get("http", {}).keys())
        max_scripts = int(args.get("max_scripts", 8))
        check_backups = bool(args.get("check_backups", True))
        findings: list[Finding] = []
        observations: dict[str, Any] = {}

        for host in hosts:
            host_data: dict[str, Any] = {"scripts": [], "maps": [], "api_paths": [], "methods": {}}
            for obs in ctx.get_list("http", host):
                port = obs["port"]
                root_resp = next((r for r in obs.get("responses", []) if r.get("path") == "/" and r.get("status")), None)
                if not root_resp:
                    continue
                scheme = "https" if port in (443, 8443, 9443) else "http"
                headers = root_resp.get("headers", {})
                body = ctx.state.get("http_bodies", {}).get(f"{host}:{port}/", "")
                try:
                    target = ctx.scope.resolve(host, port)
                except ScopeError:
                    continue

                # CSP analysis
                csp = headers.get("content-security-policy", "")
                if csp:
                    findings.extend(_csp_findings(csp, host, port))

                # Directory listing indicator
                if any(marker in body.lower() for marker in LISTING_MARKERS):
                    findings.append(Finding(
                        id=f"deep-web-listing-{host}-{port}",
                        skill=self.spec.name,
                        target=f"{host}:{port}/",
                        title="Directory listing appears enabled",
                        severity="medium",
                        category="exposed-path",
                        confidence="medium",
                        evidence=f"Root response body contains a directory listing marker.",
                        impact="Directory listings can reveal filenames, backups and configuration files.",
                        remediation="Disable directory indexing on the web server.",
                    ))

                # OPTIONS / TRACE methods (safe, read-only)
                status_opt, headers_opt, _ = _raw_method(ctx.scope, target, "OPTIONS", "/", timeout=ctx.config.scan.timeout, proxy=ctx.config.proxy)
                if status_opt:
                    allow = headers_opt.get("allow", "")
                    host_data["methods"][str(port)] = allow
                    dangerous = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT") if m in allow.upper().split(",")]
                    if dangerous:
                        findings.append(Finding(
                            id=f"deep-web-methods-{host}-{port}",
                            skill=self.spec.name,
                            target=f"{host}:{port}",
                            title=f"Permissive HTTP methods advertised: {', '.join(dangerous)}",
                            severity="medium" if "PUT" in dangerous or "TRACE" in dangerous else "low",
                            category="http-config",
                            confidence="high",
                            evidence=f"OPTIONS / -> {status_opt}; Allow: {allow}",
                            impact="Unsafe methods may enable file modification or request/header reflection if authorization is weak.",
                            remediation="Disable unused HTTP methods at the web server or reverse proxy.",
                        ))
                status_trace, _, trace_body = _raw_method(ctx.scope, target, "TRACE", "/", timeout=ctx.config.scan.timeout, proxy=ctx.config.proxy)
                if status_trace == 200 and "TRACE /" in trace_body:
                    findings.append(Finding(
                        id=f"deep-web-trace-{host}-{port}",
                        skill=self.spec.name,
                        target=f"{host}:{port}",
                        title="HTTP TRACE method is enabled and echoes requests",
                        severity="medium",
                        category="http-config",
                        confidence="high",
                        evidence=f"TRACE / -> 200; response echoed the TRACE request line.",
                        impact="TRACE reflection can assist cross-site tracing and expose internal headers.",
                        remediation="Disable TRACE on all web servers and reverse proxies.",
                    ))

                # Same-scope Origin reflection check
                _, cors_headers, _ = _raw_method(
                    ctx.scope, target, "GET", "/",
                    extra_headers={"Origin": f"{scheme}://{host}"},
                    timeout=ctx.config.scan.timeout, proxy=ctx.config.proxy,
                )
                acao = cors_headers.get("access-control-allow-origin", "")
                if acao and acao != "*":
                    findings.append(Finding(
                        id=f"deep-web-cors-reflect-{host}-{port}",
                        skill=self.spec.name,
                        target=f"{host}:{port}",
                        title="Origin-reflecting CORS policy",
                        severity="low",
                        category="http-config",
                        confidence="medium",
                        evidence=f"With Origin: {scheme}://{host}, server replied Access-Control-Allow-Origin: {acao[:160]}",
                        impact="Dynamic origin reflection may allow unintended origins if validation is incomplete.",
                        remediation="Validate Origin against an explicit allowlist rather than reflecting arbitrary values.",
                    ))

                # Script extraction + same-origin fetch
                scripts = SCRIPT_RE.findall(body)[:max_scripts]
                for src in scripts:
                    url = urljoin(f"{scheme}://{host}:{port}/", src)
                    parts = urlsplit(url)
                    if parts.hostname != host or parts.scheme not in ("http", "https"):
                        continue
                    script_port = parts.port or port
                    try:
                        script_target = ctx.scope.resolve(parts.hostname, script_port)
                    except ScopeError:
                        continue
                    response = http_request(
                        ctx.scope, script_target, parts.path or "/", scheme=parts.scheme,
                        timeout=ctx.config.scan.timeout, max_bytes=131072, max_redirects=0,
                        proxy=ctx.config.proxy,
                    )
                    if response.status != 200:
                        continue
                    host_data["scripts"].append(parts.path)
                    for api in set(API_PATH_RE.findall(response.body)):
                        if api not in host_data["api_paths"]:
                            host_data["api_paths"].append(api)
                    for mapping in SOURCEMAP_RE.findall(response.body)[:2]:
                        map_url = urljoin(url, mapping)
                        map_parts = urlsplit(map_url)
                        if map_parts.hostname != host:
                            continue
                        try:
                            map_target = ctx.scope.resolve(map_parts.hostname, map_parts.port or port)
                        except ScopeError:
                            continue
                        map_response = http_request(
                            ctx.scope, map_target, map_parts.path, scheme=map_parts.scheme,
                            timeout=ctx.config.scan.timeout, max_bytes=16384, max_redirects=0,
                            proxy=ctx.config.proxy,
                        )
                        if map_response.status == 200:
                            host_data["maps"].append(map_parts.path)
                            findings.append(Finding(
                                id=f"deep-web-sourcemap-{host}-{port}-{hash(map_parts.path) & 0xFFFFFFFF:x}",
                                skill=self.spec.name,
                                target=f"{host}:{port}{map_parts.path}",
                                title="JavaScript source map publicly accessible",
                                severity="info",
                                category="information-disclosure",
                                confidence="high",
                                evidence=f"GET {map_response.final_url} -> 200",
                                impact="Source maps can reveal original source code, internal paths and comments.",
                                remediation="Do not publish .js.map files in production web roots.",
                            ))
                    ctx.state.setdefault("http_bodies", {})[f"{host}:{script_port}{parts.path}"] = response.body[:65536]

                # Backup file indicators
                if check_backups:
                    for path in BACKUP_PATHS:
                        response = http_request(
                            ctx.scope, target, path, scheme=scheme,
                            timeout=min(ctx.config.scan.timeout, 1.5),
                            max_bytes=2048, max_redirects=0, proxy=ctx.config.proxy,
                        )
                        if response.status == 200 and response.body.strip():
                            findings.append(Finding(
                                id=f"deep-web-backup-{host}-{port}-{path.replace('/', '_').replace('.', '_')}",
                                skill=self.spec.name,
                                target=f"{host}:{port}{path}",
                                title=f"Potential backup/config file exposed: {path}",
                                severity="high",
                                category="exposed-path",
                                confidence="medium",
                                evidence=f"GET {response.final_url} -> 200 ({len(response.body)} bytes)",
                                impact="Backup archives may contain credentials, source code or database dumps.",
                                remediation="Remove backup files from the web root and rotate any secrets they contained.",
                            ))
            observations[host] = host_data
        return SkillResult(
            skill=self.spec.name,
            status="ok",
            data={"observations": observations},
            findings=findings,
            message=f"Deep web checks complete; {len(findings)} finding(s)",
        )
