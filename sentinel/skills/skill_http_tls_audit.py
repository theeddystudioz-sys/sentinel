"""Skill: Deep HTTP & TLS Audit (headers, cookies, CORS, TLS, sensitive paths)."""

from __future__ import annotations

import re
from typing import Any

from ..models import Finding, SkillResult
from ..network import HttpResponse, http_request
from ..scope import ResolvedTarget, ScopeError
from .base import Skill, SkillSpec

SECURITY_HEADERS = {
    "strict-transport-security": ("Missing HSTS (HTTP Strict Transport Security)", "low",
                                  "Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains' over HTTPS."),
    "content-security-policy": ("Missing Content-Security-Policy", "medium",
                                "Define a restrictive CSP to reduce XSS and data-injection impact."),
    "x-content-type-options": ("Missing X-Content-Type-Options: nosniff", "low",
                               "Send 'X-Content-Type-Options: nosniff' to prevent MIME sniffing."),
    "x-frame-options": ("Missing clickjacking protection", "low",
                        "Send 'X-Frame-Options: DENY' or a frame-ancestors CSP directive."),
    "referrer-policy": ("Missing Referrer-Policy", "info",
                        "Send 'Referrer-Policy: strict-origin-when-cross-origin'."),
}

SENSITIVE_PATHS = {
    "/.env": ("Environment/config file appears accessible", "high", "Remove exposed .env files and rotate any secrets contained in them."),
    "/.git/config": ("Git metadata appears accessible", "medium", "Block access to /.git/ and scrub repository metadata from web roots."),
    "/backup.sql": ("Database backup appears accessible", "high", "Remove backups from the web root and restrict access to backup storage."),
    "/phpinfo.php": ("PHP info page exposed", "medium", "Remove phpinfo.php from production web roots."),
    "/server-status": ("Apache server-status exposed", "medium", "Restrict /server-status to localhost or authenticated monitoring."),
    "/actuator/env": ("Spring Actuator environment endpoint exposed", "critical", "Restrict actuator endpoints via Spring Security and expose only health."),
    "/swagger.json": ("API specification exposed", "info", "Restrict API documentation to internal networks if not intended to be public."),
}

WEB_PORTS = (80, 443, 8080, 8443, 8000, 8888, 9443)
TLS_PORTS = (443, 8443, 9443)


def _check_cookies(response: HttpResponse) -> list[Finding]:
    out: list[Finding] = []
    for set_cookie in response.headers.get("set-cookie", "").split(","):
        name = set_cookie.split("=", 1)[0].strip()
        if not name:
            continue
        lower = set_cookie.lower()
        missing = [flag for flag in ("secure", "httponly", "samesite") if flag not in lower]
        if missing:
            out.append(Finding(
                id=f"cookie-flags-{response.target}-{response.path}-{name}",
                skill="http_tls_audit",
                target=response.target,
                title=f"Cookie '{name}' missing {', '.join(missing)} attribute(s)",
                severity="low",
                category="http-config",
                evidence=f"Set-Cookie: {set_cookie.strip()[:240]}",
                remediation="Set Secure, HttpOnly and SameSite=Lax/Strict on all session cookies.",
            ))
    return out


def _check_headers(response: HttpResponse) -> list[Finding]:
    out: list[Finding] = []
    headers = response.headers
    for key, (title, severity, remediation) in SECURITY_HEADERS.items():
        if key in headers:
            continue
        if key == "strict-transport-security" and response.scheme != "https":
            continue
        out.append(Finding(
            id=f"header-{key}-{response.target}-{response.port}",
            skill="http_tls_audit",
            target=response.target,
            title=title,
            severity=severity,
            category="http-config",
            evidence=f"GET {response.path} -> HTTP {response.status}; response lacks {key}",
            remediation=remediation,
        ))
    for key in ("server", "x-powered-by", "x-aspnet-version"):
        if key in headers:
            out.append(Finding(
                id=f"disclosure-{key}-{response.target}-{response.port}",
                skill="http_tls_audit",
                target=response.target,
                title=f"Technology disclosure via {key} header",
                severity="info",
                category="information-disclosure",
                evidence=f"{key}: {headers[key][:200]}",
                remediation=f"Remove or genericize the {key} response header where possible.",
            ))
    acao = headers.get("access-control-allow-origin", "")
    acac = headers.get("access-control-allow-credentials", "").lower()
    if acao == "*" and acac == "true":
        out.append(Finding(
            id=f"cors-wildcard-{response.target}-{response.port}",
            skill="http_tls_audit",
            target=response.target,
            title="Permissive CORS: wildcard origin with credentials",
            severity="high",
            category="http-config",
            evidence="Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true",
            remediation="Explicitly allow trusted origins instead of '*' when credentials are permitted.",
        ))
    return out


def _check_tls(response: HttpResponse) -> list[Finding]:
    tls = response.tls
    if not tls:
        return []
    out: list[Finding] = []
    port = response.port

    def add(key: str, title: str, severity: str, evidence: str, remediation: str) -> None:
        out.append(Finding(
            id=f"tls-{key}-{response.target}-{port}",
            skill="http_tls_audit",
            target=f"{response.target}:{port}",
            title=title,
            severity=severity,
            category="tls",
            evidence=evidence,
            remediation=remediation,
        ))

    version = tls.version or ""
    if version and version < "TLSv1.2":
        add("version", f"Obsolete TLS version in use ({version})", "high",
            f"Negotiated protocol: {version}, cipher: {tls.cipher}",
            "Disable SSLv3, TLS 1.0 and TLS 1.1; require TLS 1.2 or TLS 1.3.")
    if tls.verification.startswith("untrusted"):
        add("trust", "TLS certificate is not trusted", "medium",
            f"Verification: {tls.verification}; subject: {tls.subject}; issuer: {tls.issuer}",
            "Install a valid certificate from a trusted CA and include intermediate chains.")
    if tls.expired:
        add("expired", "TLS certificate has expired", "high",
            f"notAfter: {tls.not_after}", "Renew the TLS certificate immediately and enable auto-renewal.")
    elif tls.expires_in_days is not None and tls.expires_in_days <= 30:
        add("expiring", "TLS certificate expires soon", "low",
            f"notAfter: {tls.not_after} ({tls.expires_in_days} days remaining)",
            "Renew the certificate before expiry and automate renewal.")
    cipher_upper = (tls.cipher or "").upper()
    if any(weak in cipher_upper for weak in ("RC4", "3DES", "DES", "NULL", "EXPORT", "MD5")):
        add("cipher", "Weak TLS cipher suite negotiated", "high",
            f"Cipher: {tls.cipher}", "Disable weak ciphers; prefer AEAD suites (AES-GCM / ChaCha20-Poly1305).")
    return out


class HttpTlsAuditSkill(Skill):
    spec = SkillSpec(
        name="http_tls_audit",
        title="HTTP & TLS Audit",
        description="Inspect HTTP headers, cookies, CORS, TLS version/certificate, robots/security.txt and sensitive paths.",
        category="audit",
        parameters={
            "host": {"type": "string", "description": "Single authorized host (defaults to all configured targets)"},
            "ports": {"type": "array", "description": "Web ports to audit (defaults to discovered/open web ports)"},
            "paths": {"type": "array", "description": "Additional URL paths to request"},
            "check_paths": {"type": "boolean", "description": "Probe configured sensitive-path list"},
        },
    )

    def run(self, ctx, args: dict[str, Any]) -> SkillResult:
        hosts = [args["host"]] if "host" in args else list(ctx.config.targets)
        check_paths = bool(args.get("check_paths", True))
        extra_paths = [str(p) for p in args.get("paths", [])]
        observations: dict[str, list[dict[str, Any]]] = {}
        findings: list[Finding] = []
        contacts: list[str] = []

        for raw_host in hosts:
            host = ctx.scope.check_hostname(raw_host)
            open_ports = [p["port"] for p in ctx.get_list("ports", host)]
            if "ports" in args:
                ports = [ctx.scope.check_port(int(p)) for p in args["ports"]]
            else:
                ranges = ctx.scope.config.port_ranges()
                def allowed(port: int) -> bool:
                    return any(lo <= port <= hi for lo, hi in ranges)
                ports = (
                    [p for p in open_ports if p in WEB_PORTS]
                    or [p for p in (80, 443) if allowed(p)]
                    or list(open_ports)
                )
            host_obs: list[dict[str, Any]] = []
            seen_finding_ids: set[str] = set()

            for port in ports:
                ctx.scope.check_port(port)
                try:
                    target = ctx.scope.resolve(host, port)
                except ScopeError as exc:
                    ctx.errors.append(f"http_tls_audit {host}:{port}: {exc}")
                    continue
                scheme = "https" if port in TLS_PORTS else "http"
                paths = list(dict.fromkeys(ctx.config.scan.http_paths + extra_paths if check_paths else ["/"] + extra_paths))
                port_responses: list[dict[str, Any]] = []
                for path in paths:
                    response = http_request(
                        ctx.scope, target, path, scheme=scheme,
                        timeout=ctx.config.scan.timeout,
                        max_bytes=ctx.config.scan.max_bytes,
                        max_redirects=ctx.config.scan.max_redirects,
                        proxy=ctx.config.proxy,
                    )
                    if response.error.startswith("Redirect blocked by scope"):
                        ctx.audit.record("redirect_blocked", target=target.label, path=path, reason=response.error)
                    if response.error and response.status == 0:
                        continue
                    entry = {
                        "port": port, "scheme": response.scheme, "path": path,
                        "status": response.status, "reason": response.reason,
                        "headers": response.headers,
                        "body_snippet": response.body[:400],
                        "tls": response.tls.to_dict() if response.tls else None,
                        "final_url": response.final_url,
                    }
                    port_responses.append(entry)
                    if response.body:
                        ctx.state.setdefault("http_bodies", {})[f"{host}:{port}{path}"] = response.body[:65536]
                    if path == "/" and response.status:
                        for finding in _check_headers(response) + _check_cookies(response) + _check_tls(response):
                            if finding.id not in seen_finding_ids:
                                seen_finding_ids.add(finding.id)
                                findings.append(finding)
                    if response.status == 200 and path in SENSITIVE_PATHS:
                        title, severity, remediation = SENSITIVE_PATHS[path]
                        findings.append(Finding(
                            id=f"path-{host}-{port}-{path.replace('/', '_')}",
                            skill=self.spec.name,
                            target=f"{host}:{port}{path}",
                            title=title,
                            severity=severity,
                            category="exposed-path",
                            evidence=f"GET {response.final_url} -> HTTP 200. Body starts: {response.body[:200]!r}",
                            remediation=remediation,
                            impact="Unauthenticated access to sensitive configuration or diagnostic data may expose secrets.",
                            confidence="medium",
                        ))
                    if path in ("/.well-known/security.txt", "/security.txt") and response.status == 200:
                        for email in re.findall(r"[\w.+-]+@[\w.-]+\.\w+", response.body):
                            if email not in contacts:
                                contacts.append(email)
                    if path == "/robots.txt" and response.status == 200:
                        disallows = re.findall(r"^Disallow:\s*(\S+)", response.body, re.I | re.M)
                        if disallows:
                            entry["robots_disallow"] = disallows[:30]
                host_obs.append({"port": port, "scheme": scheme, "responses": port_responses})
            observations[host] = host_obs
            ctx.set_list("http", host, host_obs)
        ctx.state["disclosure_contacts"] = contacts
        return SkillResult(
            skill=self.spec.name,
            status="ok",
            data={"hosts": observations, "disclosure_contacts": contacts},
            findings=findings,
        )
