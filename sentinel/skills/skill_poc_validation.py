"""Skill: Gated, non-destructive Impact / PoC Validation for contracted engagements.

Only runs when BOTH skills.allow_poc_validation and a written engagement
reference are configured. Uses a tiny curated list of vendor default credential
pairs and read-only confirmation checks; never brute-forces, modifies data,
executes payloads, or establishes persistence.
"""

from __future__ import annotations

import base64
import http.client
import re
from typing import Any

from ..models import Finding, SkillResult
from ..network import HttpResponse, http_request, scope_connect
from ..scope import ResolvedTarget
from .base import Skill, SkillSpec

# Vendor-documented default credentials only — not a brute-force wordlist.
DEFAULT_CREDENTIALS = [
    ("admin", "admin"),
    ("admin", "password"),
    ("root", "root"),
]

SECRET_REDACTION = re.compile(
    r"(?i)((?:password|passwd|secret|token|api[_-]?key|db[_-]?pass)\s*[=:]\s*)([^\s'\"&;]+)"
)


def _redact(text: str) -> str:
    return SECRET_REDACTION.sub(r"\1<redacted>", text)


def _http_basic_attempt(ctx, target: ResolvedTarget, path: str, user: str, password: str) -> bool:
    encoded = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    sock = None
    try:
        sock = scope_connect(ctx.scope, target, ctx.config.scan.timeout, ctx.config.proxy)
        sock.settimeout(ctx.config.scan.timeout)
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {target.host}:{target.port}\r\n"
            f"Authorization: Basic {encoded}\r\n"
            "User-Agent: Sentinel/0.1 (authorized-impact-validation)\r\n"
            "Connection: close\r\n\r\n"
        ).encode("latin-1")
        sock.sendall(request)
        response = http.client.HTTPResponse(sock)
        response.begin()
        status = response.status
        response.close()
        return 200 <= status < 300
    except OSError:
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _ftp_attempt(ctx, target: ResolvedTarget, user: str, password: str) -> bool:
    try:
        sock = scope_connect(ctx.scope, target, ctx.config.scan.timeout, ctx.config.proxy)
        sock.settimeout(ctx.config.scan.timeout)
        sock.recv(512)
        sock.sendall(f"USER {user}\r\n".encode("latin-1"))
        sock.recv(512)
        sock.sendall(f"PASS {password}\r\n".encode("latin-1"))
        reply = sock.recv(512).decode("latin-1", errors="replace")
        sock.sendall(b"QUIT\r\n")
        sock.close()
        return reply.startswith("230")
    except OSError:
        return False


def _redis_attempt(ctx, target: ResolvedTarget, password: str) -> bool:
    try:
        sock = scope_connect(ctx.scope, target, ctx.config.scan.timeout, ctx.config.proxy)
        sock.settimeout(ctx.config.scan.timeout)
        sock.sendall(f"AUTH {password}\r\n".encode("latin-1"))
        reply = sock.recv(512).decode("latin-1", errors="replace")
        if not reply.startswith("+OK"):
            sock.close()
            return False
        sock.sendall(b"PING\r\n")
        pong = sock.recv(512).decode("latin-1", errors="replace")
        sock.sendall(b"QUIT\r\n")
        sock.close()
        return "+PONG" in pong
    except OSError:
        return False


class PocValidationSkill(Skill):
    spec = SkillSpec(
        name="poc_validation",
        title="Authorized Impact / PoC Validation",
        description="Confirm default-credential exposure and accessible sensitive paths with read-only, non-destructive checks.",
        category="validation",
        parameters={
            "host": {"type": "string", "description": "Limit validation to one authorized host"},
            "confirm_exposed_paths": {"type": "boolean", "description": "Re-read flagged sensitive paths to confirm exposure"},
        },
    )

    def run(self, ctx, args: dict[str, Any]) -> SkillResult:
        if not ctx.config.skills.allow_poc_validation:
            return SkillResult(skill=self.spec.name, status="skipped",
                               message="PoC validation is disabled. Set skills.allow_poc_validation=true.")
        if not ctx.config.engagement.is_confirmed:
            return SkillResult(skill=self.spec.name, status="skipped",
                               message="PoC validation requires engagement.written_authorization=true and engagement.reference.")
        hosts = [args["host"]] if "host" in args else list(ctx.state.get("ports", {}).keys())
        attempts = DEFAULT_CREDENTIALS[:ctx.config.skills.max_poc_attempts_per_service]
        findings: list[Finding] = []
        validations: list[dict[str, Any]] = []

        for host in hosts:
            ctx.scope.check_hostname(host)
            ports = ctx.get_list("ports", host)
            http_obs = ctx.get_list("http", host)

            # 1) HTTP Basic auth default-credential confirmation
            for obs in http_obs:
                for resp in obs.get("responses", []):
                    if resp.get("path") != "/" or resp.get("status") != 401:
                        continue
                    challenge = resp.get("headers", {}).get("www-authenticate", "")
                    if "basic" not in challenge.lower():
                        continue
                    target = ctx.scope.resolve(host, obs["port"])
                    for user, password in attempts:
                        ctx.audit.record("poc_attempt", kind="http_basic", target=target.label, username=user)
                        if _http_basic_attempt(ctx, target, "/", user, password):
                            findings.append(Finding(
                                id=f"poc-default-creds-http-{host}-{obs['port']}",
                                skill=self.spec.name,
                                target=f"{host}:{obs['port']}",
                                title="Default HTTP Basic credentials accepted on protected web endpoint",
                                severity="critical",
                                category="confirmed-weak-credentials",
                                confirmed=True,
                                evidence=f"HTTP Basic authentication to {host}:{obs['port']}/ succeeded with a vendor-default credential pair ({user}:<redacted>).",
                                impact="An unauthenticated remote party can access the protected interface with administrative or privileged rights.",
                                reproduction_steps=[
                                    f"Send GET http://{host}:{obs['port']}/ with HTTP Basic Authorization using a vendor default credential pair.",
                                    "Confirm the server responds with HTTP 200 instead of 401.",
                                ],
                                remediation="Change default credentials immediately, enforce strong unique passwords/MFA, and restrict access to the management interface.",
                                confidence="high",
                            ))
                            validations.append({"host": host, "port": obs["port"], "kind": "http_basic", "confirmed": True})
                            break

            # 2) FTP / Redis default-credential confirmation
            for info in ports:
                port = info["port"]
                target = ctx.scope.resolve(host, port)
                if port == 21:
                    for user, password in attempts:
                        ctx.audit.record("poc_attempt", kind="ftp", target=target.label, username=user)
                        if _ftp_attempt(ctx, target, user, password):
                            findings.append(Finding(
                                id=f"poc-default-creds-ftp-{host}-{port}",
                                skill=self.spec.name,
                                target=f"{host}:{port}",
                                title="Default FTP credentials accepted",
                                severity="high",
                                category="confirmed-weak-credentials",
                                confirmed=True,
                                evidence=f"FTP login to {host}:{port} succeeded with a vendor-default credential pair ({user}:<redacted>). No files were accessed.",
                                impact="Remote login may allow read/write access to hosted files depending on the account's permissions.",
                                reproduction_steps=[f"Connect to {host}:{port} via FTP and authenticate with a vendor default credential pair."],
                                remediation="Disable FTP or replace with SFTP, rotate credentials, and restrict source IPs.",
                                confidence="high",
                            ))
                            validations.append({"host": host, "port": port, "kind": "ftp", "confirmed": True})
                            break
                elif port == 6379:
                    for _, password in attempts:
                        ctx.audit.record("poc_attempt", kind="redis_auth", target=target.label)
                        if _redis_attempt(ctx, target, password):
                            findings.append(Finding(
                                id=f"poc-weak-redis-auth-{host}-{port}",
                                skill=self.spec.name,
                                target=f"{host}:{port}",
                                title="Redis accepts a default/guessable AUTH password",
                                severity="critical",
                                category="confirmed-weak-credentials",
                                confirmed=True,
                                evidence=f"Redis AUTH on {host}:{port} succeeded with a vendor-default password; PING returned +PONG. No data commands were executed.",
                                impact="An attacker can read or modify cached data and potentially escalate to host compromise.",
                                reproduction_steps=[f"Connect to {host}:{port}, send AUTH with a default password, then PING."],
                                remediation="Set a long random requirepass, bind to localhost/private interfaces, enable firewall rules and ACLs.",
                                confidence="high",
                            ))
                            validations.append({"host": host, "port": port, "kind": "redis_auth", "confirmed": True})
                            break

            # 3) Read-only confirmation of previously flagged exposed paths (redacted)
            if args.get("confirm_exposed_paths", True):
                for finding in list(ctx.findings):
                    if finding.category != "exposed-path" or not finding.target.startswith(host):
                        continue
                    target_str = finding.target  # host:port/path
                    match = re.match(r"^(.+?):(\d+)(/.*)$", target_str)
                    if not match:
                        continue
                    _, port_str, path = match.groups()
                    port = int(port_str)
                    ctx.scope.check_port(port)
                    response: HttpResponse = http_request(
                        ctx.scope, ctx.scope.resolve(host, port), path,
                        scheme="https" if port in (443, 8443, 9443) else "http",
                        timeout=ctx.config.scan.timeout, max_bytes=4096, max_redirects=0,
                        proxy=ctx.config.proxy,
                    )
                    if response.status == 200 and response.body.strip():
                        snippet = _redact(response.body[:240]).replace("\n", " ")
                        ctx.update_finding(
                            finding.id,
                            confirmed=True,
                            evidence=f"{finding.evidence}\nConfirmed read-only snippet (secrets redacted): {snippet!r}",
                            impact="Sensitive configuration or diagnostic content is readable without authentication.",
                            reproduction_steps=[f"Send GET {response.final_url} without authentication and observe HTTP 200 with a response body."],
                        )
                        validations.append({"host": host, "path": path, "kind": "exposed_path", "confirmed": True})

        return SkillResult(
            skill=self.spec.name,
            status="ok",
            data={"engagement_reference": ctx.config.engagement.reference, "validations": validations},
            findings=findings,
            message=f"Performed {len(validations)} non-destructive confirmation(s)",
        )
