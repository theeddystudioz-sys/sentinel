"""Skill: Authentication & Session Hygiene Audit (passive, no login attempts)."""

from __future__ import annotations

import base64
import json
import re
import time
from typing import Any

from ..models import Finding, SkillResult
from ..network import http_request
from .base import Skill, SkillSpec
from .web_helpers import web_targets

SESSION_COOKIE_RE = re.compile(r"(?i)(?:^|[;,\s])([A-Za-z0-9_.-]+)=")
SESSION_NAME_RE = re.compile(r"(?i)(session|sess|auth|token|jwt|sid|phpsessid|jsessionid|asp\.net_sessionid|_xsrf)")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
CSRF_RE = re.compile(r"(?i)csrf|_token|__requestverificationtoken|authenticity_token")
PASSWORD_FIELD_RE = re.compile(r"(?i)<input[^>]+type=['\"]password['\"]")


def _b64_json(part: str) -> dict[str, Any]:
    try:
        part += "=" * (-len(part) % 4)
        parsed = json.loads(base64.urlsafe_b64decode(part))
        return parsed if isinstance(parsed, dict) else {}
    except (ValueError, OSError):
        return {}


def _cookies_from_header(header: str) -> list[tuple[str, str]]:
    """Split combined Set-Cookie values into (name, attributes) pairs."""
    out: list[tuple[str, str]] = []
    for chunk in re.split(r",\s*(?=[A-Za-z0-9_.-]+=)", header or ""):
        if "=" not in chunk:
            continue
        name, attrs = chunk.split("=", 1)
        name = name.strip()
        if name.lower() in ("expires", "max-age", "path", "domain", "samesite", "secure", "httponly"):
            continue
        out.append((name, attrs))
    return out


class AuthSessionAuditSkill(Skill):
    spec = SkillSpec(
        name="auth_session_audit",
        title="Authentication & Session Hygiene Audit",
        description="Passively inspect login forms, session cookie flags, JWT claims and client-side token storage patterns.",
        category="audit",
        parameters={
            "host": {"type": "string", "description": "Single authorized host"},
            "ports": {"type": "array", "description": "Web ports to inspect"},
        },
    )

    def run(self, ctx, args: dict[str, Any]) -> SkillResult:
        findings: list[Finding] = []
        observations: dict[str, Any] = {}
        seen_ids: set[str] = set()

        def add(finding: Finding) -> None:
            if finding.id not in seen_ids:
                seen_ids.add(finding.id)
                findings.append(finding)

        for host, port, scheme, target in web_targets(ctx, args):
            base = f"{host}:{port}"
            resp = http_request(
                ctx.scope, target, "/", scheme=scheme,
                timeout=ctx.config.scan.timeout,
                max_bytes=ctx.config.scan.max_bytes,
                max_redirects=ctx.config.scan.max_redirects,
                proxy=ctx.config.proxy,
            )
            if resp.status == 0:
                continue
            body = resp.body or ""
            headers = resp.headers
            obs: dict[str, Any] = {"status": resp.status, "cookies": [], "login_form": False, "jwt": None}

            # Login form & CSRF indicator
            form_match = PASSWORD_FIELD_RE.search(body)
            if form_match:
                obs["login_form"] = True
                has_csrf = bool(CSRF_RE.search(body))
                add(Finding(
                    id=f"auth-form-{host}-{port}",
                    skill=self.spec.name,
                    target=base,
                    title="Login form detected on site",
                    severity="info",
                    category="auth-hygiene",
                    evidence=f"Password input found in {resp.final_url}; CSRF token indicator: {'present' if has_csrf else 'not observed'}.",
                    impact="Authentication endpoints should enforce MFA, rate limiting, CSRF protection and secure session handling.",
                    remediation="Verify MFA, CSRF tokens, brute-force protections and secure password storage on the login flow.",
                    confidence="medium",
                ))
                if not has_csrf:
                    add(Finding(
                        id=f"auth-csrf-{host}-{port}",
                        skill=self.spec.name,
                        target=base,
                        title="No CSRF token indicator in page with login form",
                        severity="low",
                        category="auth-hygiene",
                        evidence=f"Password field found in {resp.final_url} without common CSRF field names.",
                        impact="State-changing forms without CSRF protection can be abused via cross-site requests.",
                        remediation="Include a per-session CSRF token on all state-changing forms or use strict SameSite cookies plus Origin checks.",
                        confidence="low",
                    ))
                if scheme == "http" and port in (80, 8000, 8080, 8888):
                    add(Finding(
                        id=f"auth-login-http-{host}-{port}",
                        skill=self.spec.name,
                        target=base,
                        title="Login form served over cleartext HTTP",
                        severity="high",
                        category="auth-hygiene",
                        evidence=f"Password input observed in HTTP response from {resp.final_url}.",
                        impact="Credentials can be intercepted in transit on untrusted networks.",
                        remediation="Serve authentication over HTTPS with HSTS and redirect HTTP to HTTPS.",
                        confidence="medium",
                    ))
                if not any(h in headers for h in ("ratelimit-limit", "retry-after", "x-ratelimit-limit")):
                    add(Finding(
                        id=f"auth-ratelimit-{host}-{port}",
                        skill=self.spec.name,
                        target=base,
                        title="No rate-limit header observed on login page",
                        severity="info",
                        category="auth-hygiene",
                        evidence="No RateLimit-Limit / Retry-After / X-RateLimit-Limit header on the response containing a login form.",
                        impact="Without throttling, authentication endpoints may permit credential stuffing or brute-force attempts.",
                        remediation="Apply per-IP and per-account rate limiting with lockouts and monitoring on login/password-reset endpoints.",
                        confidence="low",
                    ))
                if re.search(r"(?i)(?:reset[_-]?token|password[_-]?reset|/reset-password\?token=)", body):
                    add(Finding(
                        id=f"auth-reset-{host}-{port}",
                        skill=self.spec.name,
                        target=base,
                        title="Password-reset token handling indicators observed",
                        severity="low",
                        category="auth-hygiene",
                        evidence=f"Password-reset token references observed in {resp.final_url}.",
                        impact="Reset tokens that do not expire or are not single-use allow account takeover.",
                        remediation="Use short-lived, single-use, cryptographically random reset tokens and invalidate existing sessions on reset.",
                        confidence="low",
                    ))

            # Cookie flag matrix
            set_cookie = headers.get("set-cookie", "")
            for name, attrs in _cookies_from_header(set_cookie):
                lower_attrs = attrs.lower()
                flags = {
                    "secure": "secure" in lower_attrs,
                    "httponly": "httponly" in lower_attrs,
                    "samesite": bool(re.search(r"samesite\s*=", lower_attrs)),
                }
                obs["cookies"].append({"name": name, **flags})
                is_session = bool(SESSION_NAME_RE.search(name))
                missing = [flag for flag, present in flags.items() if not present]
                if not missing or not is_session:
                    continue
                severity = "medium" if (not flags["httponly"] or not flags["secure"]) else "low"
                add(Finding(
                    id=f"auth-cookie-{host}-{port}-{name.lower()}",
                    skill=self.spec.name,
                    target=base,
                    title=f"Session cookie '{name}' missing security attributes",
                    severity=severity,
                    category="auth-hygiene",
                    evidence=f"Set-Cookie for '{name}' missing: {', '.join(missing)}.",
                    impact="Missing cookie flags increase exposure to token theft via script, insecure transport or cross-site requests.",
                    remediation="Set Secure, HttpOnly and SameSite=Lax/Strict (or None only when strictly required with Secure) on all session cookies.",
                    confidence="high",
                ))
            if "set-cookie" in headers and "no-store" not in headers.get("cache-control", "").lower():
                add(Finding(
                    id=f"auth-cache-{host}-{port}",
                    skill=self.spec.name,
                    target=base,
                    title="Response setting cookies lacks Cache-Control: no-store",
                    severity="low",
                    category="auth-hygiene",
                    evidence="Set-Cookie present without 'Cache-Control: no-store'.",
                    impact="Shared or browser caches may retain responses containing session tokens.",
                    remediation="Send 'Cache-Control: no-store' on authenticated or Set-Cookie responses.",
                    confidence="medium",
                ))

            # Decode-only JWT inspection (never verifies or forges signatures)
            token = JWT_RE.search(body)
            if token:
                header = _b64_json(token.group(0).split(".")[0])
                claims = _b64_json(token.group(0).split(".")[1])
                alg = str(header.get("alg", ""))
                exp = claims.get("exp")
                obs["jwt"] = {"alg": alg, "claim_keys": sorted(str(k) for k in claims)[:20]}
                if alg.lower() == "none":
                    add(Finding(
                        id=f"auth-jwt-none-{host}-{port}",
                        skill=self.spec.name,
                        target=base,
                        title="JWT with alg=none visible in client response",
                        severity="high",
                        category="auth-hygiene",
                        evidence="Inline JWT header declares alg='none' (signature redacted).",
                        impact="Unsigned JWTs can be tampered with if accepted by the backend.",
                        remediation="Reject alg=none and enforce a strict allowlist of strong signing algorithms.",
                        confidence="high",
                    ))
                if exp is None:
                    add(Finding(
                        id=f"auth-jwt-noexp-{host}-{port}",
                        skill=self.spec.name,
                        target=base,
                        title="Client-visible JWT has no expiration claim",
                        severity="medium",
                        category="auth-hygiene",
                        evidence=f"Decoded JWT claims lack 'exp' (claim keys: {', '.join(sorted(str(k) for k in claims)[:10])}).",
                        impact="Tokens without expiry remain valid indefinitely if leaked.",
                        remediation="Issue short-lived tokens with 'exp' and implement rotation/revocation.",
                        confidence="medium",
                    ))
                elif isinstance(exp, (int, float)) and exp - time.time() > 30 * 86400:
                    add(Finding(
                        id=f"auth-jwt-longexp-{host}-{port}",
                        skill=self.spec.name,
                        target=base,
                        title="Client-visible JWT has an excessive lifetime (>30 days)",
                        severity="medium",
                        category="auth-hygiene",
                        evidence=f"Decoded JWT 'exp' is more than 30 days in the future.",
                        impact="Long-lived tokens increase the window for account takeover if stolen.",
                        remediation="Shorten token lifetime and use refresh-token rotation.",
                        confidence="medium",
                    ))

            if re.search(r"(?:localStorage|sessionStorage)\s*\.\s*(?:getItem|setItem)\s*\(\s*['\"](?:token|jwt|access_token|auth)", body, re.I):
                add(Finding(
                    id=f"auth-storage-{host}-{port}",
                    skill=self.spec.name,
                    target=base,
                    title="Client-side token storage pattern observed",
                    severity="low",
                    category="auth-hygiene",
                    evidence="JavaScript references localStorage/sessionStorage for auth/token values.",
                    impact="Tokens stored in web storage are readable by any script executing on the origin (XSS -> account takeover).",
                    remediation="Prefer HttpOnly Secure SameSite cookies for session tokens and harden CSP against XSS.",
                    confidence="low",
                ))

            observations[base] = obs
            ctx.set_list("auth_session", base, obs)

        return SkillResult(
            skill=self.spec.name,
            status="ok",
            data={"hosts": observations},
            findings=findings,
            message=f"Audited {len(observations)} web endpoint(s); {len(findings)} finding(s)",
        )
