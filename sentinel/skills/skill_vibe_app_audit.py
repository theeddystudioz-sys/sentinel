"""Skill: Vibe-coded / AI-generated Web App Audit (passive, read-only).

Targets the recurring mistakes in rapidly generated web apps: privileged keys
in client bundles, exposed env/config/dependency files, debug/admin API routes,
dev-server artifacts, and CORS misconfiguration. Never mutates state or attempts
authentication.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any

from ..models import Finding, SkillResult
from ..network import http_options_origin, http_request
from ..scope import ScopeError
from .base import Skill, SkillSpec
from .web_helpers import web_targets

# App-specific secret patterns (generic AWS/GitHub/private keys live in secret_exposure).
APP_SECRET_PATTERNS = [
    (
        "Stripe live secret key",
        re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b"),
        "critical",
        "Remove the live Stripe secret key from client code immediately and roll the key in the Stripe dashboard.",
    ),
    (
        "AI provider API key",
        re.compile(r"\bsk-(?:proj-|ant-api[0-9]{4})?[A-Za-z0-9_-]{20,}\b"),
        "critical",
        "Move provider API keys to a server-side environment variable and rotate the exposed key.",
    ),
    (
        "Supabase service role credential",
        re.compile(r'"role"\s*:\s*"service_role"', re.I),
        "critical",
        "Never ship the Supabase service_role key to the browser; use the anon key with Row Level Security (RLS) policies.",
    ),
    (
        "Firebase client config with API key",
        re.compile(r"(?:firebaseConfig|firebase_config)\s*=\s*\{[^{}]{0,600}?apiKey", re.I | re.S),
        "high",
        "Restrict the Firebase API key by domain/API and verify Firestore/Storage security rules deny unauthorized access.",
    ),
    (
        "Embedded database connection password",
        re.compile(
            r"(?:DATABASE_URL|POSTGRES_URL|MONGODB_URI|REDIS_URL)\s*[:=]\s*['\"]?"
            r"[a-z+.-]+://[^\s'\"/:]+:[^\s'\"/@]+@", re.I
        ),
        "critical",
        "Remove embedded database credentials, put the connection string in server-only secrets and rotate the password.",
    ),
    (
        "Public env var with sensitive name",
        re.compile(
            r"\b(?:NEXT_PUBLIC_|VITE_|REACT_APP_)[A-Z0-9_]*(?:SECRET|PASSWORD|TOKEN|PRIVATE_KEY|DATABASE_URL)[A-Z0-9_]*\b",
            re.I,
        ),
        "high",
        "Client-prefixed variables are public by design; move sensitive values to server-side environment variables.",
    ),
    (
        "Server secret key assigned in client code",
        re.compile(r"(?i)\b(?:JWT_SECRET|SESSION_SECRET|SECRET_KEY|SERVICE_ROLE_KEY)\s*[:=]\s*['\"][A-Za-z0-9_\-/+=]{12,}"),
        "critical",
        "Move signing/service secrets to server-only environment variables and rotate any exposed value.",
    ),
]

VIBE_PATHS = {
    "/.env.local": ("Local environment file exposed", "critical", "Remove .env.local from the web root, rotate all listed secrets and block dotfiles at the reverse proxy."),
    "/.env.production": ("Production environment file exposed", "critical", "Remove .env.production from the web root, rotate all listed secrets and block dotfiles at the reverse proxy."),
    "/config.js": ("Client configuration file exposed", "medium", "Remove runtime config files from public assets or strip all server-side values before shipping."),
    "/config.json": ("Client configuration JSON exposed", "medium", "Remove runtime config JSON from public assets or strip all server-side values before shipping."),
    "/firebase.json": ("Firebase project configuration exposed", "medium", "Do not serve firebase.json publicly; verify Firebase security rules."),
    "/package.json": ("Dependency manifest exposed", "info", "Block package.json from the web root; it reveals framework versions and scripts."),
    "/package-lock.json": ("Dependency lockfile exposed", "info", "Block lockfiles from the web root; they reveal exact dependency versions."),
    "/yarn.lock": ("Dependency lockfile exposed", "info", "Block lockfiles from the web root; they reveal exact dependency versions."),
    "/requirements.txt": ("Python dependency list exposed", "info", "Block requirements.txt from the web root."),
    "/pyproject.toml": ("Python project manifest exposed", "info", "Block pyproject.toml from the web root."),
    "/api/debug": ("Debug API endpoint responds", "high", "Disable debug routes in production or require authentication and restrict to internal networks."),
    "/api/admin": ("Admin API endpoint responds", "high", "Require strong authentication and role-based authorization on all admin routes."),
    "/api/config": ("Configuration API endpoint responds", "high", "Remove unauthenticated config dumps; return only non-sensitive public settings."),
    "/api/keys": ("Key management API endpoint responds", "critical", "Remove or authenticate key endpoints immediately and rotate any disclosed credentials."),
    "/api/users": ("User listing API endpoint responds", "medium", "Verify the endpoint enforces authentication/authorization and returns only permitted fields."),
    "/admin": ("Admin panel responds without redirect", "high", "Require authentication and role-based authorization on /admin; do not rely on frontend button hiding."),
    "/admin/dashboard": ("Admin dashboard responds", "high", "Enforce server-side admin role checks on every admin route and API call."),
    "/api/admin/users": ("Admin user-management API responds", "high", "Enforce admin role checks server-side; frontend-only gating is bypassable."),
    "/api/admin/config": ("Admin configuration API responds", "high", "Require admin authorization and never expose secrets in configuration responses."),
    "/api/v1/admin": ("Versioned admin API responds", "high", "Enforce server-side admin role checks on all versioned routes."),
    "/debug": ("Debug endpoint responds", "high", "Disable debug routes in production deployments."),
    "/_debug": ("Framework debug endpoint responds", "high", "Disable framework debug tooling before deployment."),
    "/metrics": ("Metrics endpoint exposed", "low", "Restrict /metrics to internal monitoring networks or require authentication."),
    "/api/upload": ("File upload API endpoint identified", "low", "Validate file type, size and content server-side; re-encode images and use unpredictable storage paths."),
    "/__nextjs_original-stack-frame": ("Next.js stack-frame endpoint exposed", "medium", "Disable development error overlays; run Next.js in production mode."),
    "/@vite/client": ("Vite development client exposed", "high", "Stop serving the Vite dev server in production; build and serve static assets instead."),
    "/swagger-ui.html": ("Interactive API docs exposed", "info", "Restrict Swagger UI to authenticated/internal access in production."),
    "/graphiql": ("GraphiQL console exposed", "info", "Disable GraphiQL in production or require authentication."),
}

DEV_MARKERS = [
    ("@vite/client", "Vite development mode", "high", "Build and serve static production assets; never expose the Vite dev server."),
    ("webpack-dev-server", "webpack dev server exposed", "high", "Disable the webpack development server in production."),
    ("react-devtools", "React development tools exposed", "medium", "Build React with NODE_ENV=production to strip devtools hooks."),
    ("__nextjs_original-stack-frame", "Next.js development overlay", "high", "Run Next.js with NODE_ENV=production so stack-frame overlays are disabled."),
    ("werkzeug debugger", "Flask/Werkzeug debugger exposed", "critical", "Set FLASK_DEBUG=0 / app.run(debug=False) in production; the debugger permits code execution."),
    ("django debug", "Django debug mode indicator", "high", "Set DEBUG=False in production and configure ALLOWED_HOSTS."),
]

# Top-10 vibe-coded app failure modes that can be spotted passively.
CLIENT_TRUST_MARKERS = [
    (re.compile(r"(?i)role\s*===?\s*['\"]admin['\"]|isAdmin\s*=|localStorage\.getItem\(['\"]role['\"]"), "Client-side role/admin gating indicator"),
    (re.compile(r"(?i)(?:calculateTotal|computePrice|subtotal|grandTotal|price\s*\*\s*qty)"), "Client-side pricing/calculation logic indicator"),
]
UPLOAD_MARKERS = re.compile(r"(?i)(<input[^>]+type=['\"]file['\"]|multipart/form-data|/api/upload|/upload)")
IDOR_URL_RE = re.compile(
    r"(?i)['\"`](/(?:api/)?(?:orders?|users?|invoices?|accounts?|documents?|projects?|items?|records?|payments?)/[0-9a-f]{2,32})['\"`]|"
    r"\?(?:id|user_id|order_id|doc_id)=([0-9]{2,12})\b"
)
ERROR_MARKERS = [
    (re.compile(r"(?i)(?:SQL syntax|sqlite3\.OperationalError|psycopg2\.errors|PG::SyntaxError|PDOException|mysql_fetch_array|ORA-00933)"),
     "Verbose SQL/database error message"),
    (re.compile(r"(?i)(?:Traceback \(most recent call last\)|at .*\.js:\d+:\d+|Stack trace:|Exception in thread)"),
     "Verbose framework stack trace"),
]
DEPENDENCY_RISK = [
    (re.compile(r'"express"\s*:\s*["\x27]?[\^~]?4\.(?:[0-9]|1[0-7])\.'), "Outdated Express 4.x dependency"),
    (re.compile(r'"next"\s*:\s*["\x27]?[\^~]?(?:1[0-2]|9)\.'), "Outdated Next.js major version"),
    (re.compile(r'"react"\s*:\s*["\x27]?[\^~]?(?:1[0-5]|9)\.'), "Outdated React major version"),
    (re.compile(r'"axios"\s*:\s*["\x27]?[\^~]?0\.21\.'), "Known-vulnerable axios 0.21.x"),
    (re.compile(r'"lodash"\s*:\s*["\x27]?[\^~]?4\.17\.(?:[0-9]|1[0-9]|2[0-1])\b'), "Outdated lodash 4.17.x"),
    (re.compile(r'(?im)^\s*django==[34]\.'), "Unsupported Django 3.x/4.x dependency"),
]


def _redact(value: str, limit: int = 4) -> str:
    cleaned = value.replace("\r", " ").replace("\n", " ")
    return (cleaned[:limit] + "***REDACTED***") if len(cleaned) > limit else "***REDACTED***"


def _redact_snippet(text: str) -> str:
    """Mask credentials, tokens and secrets before placing text into evidence."""
    out = re.sub(r"(://[^:/\s]+:)[^@\s]+(@)", r"\1***REDACTED***\2", text)
    out = re.sub(
        r"(?i)\b(?:[A-Z0-9_]*(?:SECRET|PASSWORD|TOKEN|API_KEY|PRIVATE_KEY|DATABASE_URL|JWT_SECRET)\s*[:=]\s*)['\"]?[^\s'\";,]+",
        lambda m: re.split(r"([:=])", m.group(0))[0] + "=***REDACTED***",
        out,
    )
    out = re.sub(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "***REDACTED_JWT***", out)
    out = re.sub(r"\b(?:sk_live_|sk-proj-|AIza)[A-Za-z0-9_-]{10,}\b", "***REDACTED_KEY***", out)
    return out[:180]


def _decode_jwt_payload(token: str) -> dict[str, Any]:
    try:
        part = token.split(".")[1]
        part += "=" * (-len(part) % 4)
        data = json.loads(base64.urlsafe_b64decode(part))
        return data if isinstance(data, dict) else {}
    except (IndexError, ValueError, OSError):
        return {}


class VibeAppAuditSkill(Skill):
    spec = SkillSpec(
        name="vibe_app_audit",
        title="Vibe-coded Web App Audit",
        description="Passively detect client-side privileged keys, exposed env/config/manifest files, debug APIs, dev-server artifacts and CORS misconfig.",
        category="audit",
        parameters={
            "host": {"type": "string", "description": "Single authorized host"},
            "ports": {"type": "array", "description": "Web ports to inspect"},
            "max_probes": {"type": "integer", "description": "Maximum probe paths per web port"},
        },
    )

    def _inspect_body(self, ctx, host: str, port: int, source: str, body: str, add, port_obs: dict[str, Any]) -> None:
        """Apply top-10 vibe-app indicators to one fetched client-facing body."""
        base = f"{host}:{port}"
        tag = hash(source) & 0xFFFFFFFF

        # 3. Hardcoded secrets / exposed API keys
        for label, pattern, severity, remediation in APP_SECRET_PATTERNS:
            match = pattern.search(body)
            if match:
                add(Finding(
                    id=f"vibe-secret-{host}-{port}-{tag}-{label.lower().replace(' ', '-')}",
                    skill=self.spec.name,
                    target=source,
                    title=f"Potential {label} in client-facing response",
                    severity=severity,
                    category="client-secret",
                    evidence=f"Matched '{label}' in {source}: {_redact(match.group(0))}",
                    impact="Client-visible privileged credentials can be extracted from page source or JS bundles.",
                    remediation=remediation,
                    confidence="medium",
                ))
                if label not in port_obs["indicators"]:
                    port_obs["indicators"].append(label)

        # Privileged JWT claims in client-visible content (decode only)
        for token in re.findall(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", body):
            claims = _decode_jwt_payload(token)
            role = str(claims.get("role", "")).lower()
            if role == "service_role":
                add(Finding(
                    id=f"vibe-supabase-role-{host}-{port}-{tag}",
                    skill=self.spec.name,
                    target=source,
                    title="Supabase service_role JWT exposed to the browser",
                    severity="critical",
                    category="client-secret",
                    evidence=f"Inline JWT payload contains role='service_role' (token redacted: {_redact(token, 8)}).",
                    impact="service_role bypasses Row Level Security and grants full database access to anyone who extracts the token.",
                    remediation="Never expose service_role in client code; rotate the key and enforce RLS with the anon key.",
                    confidence="high",
                ))
            elif role in ("admin", "administrator", "superuser") or claims.get("is_admin") is True:
                add(Finding(
                    id=f"vibe-admin-jwt-{host}-{port}-{tag}",
                    skill=self.spec.name,
                    target=source,
                    title="Privileged admin JWT visible in client-facing response",
                    severity="high",
                    category="client-secret",
                    evidence=f"Inline JWT payload indicates admin role (token redacted: {_redact(token, 8)}).",
                    impact="Exposed privileged tokens may allow direct administrative API access.",
                    remediation="Move privileged tokens server-side and rotate the signing secret if the token was live.",
                    confidence="medium",
                ))
            break  # one representative token per response

        # 6. Client-side trust / logic duplication
        for pattern, label in CLIENT_TRUST_MARKERS:
            if pattern.search(body):
                add(Finding(
                    id=f"vibe-client-trust-{host}-{port}-{tag}-{abs(hash(label)) & 0xFFFF}",
                    skill=self.spec.name,
                    target=source,
                    title=f"{label} — verify server-side enforcement",
                    severity="medium" if "role" in label.lower() else "low",
                    category="client-side-trust",
                    evidence=f"Pattern for '{label}' observed in {source}.",
                    impact="Frontend-only role, price or feature checks can be bypassed by calling the API directly.",
                    remediation="Enforce authorization, pricing and feature gating on the server for every API request.",
                    reproduction_steps=[
                        f"With authorization, call the underlying API for {base} directly (bypassing the UI) as a low-privilege user.",
                        "Confirm the server rejects unauthorized or modified values rather than trusting client state.",
                    ],
                    confidence="low",
                ))

        # 7. File upload handling surface
        if UPLOAD_MARKERS.search(body):
            add(Finding(
                id=f"vibe-upload-{host}-{port}-{tag}",
                skill=self.spec.name,
                target=source,
                title="File upload surface identified — review validation",
                severity="info",
                category="upload-surface",
                evidence=f"Upload form or multipart endpoint indicator in {source}.",
                impact="Unvalidated uploads can allow executable content, path traversal or storage abuse.",
                remediation="Validate MIME type, magic bytes and size server-side; re-encode images, use random filenames and isolate storage.",
                confidence="low",
            ))

        # 1. Broken Access Control / IDOR leads
        idor = IDOR_URL_RE.search(body)
        if idor:
            ref = (idor.group(1) or idor.group(2) or "")[:80]
            add(Finding(
                id=f"vibe-idor-{host}-{port}-{tag}",
                skill=self.spec.name,
                target=source,
                title="Object-reference URL pattern (potential IDOR) — verify ownership checks",
                severity="low",
                category="access-control",
                evidence=f"Observed object reference '{ref}' in {source}; ownership enforcement cannot be confirmed passively.",
                impact="If queries filter only by object ID and not by owner, any authenticated user can read or modify another user's records.",
                remediation="Authorize every object access against the authenticated principal (e.g. WHERE id = ? AND user_id = ?) and use unguessable IDs.",
                reproduction_steps=[
                    f"With written authorization and two test accounts, request {ref} using account B's session for an object owned by account A.",
                    "Confirm the server returns 403/404 rather than another user's data.",
                ],
                confidence="low",
            ))

        # 8. Verbose error handling / debug mode
        for pattern, label in ERROR_MARKERS:
            if pattern.search(body):
                add(Finding(
                    id=f"vibe-error-{host}-{port}-{tag}-{abs(hash(label)) & 0xFFFF}",
                    skill=self.spec.name,
                    target=source,
                    title=label,
                    severity="high",
                    category="verbose-error",
                    evidence=f"{label} observed in {source}: {_redact(body[max(0, pattern.search(body).start() - 40):][:180], 60)}",
                    impact="Verbose errors disclose SQL structure, framework internals and file paths that aid exploitation.",
                    remediation="Disable DEBUG in production, log detailed errors server-side and return generic error responses to clients.",
                    confidence="medium",
                ))

        # 10. Dependency / package risk from exposed manifests
        for pattern, label in DEPENDENCY_RISK:
            if pattern.search(body):
                add(Finding(
                    id=f"vibe-dep-{host}-{port}-{tag}-{abs(hash(label)) & 0xFFFF}",
                    skill=self.spec.name,
                    target=source,
                    title=label,
                    severity="medium",
                    category="dependency-risk",
                    evidence=f"Exposed manifest {source} contains indicator: {label}.",
                    impact="Outdated or known-vulnerable packages can introduce exploitable flaws in the application.",
                    remediation="Upgrade the dependency to a supported patched release and review lockfiles/CVEs regularly.",
                    confidence="medium",
                ))

    def run(self, ctx, args: dict[str, Any]) -> SkillResult:
        max_probes = max(1, min(len(VIBE_PATHS), int(args.get("max_probes", len(VIBE_PATHS)))))
        findings: list[Finding] = []
        observations: dict[str, Any] = {}
        seen_ids: set[str] = set()

        def add(finding: Finding) -> None:
            if finding.id not in seen_ids:
                seen_ids.add(finding.id)
                findings.append(finding)

        bodies = ctx.state.get("http_bodies", {})
        for host, port, scheme, target in web_targets(ctx, args):
            base = f"{host}:{port}"
            root = http_request(
                ctx.scope, target, "/", scheme=scheme,
                timeout=ctx.config.scan.timeout,
                max_bytes=ctx.config.scan.max_bytes,
                max_redirects=ctx.config.scan.max_redirects,
                proxy=ctx.config.proxy,
            )
            body = root.body or ""
            headers = root.headers
            port_obs: dict[str, Any] = {"status": root.status, "probes": [], "indicators": []}

            # Inspect the root response plus already-fetched JS/config bodies for this host.
            self._inspect_body(ctx, host, port, root.final_url, body, add, port_obs)
            for source, cached in bodies.items():
                if source.startswith(base) or source.startswith(f"{host}:{port}"):
                    if cached and cached != body:
                        self._inspect_body(ctx, host, port, source, cached, add, port_obs)

            # 8. Dev-server / debug mode indicators from headers and body.
            haystack = (body + " " + " ".join(f"{k}:{v}" for k, v in headers.items())).lower()
            for marker, title, severity, remediation in DEV_MARKERS:
                if marker in haystack:
                    add(Finding(
                        id=f"vibe-dev-{host}-{port}-{marker}",
                        skill=self.spec.name,
                        target=base,
                        title=title,
                        severity=severity,
                        category="development-exposure",
                        evidence=f"Indicator '{marker}' present in {root.final_url} headers or body.",
                        impact="Development tooling can expose source code, stack traces, environment variables and debug APIs.",
                        remediation=remediation,
                        confidence="medium",
                    ))

            # 5. Overly permissive CORS (wildcard, credentials, reflected Origin)
            acao = headers.get("access-control-allow-origin", "")
            acac = headers.get("access-control-allow-credentials", "")
            if acao == "*" and acac.lower() == "true":
                add(Finding(
                    id=f"vibe-cors-{host}-{port}",
                    skill=self.spec.name,
                    target=base,
                    title="CORS allows wildcard origin with credentials",
                    severity="high",
                    category="cors-misconfig",
                    evidence="Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true",
                    impact="Permissive CORS policy may allow cross-origin access to authenticated endpoints if enforced inconsistently.",
                    remediation="Replace '*' with an explicit allowlist of trusted origins and validate the Origin header server-side.",
                    confidence="high",
                ))
            elif acao == "*":
                add(Finding(
                    id=f"vibe-cors-wildcard-{host}-{port}",
                    skill=self.spec.name,
                    target=base,
                    title="Wildcard CORS origin allowed",
                    severity="low",
                    category="cors-misconfig",
                    evidence="Access-Control-Allow-Origin: * on root response.",
                    impact="Any website can read public API responses; verify no authenticated data is returned without CSRF/Origin checks.",
                    remediation="Restrict Access-Control-Allow-Origin to trusted origins.",
                    confidence="medium",
                ))
            try:
                probe = http_options_origin(
                    ctx.scope, target, "/", scheme=scheme,
                    timeout=min(ctx.config.scan.timeout, 1.0),
                    proxy=ctx.config.proxy,
                )
                reflected = probe.headers.get("access-control-allow-origin", "")
                if reflected == "https://sentinel-check.invalid":
                    add(Finding(
                        id=f"vibe-cors-reflect-{host}-{port}",
                        skill=self.spec.name,
                        target=base,
                        title="CORS reflects arbitrary Origin header",
                        severity="medium",
                        category="cors-misconfig",
                        evidence="A benign Origin value was echoed in Access-Control-Allow-Origin.",
                        impact="Reflected origins effectively allow any site to make credentialed cross-origin requests.",
                        remediation="Validate Origin against a strict server-side allowlist instead of echoing it.",
                        confidence="high",
                    ))
            except (OSError, ScopeError):
                pass

            # 2 & 10. Read-only GET probes for admin/privileged/env/config/manifest/debug paths.
            for path in list(VIBE_PATHS)[:max_probes]:
                if ctx.cancel_requested():
                    break
                title, severity, remediation = VIBE_PATHS[path]
                resp = http_request(
                    ctx.scope, target, path, scheme=scheme,
                    timeout=min(ctx.config.scan.timeout, 1.5),
                    max_bytes=min(ctx.config.scan.max_bytes, 8192),
                    max_redirects=0,
                    proxy=ctx.config.proxy,
                )
                if resp.error.startswith("Redirect blocked by scope"):
                    ctx.audit.record("redirect_blocked", target=target.label, path=path, reason=resp.error)
                if resp.status != 200 or not resp.body.strip():
                    continue
                port_obs["probes"].append({"path": path, "status": resp.status})
                snippet = _redact_snippet(resp.body[:160].replace("\r", " ").replace("\n", " "))
                admin_path = any(t in path for t in ("/admin", "/api/admin", "/api/debug", "/api/config", "/api/keys"))
                add(Finding(
                    id=f"vibe-path-{host}-{port}-{path.replace('/', '_')}",
                    skill=self.spec.name,
                    target=f"{base}{path}",
                    title=title,
                    severity=severity,
                    category="development-exposure" if severity in ("critical", "high") else "information-disclosure",
                    evidence=f"GET {resp.final_url} -> HTTP 200. Redacted snippet: {snippet}",
                    impact="Unauthenticated access to configuration, admin APIs or debug routes can reveal secrets and attack surface.",
                    remediation=remediation,
                    reproduction_steps=(
                        [f"With authorization, confirm GET {resp.final_url} from an unauthenticated or low-privilege session.",
                         "Verify whether the server enforces role-based authorization rather than hiding UI elements."]
                        if admin_path else []
                    ),
                    confidence="low" if path in ("/api/users", "/package.json", "/package-lock.json", "/yarn.lock", "/requirements.txt", "/pyproject.toml", "/metrics", "/api/upload") else "medium",
                ))
                self._inspect_body(ctx, host, port, resp.final_url, resp.body, add, port_obs)
            observations[base] = port_obs
            ctx.set_list("vibe_app_audit", base, port_obs["probes"])

        return SkillResult(
            skill=self.spec.name,
            status="ok",
            data={"hosts": observations},
            findings=findings,
            message=f"Audited {len(observations)} web endpoint(s); {len(findings)} indicator(s)",
        )
