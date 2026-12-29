"""Attacker-mindset risk narratives and owner fix guidance (defensive, non-operational).

Used to turn technical findings into disclosure-ready context: why an attacker
cares about a weakness, what class of abuse it enables, how to detect abuse, and
where the owner should fix it. Deliberately contains no exploit payloads or
instructions for unauthorized access.
"""

from __future__ import annotations

from typing import Any

from .models import Finding

CATEGORY_SCENARIOS: dict[str, dict[str, Any]] = {
    "access-control": {
        "attacker": (
            "Broken object-level authorization is a top target in fast-built CRUD apps: a user logs in "
            "successfully, then swaps the object ID in an API call or URL. If the query filters only by "
            "ID and not by owner/tenant, one account can read or change another account's records."
        ),
        "detection": "Log and alert on frequent sequential ID enumeration and 200/201 responses for objects outside a user's ownership.",
        "fix": "Authorize every object lookup against the authenticated principal on the server; prefer unguessable IDs as defense in depth.",
    },
    "client-secret": {
        "attacker": (
            "Client bundles, HTML and exposed config files are public to anyone who loads the site. "
            "Privileged keys (service-role JWTs, server API keys, database URLs with passwords) recovered "
            "there bypass frontend controls entirely and grant direct cloud, database or payment access."
        ),
        "detection": "Monitor provider audit logs for API calls from unfamiliar IPs/user agents and set secret-scanning alerts on repositories.",
        "fix": "Move all privileged credentials server-side, enforce RLS/database policies, and rotate every key that was ever committed or shipped.",
    },
    "cors-misconfig": {
        "attacker": (
            "Wildcard or origin-reflecting CORS removes the browser's cross-origin boundary. Combined with "
            "credentialed requests, a malicious page a victim visits can read authenticated API responses "
            "using the victim's session."
        ),
        "detection": "Review access logs for unusual Origin headers and monitor for unexpected cross-origin API reads.",
        "fix": "Maintain a strict server-side origin allowlist, validate Origin on every sensitive route, and use SameSite cookies plus CSRF tokens.",
    },
    "development-exposure": {
        "attacker": (
            "Debug routes, dev servers and framework overlays often expose stack traces, environment "
            "variables, source maps and administrative functions that were never meant for production. "
            "They turn reconnaissance into direct insight into the app's internals."
        ),
        "detection": "Alert on requests to /.env*, /debug, /_next/* dev endpoints and 200 responses from non-production paths.",
        "fix": "Build with production flags (DEBUG=False, NODE_ENV=production), strip dev middleware and block dotfiles/debug paths at the edge.",
    },
    "verbose-error": {
        "attacker": (
            "Detailed SQL errors, framework stack traces and debug pages reveal table/column names, "
            "query structure, library versions and filesystem paths. Attackers use this to map the backend "
            "and confirm whether malformed input reaches a query interpreter."
        ),
        "detection": "Monitor for 500 spikes and error responses containing SQL or stack-trace keywords.",
        "fix": "Return generic error messages to clients, log details server-side with correlation IDs, and disable DEBUG in production.",
    },
    "client-side-trust": {
        "attacker": (
            "Role checks, hidden buttons and price/total calculations implemented only in React/component "
            "state are advisory at best: an attacker interacts with the API directly and ignores the UI."
        ),
        "detection": "Compare client-submitted totals/roles against server-computed values; alert on authorization failures for privileged actions.",
        "fix": "Recompute prices and enforce roles/feature flags on the server for every request; treat all client input as untrusted.",
    },
    "api-exposure": {
        "attacker": (
            "Public OpenAPI/Swagger specs and GraphQL introspection hand an attacker a map of every "
            "endpoint, parameter and privileged operation, dramatically shortening discovery time."
        ),
        "detection": "Track access to spec/introspection endpoints and unusual GraphQL query shapes.",
        "fix": "Restrict docs and introspection to authenticated/internal users; enforce per-operation authorization on all API routes.",
    },
    "auth-hygiene": {
        "attacker": (
            "Weak session cookies, unsigned or never-expiring JWTs, cleartext login and missing throttling "
            "all target the authentication boundary: steal a token, keep it alive indefinitely, or abuse "
            "the login endpoint without meaningful friction."
        ),
        "detection": "Alert on token reuse from new locations, anomalous login rates and long-lived tokens in client storage.",
        "fix": "Use Secure/HttpOnly/SameSite cookies, short-lived tokens with expiry and rotation, HTTPS everywhere, MFA and rate limiting.",
    },
    "upload-surface": {
        "attacker": (
            "Upload endpoints without strict type, size and content validation can accept executable or "
            "script-bearing files, or allow predictable paths that overwrite or expose other users' files."
        ),
        "detection": "Monitor uploads for unexpected MIME/content mismatches, oversized files and direct access to uploaded paths.",
        "fix": "Validate magic bytes and size server-side, re-encode images, generate random object keys and serve uploads from an isolated origin.",
    },
    "dependency-risk": {
        "attacker": (
            "Exposed manifests reveal exact package versions; outdated frameworks and transitive libraries "
            "with known public vulnerabilities give attackers ready-made entry points."
        ),
        "detection": "Use dependency scanning in CI and monitor advisories for packages listed in package.json/lockfiles.",
        "fix": "Upgrade to patched versions, pin and audit lockfiles, and remove unused dependencies.",
    },
    "client-side-trust-checklist": {
        "attacker": "Frontend-only controls are bypassable by calling the API directly.",
        "detection": "Server-side authorization logs.",
        "fix": "Enforce on the server.",
    },
}

# Conceptual attack chains: what an adversary tries at each stage, and the exact
# defensive control that stops them. No exploit payloads or runnable instructions.
ATTACK_PATHS: dict[str, dict[str, Any]] = {
    "access-control": {
        "chain": [
            ("Discover object references", "A logged-in user notices predictable IDs in URLs, JSON or API specs.", "Use unguessable IDs and avoid exposing raw sequential identifiers."),
            ("Substitute another user's object ID", "The app verifies 'logged in' but not 'owns this record'.", "Authorize every object against the authenticated principal on the server."),
            ("Read or modify foreign data", "Data disclosure or unauthorized mutation across accounts/tenants.", "Centralize object-level authorization; fail closed with 403/404."),
        ],
        "insecure": "# Query filters only by the requested ID\nSELECT * FROM orders WHERE id = ?;",
        "secure": "# Query binds the object to the authenticated owner/tenant\nSELECT * FROM orders WHERE id = ? AND user_id = ?;",
    },
    "client-secret": {
        "chain": [
            ("Harvest public assets", "Privileged keys sit in JS bundles, HTML or an exposed .env/config file.", "Keep privileged keys server-only; block dotfiles and scan bundles in CI."),
            ("Use the credential directly", "A service-role key or server API key bypasses the entire frontend/UI flow.", "Enforce Row Level Security, least privilege and provider-side key restrictions."),
            ("Access or alter backing data", "Direct database, storage or payment API access with the app's own privileges.", "Rotate exposed keys immediately; monitor provider audit logs for anomalies."),
        ],
        "insecure": "// Browser bundle ships the privileged key\nconst supabase = createClient(URL, SERVICE_ROLE_KEY);",
        "secure": "// Browser holds only the anon key; privileged calls stay server-side\nconst supabase = createClient(URL, ANON_KEY); // RLS enforced in DB",
    },
    "cors-misconfig": {
        "chain": [
            ("Find a permissive CORS policy", "Wildcard or reflected Origin headers are observed on API responses.", "Validate Origin against a strict server-side allowlist."),
            ("Lure a victim's browser", "A third-party page issues cross-origin requests using the victim's session.", "Use SameSite cookies, CSRF tokens and Origin checks on state-changing routes."),
            ("Read authenticated responses", "Browser hands cross-origin response data to the attacker's page.", "Never combine '*' with credentials; scope allowed origins and methods."),
        ],
        "insecure": "# Echoes any Origin and allows credentials\nAccess-Control-Allow-Origin: <request Origin>\nAccess-Control-Allow-Credentials: true",
        "secure": "# Fixed allowlist checked server-side; no wildcard with credentials\nALLOWED_ORIGINS = {\"https://app.example.com\"}\n# If Origin not in ALLOWED_ORIGINS: omit CORS headers",
    },
    "development-exposure": {
        "chain": [
            ("Probe dev/debug routes", "Scaffolded admin, debug, .env or dev-server endpoints are still reachable.", "Disable dev middleware in production; block non-production paths at the edge."),
            ("Harvest internals", "Stack traces, source maps, env values and framework details are returned.", "Build with production flags and strip debug output; deny dotfiles."),
            ("Pivot to privileged functions", "Debug/actuator endpoints may expose configuration or administrative actions.", "Require authentication and network isolation for any diagnostic route."),
        ],
        "insecure": "# Debug mode carried into production\napp.run(debug=True)  # or DEBUG=True in settings",
        "secure": "# Production configuration\nDEBUG = False  # detailed errors logged server-side only",
    },
    "client-side-trust": {
        "chain": [
            ("Observe client-side gating", "Role checks, hidden buttons or price totals live in React/component state.", "Treat all client-supplied roles, prices and feature flags as untrusted."),
            ("Call the API directly", "The API is invoked with modified values, bypassing the UI entirely.", "Recompute totals and re-check roles on the server for every request."),
            ("Gain privileges or alter prices", "Server trusts client-supplied authority or amounts.", "Enforce server-side authorization and authoritative pricing calculations."),
        ],
        "insecure": "// Frontend-only gate and price\nif (user.role === 'admin') showAdminButton();\ntotal = clientSubmittedTotal;",
        "secure": "# Server recomputes and authorizes\nrequire_role(user, 'admin')\ntotal = sum(prices_from_db_for(cart_items))",
    },
    "api-exposure": {
        "chain": [
            ("Locate documentation/introspection", "OpenAPI specs, Swagger UI or GraphQL introspection are publicly served.", "Restrict specs/introspection to authenticated internal users."),
            ("Map every operation", "Admin, debug and object-ID routes are enumerated from the schema.", "Reduce advertised surface and enforce per-operation authorization."),
            ("Probe high-value routes", "Testing focuses on privileged or object-keyed operations.", "Deny by default; verify owner/role checks on each handler."),
        ],
        "insecure": "# Documentation public in production\napp.include_router(openapi_router)  # no auth dependency",
        "secure": "# Docs gated behind authentication/environment check\nif not is_production or current_user.is_internal: serve_docs()",
    },
    "auth-hygiene": {
        "chain": [
            ("Inspect session material", "Cookies lack Secure/HttpOnly/SameSite, or JWTs are unsigned/never expire.", "Set Secure/HttpOnly/SameSite; require exp and strong signing algorithms."),
            ("Obtain or keep a token", "Tokens are exposed client-side or remain valid indefinitely.", "Short-lived tokens, rotation, HttpOnly storage and revocation lists."),
            ("Reuse the session", "Stolen or long-lived tokens grant persistent access to protected routes.", "Bind sessions to risk signals, enable MFA and alert on anomalous reuse."),
        ],
        "insecure": "# Weak cookie / no expiry\nSet-Cookie: session=...; Path=/\n# JWT with alg=none or no exp claim",
        "secure": "Set-Cookie: session=...; Secure; HttpOnly; SameSite=Lax; Max-Age=3600\n# JWT signed with strong alg, short exp, rotation enabled",
    },
    "upload-surface": {
        "chain": [
            ("Identify the upload route", "A form or API accepts user-supplied files.", "Inventory upload endpoints and require authentication."),
            ("Submit unexpected content", "Weak type/size/content checks allow script-bearing or oversized files.", "Validate magic bytes and size; re-encode images; reject executables."),
            ("Reach stored content", "Predictable paths or same-origin hosting make stored files executable/readable.", "Random object keys, isolated storage origin and inert Content-Type."),
        ],
        "insecure": "# Trust client filename and MIME\npath = UPLOAD_DIR / request.filename\npath.write_bytes(request.data)",
        "secure": "# Validate content, re-encode, random key, isolated origin\nif not allowed_magic_bytes(data) or len(data) > MAX: reject()\nkey = secrets.token_hex(16)  # stored in isolated object storage",
    },
    "verbose-error": {
        "chain": [
            ("Trigger an error condition", "Unexpected input or missing resources produce detailed responses.", "Return generic client errors with a correlation ID; log details server-side."),
            ("Read internals", "SQL text, stack traces, library versions and paths are disclosed.", "Disable DEBUG in production and suppress database error details."),
            ("Map the backend for further probing", "Schema/framework hints accelerate finding deeper flaws.", "Pair generic errors with WAF/error-rate monitoring."),
        ],
        "insecure": "# Returns raw database exception to the client\nexcept Exception as e: return jsonify({\"error\": str(e)}), 500",
        "secure": "# Generic response; details only in server logs\nexcept Exception as e:\n    log.exception(\"request_failed\", request_id=rid)\n    return jsonify({\"error\": \"Internal error\", \"request_id\": rid}), 500",
    },
    "dependency-risk": {
        "chain": [
            ("Read exposed manifests", "package.json / lockfiles reveal exact package versions.", "Do not serve manifests or lockfiles from the web root."),
            ("Match versions to public advisories", "Outdated frameworks/libraries have known public weaknesses.", "Run SCA/dependency audits in CI and patch promptly."),
            ("Target the known weakness", "A known vulnerable dependency provides a ready-made entry point.", "Pin lockfiles, upgrade patched releases and prune unused packages."),
        ],
        "insecure": "# Unpinned / outdated dependency in package.json\n\"express\": \"^4.17.1\", \"axios\": \"^0.21.1\"",
        "secure": "# Patched, pinned versions verified by CI SCA\n\"express\": \"^4.21.2\", \"axios\": \"^1.7.0\"  # lockfile committed",
    },
}

DEFAULT_PATH = {
    "chain": [
        ("Identify the exposed surface", "The weakness is discoverable through normal client-facing responses.", "Remove or restrict the exposed surface."),
        ("Leverage it", "The weakness exposes data, internal detail or unexpected capability.", "Enforce least privilege and server-side validation."),
        ("Realize impact", "Unauthorized access, disclosure or modification becomes possible.", "Add monitoring, rate limits and defense-in-depth controls."),
    ],
    "insecure": "# Exposed or unvalidated server behavior",
    "secure": "# Deny by default; validate and authorize on the server",
}


def path_for(finding: Finding) -> dict[str, Any]:
    """Return the conceptual attack chain and code-pattern contrast for a finding."""
    return ATTACK_PATHS.get(finding.category, DEFAULT_PATH)


DEFAULT_SCENARIO = {
    "attacker": (
        "This exposure expands the attack surface and may provide an entry point or sensitive context. "
        "An attacker typically combines it with other findings to escalate impact."
    ),
    "detection": "Correlate access logs and alerts with the affected endpoint and validate expected authorization controls.",
    "fix": "Remove or restrict the exposed surface and enforce server-side validation and authentication.",
}

# The owner-facing top-10 weakness checklist for vibe-coded / AI-generated apps.
VIBE_TOP10: list[dict[str, str]] = [
    {
        "rank": "1",
        "name": "Broken Access Control / IDOR",
        "attacker_view": "Log in, then change the object ID in an API route or query parameter to test whether another user's record is returned.",
        "sentinel_checks": "vibe_app_audit, api_graphql_audit (object-ID URL patterns and spec routes)",
        "fix": "Check owner/tenant on every server-side query (e.g. WHERE id = ? AND user_id = ?); use unguessable IDs as defense in depth.",
        "verify": "With two authorized test accounts, confirm account B gets 403/404 for account A's object.",
    },
    {
        "rank": "2",
        "name": "Missing/weak authorization on admin routes",
        "attacker_view": "Call scaffolded admin CRUD endpoints directly instead of clicking the hidden UI button.",
        "sentinel_checks": "vibe_app_audit (/admin, /api/admin/*), api_graphql_audit (sensitive operations)",
        "fix": "Enforce role-based authorization server-side on every admin route and API handler; deny by default.",
        "verify": "Confirm unauthenticated and non-admin sessions receive 401/403 on all admin routes.",
    },
    {
        "rank": "3",
        "name": "Hardcoded secrets / exposed API keys",
        "attacker_view": "Read public JS bundles, page source and exposed .env/config files for service-role keys, provider keys and database URLs.",
        "sentinel_checks": "vibe_app_audit, secret_exposure (redacted pattern matching)",
        "fix": "Keep privileged keys server-only, enforce RLS, block dotfiles, and rotate every exposed credential.",
        "verify": "Re-scan bundles and config paths; confirm no privileged pattern appears and old keys are revoked.",
    },
    {
        "rank": "4",
        "name": "Insecure SQL / query construction",
        "attacker_view": "Look for verbose SQL/database errors that reveal query structure and indicate string-concatenated queries.",
        "sentinel_checks": "vibe_app_audit (SQL/DB error indicators), manual code review for parameterized queries",
        "fix": "Use parameterized queries / ORM bindings exclusively; never concatenate user input into SQL.",
        "verify": "Review data-access code and confirm error responses are generic; add SAST to CI.",
    },
    {
        "rank": "5",
        "name": "Overly permissive CORS",
        "attacker_view": "Probe wildcard or origin-reflecting CORS, especially where credentials are enabled, to read cross-origin API data.",
        "sentinel_checks": "vibe_app_audit (wildcard, credentials, benign Origin reflection probe)",
        "fix": "Explicit origin allowlist validated server-side; avoid '*' with credentials and combine with SameSite/CSRF defenses.",
        "verify": "Confirm unknown Origin headers receive no Access-Control-Allow-Origin or credentials header.",
    },
    {
        "rank": "6",
        "name": "Client-side trust / logic duplication",
        "attacker_view": "Ignore React role checks and client-calculated prices by sending the API request directly with modified values.",
        "sentinel_checks": "vibe_app_audit (role/pricing markers in client code)",
        "fix": "Recompute totals and authorize actions on the server; treat client-supplied price/role fields as untrusted.",
        "verify": "Send direct API calls with altered client values and confirm the server rejects or recomputes them.",
    },
    {
        "rank": "7",
        "name": "File upload handling",
        "attacker_view": "Look for unvalidated upload forms/APIs that accept arbitrary content or predictable storage paths.",
        "sentinel_checks": "vibe_app_audit (upload form/endpoint indicators)",
        "fix": "Validate MIME/magic bytes and size, re-encode images, use random filenames and isolated storage.",
        "verify": "Confirm rejected file types/sizes and that uploaded objects are served inert from a separate origin.",
    },
    {
        "rank": "8",
        "name": "Verbose errors / debug mode left on",
        "attacker_view": "Trigger errors to harvest stack traces, SQL errors, framework debug pages and environment details.",
        "sentinel_checks": "vibe_app_audit (debug paths and error markers), rules/catalog.json",
        "fix": "Set DEBUG=False / production build, log details server-side, return generic client errors.",
        "verify": "Confirm production error responses contain no stack traces, SQL text or config values.",
    },
    {
        "rank": "9",
        "name": "Authentication implementation gaps",
        "attacker_view": "Target cleartext login, missing throttling, non-expiring/unsigned JWTs and insecure cookie flags.",
        "sentinel_checks": "auth_session_audit (cookie flags, JWT claims, login hygiene, reset indicators)",
        "fix": "HTTPS+HSTS, Secure/HttpOnly/SameSite cookies, short-lived rotatable tokens, MFA, rate limiting, single-use reset tokens.",
        "verify": "Inspect headers/tokens and test throttling and reset-token expiry in an authorized lab.",
    },
    {
        "rank": "10",
        "name": "Dependency / package risk",
        "attacker_view": "Read exposed package.json/lockfiles to match exact library versions against known public vulnerabilities.",
        "sentinel_checks": "vibe_app_audit (exposed manifests and outdated-version indicators), rules/catalog.json",
        "fix": "Patch dependencies, pin lockfiles, run SCA/dependency audits in CI and prune unused packages.",
        "verify": "Confirm manifests are not served publicly and CI dependency checks pass.",
    },
]


def scenario_for(finding: Finding) -> dict[str, str]:
    """Return attacker-view, detection and fix guidance for a finding category."""
    return CATEGORY_SCENARIOS.get(finding.category, DEFAULT_SCENARIO)
