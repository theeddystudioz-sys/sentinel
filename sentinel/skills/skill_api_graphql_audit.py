"""Skill: API Specification & GraphQL Introspection Audit (read-only)."""

from __future__ import annotations

import json
import re
from typing import Any

from ..models import Finding, SkillResult
from ..network import http_post_json, http_request
from .base import Skill, SkillSpec
from .web_helpers import web_targets

SPEC_PATHS = [
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/api-docs",
    "/api/openapi.json",
    "/swagger/v1/swagger.json",
    "/graphql",
    "/api/graphql",
    "/graphiql",
]

SENSITIVE_API_TOKENS = ("admin", "debug", "internal", "actuator", "config", "secret", "token", "key", "backup", "user", "auth")
HTTP_METHODS = ("get", "post", "put", "patch", "delete", "options")
INTROSPECTION_QUERY = "{ __schema { queryType { name } } }"


def _try_json(body: str) -> dict[str, Any]:
    try:
        parsed = json.loads(body)
        return parsed if isinstance(parsed, dict) else {}
    except (ValueError, TypeError):
        return {}


class ApiGraphqlAuditSkill(Skill):
    spec = SkillSpec(
        name="api_graphql_audit",
        title="API Specification & GraphQL Audit",
        description="Discover OpenAPI/Swagger specs, inventory endpoints and check read-only GraphQL introspection.",
        category="audit",
        parameters={
            "host": {"type": "string", "description": "Single authorized host"},
            "ports": {"type": "array", "description": "Web ports to inspect"},
            "paths": {"type": "array", "description": "Additional spec paths to probe"},
        },
    )

    def run(self, ctx, args: dict[str, Any]) -> SkillResult:
        paths = list(dict.fromkeys(SPEC_PATHS + [str(p) for p in args.get("paths", [])]))
        observations: dict[str, Any] = {}
        findings: list[Finding] = []
        seen_ids: set[str] = set()

        def add(finding: Finding) -> None:
            if finding.id not in seen_ids:
                seen_ids.add(finding.id)
                findings.append(finding)

        for host, port, scheme, target in web_targets(ctx, args):
            base = f"{host}:{port}"
            port_obs: dict[str, Any] = {"specs": [], "graphql": None, "endpoints": []}
            for path in paths:
                if ctx.cancel_requested():
                    break
                resp = http_request(
                    ctx.scope, target, path, scheme=scheme,
                    timeout=min(ctx.config.scan.timeout, 1.5),
                    max_bytes=min(ctx.config.scan.max_bytes, 131072),
                    max_redirects=ctx.config.scan.max_redirects,
                    proxy=ctx.config.proxy,
                )
                if resp.error.startswith("Redirect blocked by scope"):
                    ctx.audit.record("redirect_blocked", target=target.label, path=path, reason=resp.error)
                if resp.status != 200 or not resp.body.strip():
                    continue
                data = _try_json(resp.body)
                is_spec = bool(data.get("openapi") or data.get("swagger")) and isinstance(data.get("paths"), dict)
                if is_spec:
                    api_paths = data["paths"]
                    ops: list[dict[str, Any]] = []
                    sensitive: list[str] = []
                    for api_path, methods in api_paths.items():
                        if not isinstance(methods, dict):
                            continue
                        for method in methods:
                            if method.lower() not in HTTP_METHODS:
                                continue
                            ops.append({"method": method.upper(), "path": api_path})
                            if any(token in api_path.lower() for token in SENSITIVE_API_TOKENS):
                                sensitive.append(f"{method.upper()} {api_path}")
                    port_obs["specs"].append({"path": resp.final_url, "operations": len(ops), "sensitive": sensitive[:20]})
                    add(Finding(
                        id=f"api-spec-{host}-{port}-{path.replace('/', '_')}",
                        skill=self.spec.name,
                        target=f"{base}{path}",
                        title="OpenAPI/Swagger specification exposed",
                        severity="medium" if sensitive else "info",
                        category="api-exposure",
                        evidence=f"GET {resp.final_url} -> HTTP 200; {len(ops)} operation(s), {len(sensitive)} sensitive path(s).",
                        impact="Public API documentation reveals endpoints, methods and parameters that can accelerate targeted probing.",
                        remediation="Restrict API specs to authenticated/internal access in production unless intentionally published.",
                        confidence="high",
                    ))
                    for entry in sensitive[:10]:
                        method_only, api_path = entry.split(" ", 1)
                        add(Finding(
                            id=f"api-sensitive-{host}-{port}-{method_only.lower()}-{api_path.replace('/', '_')}",
                            skill=self.spec.name,
                            target=f"{base}{api_path}",
                            title=f"Sensitive API operation advertised: {method_only} {api_path}",
                            severity="high" if any(t in api_path.lower() for t in ("admin", "debug", "secret", "key", "config")) else "medium",
                            category="api-exposure",
                            evidence=f"Documented in {resp.final_url} as {entry}.",
                            impact="Administrative, debug or credential-related routes may be reachable without authorization.",
                            remediation="Enforce authentication and role-based authorization on every sensitive API route.",
                            confidence="low",
                        ))
                    idor_ops = [
                        f"{op['method']} {op['path']}" for op in ops
                        if re.search(r"\{(?:id|user_?id|order_?id|account_?id|doc_?id|record_?id)\}", op["path"], re.I)
                    ]
                    if idor_ops:
                        add(Finding(
                            id=f"api-idor-{host}-{port}-{path.replace('/', '_')}",
                            skill=self.spec.name,
                            target=f"{base}{path}",
                            title="Object-reference API routes in specification (verify IDOR protection)",
                            severity="low",
                            category="access-control",
                            evidence=f"Spec advertises {len(idor_ops)} object-ID route(s), e.g. {', '.join(idor_ops[:4])}.",
                            impact="Routes keyed only by object ID are vulnerable to IDOR if ownership is not checked server-side.",
                            remediation="Enforce owner/tenant checks on every object fetch and update, not just login checks.",
                            reproduction_steps=[
                                "With written authorization and two accounts, substitute another user's object ID in the documented route.",
                                "Confirm the server returns 403/404 rather than returning or modifying another user's record.",
                            ],
                            confidence="low",
                        ))
                    port_obs["endpoints"].extend(ops[:100])
                elif "graphql" in path.lower() and ("__schema" in resp.body or resp.headers.get("content-type", "").startswith("application/graphql")):
                    port_obs["graphql"] = resp.final_url
                    add(Finding(
                        id=f"graphql-endpoint-{host}-{port}-{path.replace('/', '_')}",
                        skill=self.spec.name,
                        target=f"{base}{path}",
                        title="GraphQL endpoint identified",
                        severity="info",
                        category="api-exposure",
                        evidence=f"GET {resp.final_url} -> HTTP 200 with GraphQL response.",
                        impact="GraphQL endpoints can expose schema and data if introspection or authorization is misconfigured.",
                        remediation="Disable introspection and enforce per-field authorization in production.",
                        confidence="medium",
                    ))

                if "graphql" in path.lower():
                    intro = http_post_json(
                        ctx.scope, target, path, {"query": INTROSPECTION_QUERY}, scheme=scheme,
                        timeout=min(ctx.config.scan.timeout, 1.5),
                        max_bytes=min(ctx.config.scan.max_bytes, 16384),
                        proxy=ctx.config.proxy,
                    )
                    intro_json = _try_json(intro.body)
                    if isinstance(intro_json.get("data"), dict) and "__schema" in intro_json["data"]:
                        port_obs["graphql"] = intro.final_url
                        add(Finding(
                            id=f"graphql-introspection-{host}-{port}-{path.replace('/', '_')}",
                            skill=self.spec.name,
                            target=f"{base}{path}",
                            title="GraphQL introspection enabled",
                            severity="medium",
                            category="api-exposure",
                            evidence=f"Read-only __schema query to {intro.final_url} returned schema metadata.",
                            impact="Introspection reveals the complete API schema, types and fields for further probing.",
                            remediation="Disable GraphQL introspection in production and require authentication for schema access.",
                            confidence="high",
                        ))
            observations[base] = port_obs
            ctx.set_list("api_specs", base, port_obs["endpoints"])

        return SkillResult(
            skill=self.spec.name,
            status="ok",
            data={"hosts": observations},
            findings=findings,
            message=f"Probed {len(observations)} web endpoint(s); {len(findings)} finding(s)",
        )
