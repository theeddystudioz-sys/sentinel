"""Skill: Secret Exposure Scanner (redacted pattern matching on fetched bodies)."""

from __future__ import annotations

import re
from typing import Any

from ..models import Finding, SkillResult
from .base import Skill, SkillSpec

PATTERNS = [
    ("AWS Access Key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "critical",
     "Rotate the exposed AWS key immediately, audit CloudTrail for misuse, and remove it from public content."),
    ("GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b"), "critical",
     "Revoke the token in GitHub settings and remove it from the response/source."),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "critical",
     "Remove the private key from the web root and rotate the corresponding keypair/certificate."),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "high",
     "Restrict and rotate the Google API key and remove it from public content."),
    ("JWT (JSON Web Token)", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "medium",
     "Ensure no live session/admin JWT is committed or exposed; rotate signing secrets if needed."),
    ("Credential Assignment", re.compile(r"(?i)\b(?:db_password|api_key|secret_key|access_token)\s*[:=]\s*['\"]?([A-Za-z0-9_\-/+=]{8,})"), "high",
     "Remove hardcoded credentials, store secrets in a vault/env file outside the web root, and rotate them."),
]


def _redact(value: str) -> str:
    return value[:4] + "***REDACTED***" if len(value) > 4 else "***REDACTED***"


class SecretExposureSkill(Skill):
    spec = SkillSpec(
        name="secret_exposure",
        title="Secret Exposure Scanner",
        description="Detect leaked API keys, private keys and credential patterns in already-fetched HTTP bodies (redacted).",
        category="analysis",
        parameters={
            "host": {"type": "string", "description": "Limit to one authorized host"},
        },
        network_access=False,
    )

    def run(self, ctx, args: dict[str, Any]) -> SkillResult:
        bodies: dict[str, str] = ctx.state.get("http_bodies", {})
        findings: list[Finding] = []
        matches: list[dict[str, Any]] = []
        for key, body in bodies.items():
            if "host" in args and not key.startswith(args["host"]):
                continue
            for label, pattern, severity, remediation in PATTERNS:
                for match in pattern.finditer(body):
                    value = match.group(0)
                    redacted = _redact(value)
                    finding_id = f"secret-{label.replace(' ', '_').lower()}-{key}-{hash(value) & 0xFFFFFFFF:x}"
                    findings.append(Finding(
                        id=finding_id,
                        skill=self.spec.name,
                        target=key,
                        title=f"Potential {label} exposed in HTTP response",
                        severity=severity,
                        category="secret-exposure",
                        confidence="medium",
                        evidence=f"Pattern '{label}' matched in response from {key}: {redacted}",
                        impact="Exposed secrets may allow direct authentication to cloud, code or application resources.",
                        remediation=remediation,
                    ))
                    matches.append({"target": key, "type": label, "redacted": redacted})
                    break  # one match per pattern per response
        return SkillResult(
            skill=self.spec.name,
            status="ok",
            data={"matches": matches},
            findings=findings,
            message=f"Scanned {len(bodies)} response bodies; {len(findings)} indicator(s)",
        )
