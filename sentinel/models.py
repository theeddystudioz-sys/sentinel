"""Shared data models for Sentinel skills and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from . import __version__

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    id: str
    skill: str
    target: str
    title: str
    severity: str
    category: str
    evidence: str
    remediation: str
    confidence: str = "medium"
    cve: str = ""
    confirmed: bool = False
    impact: str = ""
    reproduction_steps: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SkillResult:
    skill: str
    status: str = "ok"  # ok | skipped | error
    data: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "skill": self.skill,
            "status": self.status,
            "message": self.message,
            "data": self.data,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class ScanResult:
    started_at: str
    finished_at: str = ""
    agent: str = "Sentinel"
    version: str = __version__
    mode: str = "offline"
    scope: dict[str, Any] = field(default_factory=dict)
    engagement: dict[str, Any] = field(default_factory=dict)
    targets: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    skill_runs: list[dict[str, Any]] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    executive_summary: str = ""
    errors: list[str] = field(default_factory=list)
    audit_path: str = ""

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.target, f.title))

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["findings"] = [f.to_dict() for f in self.sorted_findings()]
        return data
