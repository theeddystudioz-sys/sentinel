"""Shared execution context passed to every Sentinel skill."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..audit import AuditLog
from ..config import Config
from ..llm import BaseLLM
from ..models import Finding, SkillResult
from ..scope import ResolvedTarget, Scope, targets_within


@dataclass
class SkillContext:
    config: Config
    scope: Scope
    audit: AuditLog
    llm: BaseLLM | None = None
    state: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    skill_runs: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    live_writer: Any = None
    cancel: Any = None

    def cancel_requested(self) -> bool:
        return bool(self.cancel is not None and self.cancel.is_set())

    def validated_targets(self) -> list[ResolvedTarget]:
        """Return configured targets with all resolved IPs checked against scope."""
        return targets_within(self.scope, self.config.targets)

    def add_findings(self, findings: list[Finding]) -> None:
        seen_ids = {f.id for f in self.findings}
        seen_titles = {(f.target, f.title.lower()) for f in self.findings}
        for finding in findings:
            title_key = (finding.target, finding.title.lower())
            if finding.id in seen_ids or title_key in seen_titles:
                continue
            self.findings.append(finding)
            seen_ids.add(finding.id)
            seen_titles.add(title_key)
            self.audit.record("finding", id=finding.id, severity=finding.severity, target=finding.target, title=finding.title)

    def update_finding(self, finding_id: str, **fields: Any) -> bool:
        for finding in self.findings:
            if finding.id == finding_id:
                for key, value in fields.items():
                    setattr(finding, key, value)
                self.audit.record("finding_confirmed", id=finding_id)
                return True
        return False

    def record_run(self, result: SkillResult, args: dict[str, Any]) -> None:
        self.skill_runs.append({
            "skill": result.skill,
            "status": result.status,
            "message": result.message,
            "args": args,
            "findings": [f.to_dict() for f in result.findings],
            "data_summary": _summarize(result.data),
        })
        self.add_findings(result.findings)
        if self.live_writer is not None:
            self.live_writer.write(self)

    def get_list(self, key: str, target: str) -> list[Any]:
        return self.state.get(key, {}).get(target, [])

    def set_list(self, key: str, target: str, items: list[Any]) -> None:
        self.state.setdefault(key, {})[target] = items


def _summarize(data: dict[str, Any], max_items: int = 8) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in data.items():
        if isinstance(value, list):
            out[key] = value[:max_items]
        elif isinstance(value, dict):
            out[key] = {k: value[k] for k in list(value)[:max_items]}
        elif isinstance(value, str):
            out[key] = value[:2000]
        else:
            out[key] = value
    return out
