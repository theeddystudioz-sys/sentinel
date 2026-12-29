"""Skill: Remediation Diff against a prior Sentinel JSON report."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..models import SkillResult
from .base import Skill, SkillSpec


def _key(item: dict[str, Any]) -> tuple[str, str]:
    return (str(item.get("target", "")), str(item.get("title", "")).lower())


class RemediationDiffSkill(Skill):
    spec = SkillSpec(
        name="remediation_diff",
        title="Remediation Diff",
        description="Compare current findings with a baseline JSON report to show fixed, remaining and new items.",
        category="reporting",
        parameters={
            "baseline_path": {"type": "string", "description": "Filename of a baseline JSON report inside output_dir"},
        },
        network_access=False,
    )

    def run(self, ctx, args: dict[str, Any]) -> SkillResult:
        name = args.get("baseline_path")
        if not name:
            return SkillResult(skill=self.spec.name, status="skipped", message="Provide baseline_path to compare reports")
        output_dir = ctx.config.output_dir.resolve()
        candidate = (output_dir / name).resolve()
        if output_dir not in candidate.parents or not candidate.is_file():
            return SkillResult(skill=self.spec.name, status="error",
                               message="Baseline report must be a JSON file inside output_dir")
        try:
            baseline = json.loads(candidate.read_text(encoding="utf-8"))
            base_keys = {_key(item) for item in baseline.get("findings", []) if isinstance(item, dict)}
        except (OSError, json.JSONDecodeError) as exc:
            return SkillResult(skill=self.spec.name, status="error", message=f"Could not read baseline: {exc}")
        current = {_key(f.to_dict()): f.to_dict() for f in ctx.findings}
        fixed = [{"target": t, "title": title} for t, title in sorted(base_keys - set(current))]
        new = [current[key] for key in sorted(set(current) - base_keys)]
        remaining = [current[key] for key in sorted(set(current) & base_keys)]
        return SkillResult(
            skill=self.spec.name,
            status="ok",
            data={"baseline": str(candidate), "fixed": fixed, "new": new, "remaining": remaining},
            message=f"Diff vs baseline: {len(fixed)} fixed, {len(new)} new, {len(remaining)} remaining",
        )
