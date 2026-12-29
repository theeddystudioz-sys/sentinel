"""Pure Markdown/JSON rendering for Sentinel assessment results."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .models import ScanResult

SEVERITY_EMOJI = {
    "critical": "[CRITICAL]",
    "high": "[HIGH]",
    "medium": "[MEDIUM]",
    "low": "[LOW]",
    "info": "[INFO]",
}


def _md_cell(value: Any) -> str:
    """Keep table cell content from breaking Markdown table columns."""
    return str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _code_fence(text: str) -> str:
    """Choose a backtick fence longer than any backtick run inside text."""
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def compute_summary(result: ScanResult) -> dict[str, Any]:
    counts = {level: 0 for level in SEVERITY_EMOJI}
    for finding in result.findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    risk = "low"
    if counts["critical"]:
        risk = "critical"
    elif counts["high"]:
        risk = "high"
    elif counts["medium"]:
        risk = "medium"
    elif counts["low"]:
        risk = "low"
    return {
        "total_findings": len(result.findings),
        "by_severity": counts,
        "overall_risk": risk,
        "skills_executed": len(result.skill_runs),
    }


def render_markdown(result: ScanResult) -> str:
    lines: list[str] = []
    lines.append(f"# {result.agent} Assessment Report")
    lines.append("")
    lines.append(f"- **Agent:** {result.agent} v{result.version}")
    lines.append(f"- **Mode:** {result.mode}")
    lines.append(f"- **Started:** {result.started_at}")
    lines.append(f"- **Finished:** {result.finished_at}")
    lines.append(f"- **Overall risk:** {result.summary.get('overall_risk', 'unknown').upper()}")
    lines.append("- **Authorization:** Confirmed via `scope.authorization_ack` in config")
    engagement = result.engagement or {}
    if engagement.get("client_name") or engagement.get("reference"):
        lines.append(f"- **Client / Engagement:** {engagement.get('client_name') or 'n/a'} — {engagement.get('reference') or 'n/a'}")
        lines.append(f"- **Written authorization recorded:** {bool(engagement.get('written_authorization'))}")
    lines.append("")
    lines.append("## Authorized Scope")
    lines.append("")
    lines.append(f"- Allowed: {', '.join(str(x) for x in result.scope.get('allow', [])) or '(none)'}")
    lines.append(f"- Denied: {', '.join(str(x) for x in result.scope.get('deny', [])) or '(none)'}")
    lines.append(f"- Allowed ports: {', '.join(str(x) for x in result.scope.get('allowed_ports', [])) or 'all'}")
    lines.append(f"- Targets assessed: {', '.join(result.targets) or '(none)'}")
    lines.append("")
    counts = result.summary.get("by_severity", {})
    lines.append("## Executive Summary")
    lines.append("")
    if result.executive_summary:
        lines.append(result.executive_summary)
    else:
        lines.append(
            f"Sentinel completed {len(result.skill_runs)} skill run(s) across "
            f"{len(result.targets)} target(s) and recorded {len(result.findings)} finding(s): "
            + ", ".join(f"{v} {k}" for k, v in counts.items() if v)
            + "."
        )
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("| --- | ---: |")
    for level in ("critical", "high", "medium", "low", "info"):
        lines.append(f"| {level.title()} | {counts.get(level, 0)} |")
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    if not result.findings:
        lines.append("No findings recorded by the enabled skills. This is not a guarantee of security.")
    else:
        for idx, finding in enumerate(result.sorted_findings(), 1):
            lines.append(f"### {idx}. {finding.title} — {SEVERITY_EMOJI.get(finding.severity, '[INFO]')}")
            lines.append("")
            lines.append(f"- **ID:** `{finding.id}`")
            lines.append(f"- **Target:** `{finding.target}`")
            lines.append(f"- **Skill:** `{finding.skill}`")
            lines.append(f"- **Category:** {finding.category}")
            lines.append(f"- **Confidence:** {finding.confidence}")
            if finding.confirmed:
                lines.append("- **Impact confirmed:** Yes (non-destructive validation)")
            if finding.cve:
                lines.append(f"- **CVE/Advisory:** {finding.cve}")
            lines.append("")
            lines.append("**Evidence**")
            lines.append("")
            evidence = finding.evidence[:1500]
            fence = _code_fence(evidence)
            lines.append(f"{fence}text")
            lines.append(evidence)
            lines.append(fence)
            lines.append("")
            if finding.impact:
                lines.append("**Impact**")
                lines.append("")
                lines.append(finding.impact)
                lines.append("")
            if finding.reproduction_steps:
                lines.append("**Reproduction (authorized testing only)**")
                lines.append("")
                for step in finding.reproduction_steps:
                    lines.append(f"1. {step}")
                lines.append("")
            lines.append("**Remediation**")
            lines.append("")
            lines.append(finding.remediation)
            lines.append("")
            if finding.references:
                lines.append("**References**")
                lines.append("")
                for ref in finding.references:
                    lines.append(f"- {ref}")
                lines.append("")
    lines.append("## Skill Activity Log")
    lines.append("")
    lines.append("| Skill | Status | Message / Findings |")
    lines.append("| --- | --- | --- |")
    for run in result.skill_runs:
        note = run.get("message") or f"{len(run.get('findings', []))} finding(s)"
        lines.append(
            f"| `{_md_cell(run.get('skill', '?'))}` | {_md_cell(run.get('status', '?'))} "
            f"| {_md_cell(str(note)[:160])} |"
        )
    lines.append("")
    if result.errors:
        lines.append("## Errors")
        lines.append("")
        for err in result.errors:
            lines.append(f"- {err}")
        lines.append("")
    if result.audit_path:
        lines.append(f"Audit trail: `{result.audit_path}`")
        lines.append("")
    poc_ran = any(
        run.get("skill") == "poc_validation" and run.get("status") == "ok"
        for run in result.skill_runs
    )
    note = (
        "*Authorized non-destructive impact validation was included where enabled; no exploitation, "
        "brute-forcing, data modification or persistence was performed.*"
        if poc_ran else
        "*Reconnaissance and configuration assessment only. No credential testing or exploitation was performed.*"
    )
    lines.append("---")
    lines.append(note + " Verify findings manually before remediation.")
    lines.append("")
    return "\n".join(lines)


def write_reports(result: ScanResult, output_dir: Path, *, stamp: str) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    md_path = output_dir / f"{stamp}.md"
    json_path = output_dir / f"{stamp}.json"
    md_path.write_text(render_markdown(result), encoding="utf-8")
    json_path.write_text(json.dumps(result.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    return md_path, json_path
