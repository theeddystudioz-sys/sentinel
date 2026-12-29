"""Skill: Report Writer / Executive Summary (disclosure-ready Markdown + JSON)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from ..llm import extract_json
from ..models import SkillResult
from ..report import compute_summary, write_export_reports, write_reports
from ..scope import summarize_scope
from .base import Skill, SkillSpec


class ReportWriterSkill(Skill):
    spec = SkillSpec(
        name="report_writer",
        title="Report Writer / Executive Summary",
        description="Compile findings, evidence, impact and remediation into Markdown + JSON disclosure reports.",
        category="reporting",
        parameters={
            "write_files": {"type": "boolean", "description": "Write report files into output_dir"},
            "stamp": {"type": "string", "description": "Filename timestamp stamp"},
        },
        network_access=False,
    )

    def run(self, ctx, args: dict[str, Any]) -> SkillResult:
        from ..models import ScanResult

        now = datetime.now(timezone.utc).isoformat()
        result = ScanResult(
            started_at=str(ctx.state.get("started_at", now)),
            finished_at=now,
            mode=str(ctx.state.get("mode", "offline")),
            scope=summarize_scope(ctx.scope),
            engagement={
                "client_name": ctx.config.engagement.client_name,
                "reference": ctx.config.engagement.reference,
                "written_authorization": ctx.config.engagement.written_authorization,
            },
            targets=list(ctx.config.targets),
            findings=list(ctx.findings),
            skill_runs=list(ctx.skill_runs),
            errors=list(ctx.errors),
            audit_path=str(ctx.audit.path),
        )
        result.summary = compute_summary(result)

        contacts = ctx.state.get("disclosure_contacts", [])
        counts = result.summary["by_severity"]
        confirmed = sum(1 for f in result.findings if f.confirmed)
        parts = [
            f"Sentinel assessed {len(result.targets)} authorized target(s) "
            f"using {len(result.skill_runs)} skill run(s) and recorded "
            f"{result.summary['total_findings']} finding(s) "
            f"({', '.join(f'{v} {k}' for k, v in counts.items() if v) or 'none'}), "
            f"including {confirmed} confirmed-impact item(s).",
        ]
        if ctx.config.engagement.client_name:
            parts.append(f"Engagement: {ctx.config.engagement.client_name} "
                         f"(ref: {ctx.config.engagement.reference or 'n/a'}).")
        if contacts:
            parts.append(f"security.txt contact(s) discovered: {', '.join(contacts[:3])}.")

        if ctx.llm and getattr(ctx.llm, "mode", "offline") == "llm" and ctx.llm.available:
            try:
                briefing = "\n".join(
                    f"- [{f.severity}] {'CONFIRMED ' if f.confirmed else ''}{f.title} ({f.target})"
                    for f in result.sorted_findings()[:25]
                ) or "- No findings"
                response = ctx.llm.complete(
                    "You write concise executive summaries for authorized security assessment reports. "
                    "Return JSON only: {\"summary\": \"<2-4 sentences>\"}. Do not invent findings.",
                    [{"role": "user", "content": f"Targets: {result.targets}\nFindings:\n{briefing}"}],
                )
                summary_text = str(extract_json(response).get("summary", "")).strip()
                if summary_text:
                    parts.append(summary_text)
            except Exception as exc:  # noqa: BLE001 - deterministic summary is always available
                ctx.errors.append(f"LLM summary unavailable: {type(exc).__name__}: {exc}")
        result.executive_summary = "\n\n".join(parts)

        from ..report import render_markdown
        markdown = render_markdown(result)
        paths: dict[str, str] = {}
        if args.get("write_files", True):
            stamp = str(args.get("stamp") or datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S"))
            md_path, json_path = write_reports(result, ctx.config.output_dir, stamp=stamp)
            html_path, sarif_path = write_export_reports(result, ctx.config.output_dir, stamp=stamp)
            paths = {
                "markdown": str(md_path), "json": str(json_path),
                "html": str(html_path), "sarif": str(sarif_path),
            }
        ctx.state["final_result"] = result
        return SkillResult(
            skill=self.spec.name,
            status="ok",
            data={**paths, "report_markdown": markdown},
            message=f"Report compiled with {result.summary['total_findings']} finding(s)",
        )
