"""Pure Markdown/JSON rendering for Sentinel assessment results."""

from __future__ import annotations

import html
import json
import re
from pathlib import Path
from typing import Any

from .models import Finding, ScanResult
from .risk_narrative import VIBE_TOP10, path_for, scenario_for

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
            scenario = scenario_for(finding)
            if finding.impact:
                lines.append("**Impact**")
                lines.append("")
                lines.append(finding.impact)
                lines.append("")
            lines.append("**Attacker Perspective (why this matters)**")
            lines.append("")
            lines.append(scenario["attacker"])
            lines.append("")
            lines.append("**Detection / Monitoring**")
            lines.append("")
            lines.append(scenario["detection"])
            lines.append("")
            attack_path = path_for(finding)
            lines.append("**Attacker Path & Stop Points (conceptual — no exploitation steps)**")
            lines.append("")
            for idx, (stage, action, stop) in enumerate(attack_path["chain"], 1):
                lines.append(f"{idx}. **{stage}:** {action}")
                lines.append(f"   - **Stop here:** {stop}")
            lines.append("")
            lines.append("**Vulnerable vs Secure Pattern (defensive reference)**")
            lines.append("")
            lines.append("```text")
            lines.append("INSECURE (what to remove):")
            lines.append(attack_path["insecure"])
            lines.append("")
            lines.append("SECURE (what to implement):")
            lines.append(attack_path["secure"])
            lines.append("```")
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
    lines.append("## Owner Checklist — Top 10 Vibe-Coded App Weak Spots")
    lines.append("")
    lines.append("Where attackers most often look in fast-shipped AI-generated apps, what to check,"
                 " and how to verify the fix. This is defensive guidance for authorized assessments.")
    lines.append("")
    lines.append("> Each finding above includes a conceptual **Attacker Path & Stop Points** chain and a"
                 " **Vulnerable vs Secure Pattern** reference. Sentinel never executes exploits or"
                 " modifies the target — it maps the route an attacker would take so you can block"
                 " each stage with a concrete control.")
    lines.append("")
    for item in VIBE_TOP10:
        lines.append(f"### {item['rank']}. {item['name']}")
        lines.append("")
        lines.append(f"- **Attacker mindset:** {item['attacker_view']}")
        lines.append(f"- **Sentinel checks:** {item['sentinel_checks']}")
        lines.append(f"- **Where to fix:** {item['fix']}")
        lines.append(f"- **Verify the fix:** {item['verify']}")
        lines.append("")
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


def render_html(result: ScanResult) -> str:
    """Render a self-contained, printable HTML disclosure report (no external assets)."""
    e = html.escape
    counts = result.summary.get("by_severity", {})
    findings_html: list[str] = []
    for idx, finding in enumerate(result.sorted_findings(), 1):
        sev = e(finding.severity)
        parts = [
            f'<div class="finding {sev}"><h3>{idx}. {e(finding.title)} <span class="badge {sev}">{sev}</span>'
            + (' <span class="confirmed">CONFIRMED</span>' if finding.confirmed else "") + "</h3>",
            f'<p class="meta">ID: <code>{e(finding.id)}</code> · Target: <code>{e(finding.target)}</code> '
            f'· Skill: <code>{e(finding.skill)}</code> · Category: {e(finding.category)} '
            f'· Confidence: {e(finding.confidence)}</p>',
            f'<pre>{e(finding.evidence[:2000])}</pre>',
        ]
        scenario = scenario_for(finding)
        if finding.impact:
            parts.append(f"<p><strong>Impact:</strong> {e(finding.impact)}</p>")
        parts.append(f"<p><strong>Attacker Perspective (why this matters):</strong> {e(scenario['attacker'])}</p>")
        parts.append(f"<p><strong>Detection / Monitoring:</strong> {e(scenario['detection'])}</p>")
        path = path_for(finding)
        chain_items = "".join(
            f"<li><strong>{e(stage)}:</strong> {e(action)} <em>Stop here:</em> {e(stop)}</li>"
            for stage, action, stop in path["chain"]
        )
        parts.append("<p><strong>Attacker Path &amp; Stop Points (conceptual):</strong></p><ol>" + chain_items + "</ol>")
        parts.append(
            "<p><strong>Vulnerable vs Secure Pattern (defensive reference):</strong></p>"
            f"<pre>INSECURE (what to remove):\n{e(path['insecure'])}\n\nSECURE (what to implement):\n{e(path['secure'])}</pre>"
        )
        if finding.reproduction_steps:
            parts.append("<p><strong>Reproduction (authorized testing only):</strong></p><ol>"
                         + "".join(f"<li>{e(step)}</li>" for step in finding.reproduction_steps) + "</ol>")
        parts.append(f"<p><strong>Remediation:</strong> {e(finding.remediation)}</p>")
        if finding.references:
            parts.append("<p><strong>References:</strong> " + ", ".join(e(ref) for ref in finding.references) + "</p>")
        parts.append("</div>")
        findings_html.append("".join(parts))
    run_rows: list[str] = []
    for run in result.skill_runs:
        note = str(run.get("message") or f"{len(run.get('findings', []))} finding(s)")[:160]
        run_rows.append(
            f"<tr><td><code>{e(run.get('skill', '?'))}</code></td><td>{e(run.get('status', '?'))}</td>"
            f"<td>{e(note)}</td></tr>"
        )
    runs = "".join(run_rows)
    errors = "".join(f"<li>{e(err)}</li>" for err in result.errors)
    confirmation = (
        "Authorized non-destructive impact validation was included where enabled; no exploitation, "
        "brute-forcing, data modification or persistence was performed."
        if any(r.get("skill") == "poc_validation" and r.get("status") == "ok" for r in result.skill_runs)
        else "Reconnaissance and configuration assessment only. No credential testing or exploitation was performed."
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(result.agent)} Assessment Report</title>
<style>
 body{{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#0d1117;color:#e6edf3;max-width:960px;margin:0 auto;padding:28px;line-height:1.55}}
 h1{{color:#58a6ff;margin:0 0 6px}} h2{{border-bottom:1px solid #30363d;padding-bottom:6px;margin-top:32px;font-size:18px}}
 h3{{margin:0 0 8px;font-size:15px}} .sub{{color:#8b949e;font-size:12px}} code{{font-family:ui-monospace,Consolas,monospace;font-size:12px}}
 .meta{{color:#8b949e;font-size:12px;margin:0 0 10px}} pre{{background:#161b22;border:1px solid #30363d;border-radius:6px;padding:10px;white-space:pre-wrap;word-break:break-word;font-size:12px}}
 table{{width:100%;border-collapse:collapse;font-size:13px}} th,td{{text-align:left;padding:7px 10px;border-bottom:1px solid #30363d}}
 th{{color:#8b949e;font-size:11px;text-transform:uppercase}} .finding{{background:#161b22;border:1px solid #30363d;border-left:4px solid #58a6ff;border-radius:8px;padding:16px;margin:14px 0}}
 .finding.critical{{border-left-color:#f85149}}.finding.high{{border-left-color:#ffa657}}.finding.medium{{border-left-color:#e3b341}}.finding.low{{border-left-color:#79c0ff}}
 .badge{{font-size:10px;padding:2px 7px;border-radius:4px;text-transform:uppercase;vertical-align:middle}}
 .badge.critical{{background:#5a1e1e;color:#ff7b72}}.badge.high{{background:#5c2d13;color:#ffa657}}
 .badge.medium{{background:#5c4a12;color:#e3b341}}.badge.low{{background:#12304a;color:#79c0ff}}.badge.info{{background:#21262d;color:#8b949e}}
 .confirmed{{color:#3fb950;font-weight:700;font-size:11px}} footer{{color:#8b949e;font-size:11px;margin-top:30px;border-top:1px solid #30363d;padding-top:12px}}
 @media print{{body{{background:#fff;color:#111}}pre,.finding,th{{background:#f6f8fa}}}}
</style></head><body>
<h1>{e(result.agent)} Assessment Report</h1>
<div class="sub">{e(result.agent)} v{e(result.version)} · Mode: {e(result.mode)} · Started: {e(result.started_at)} · Finished: {e(result.finished_at)} · Overall risk: {e(str(result.summary.get('overall_risk', 'unknown')).upper())}</div>
<h2>Authorized Scope</h2>
<ul>
 <li>Allowed: {e(', '.join(str(x) for x in result.scope.get('allow', [])) or '(none)')}</li>
 <li>Denied: {e(', '.join(str(x) for x in result.scope.get('deny', [])) or '(none)')}</li>
 <li>Allowed ports: {e(', '.join(str(x) for x in result.scope.get('allowed_ports', [])) or 'all')}</li>
 <li>Targets assessed: {e(', '.join(result.targets) or '(none)')}</li>
</ul>
<h2>Executive Summary</h2>
<p>{e(result.executive_summary) if result.executive_summary else 'Sentinel completed ' + str(len(result.skill_runs)) + ' skill run(s) across ' + str(len(result.targets)) + ' target(s) and recorded ' + str(len(result.findings)) + ' finding(s).'}</p>
<table><tr><th>Severity</th><th>Count</th></tr>
{''.join(f'<tr><td>{e(level.title())}</td><td>{counts.get(level, 0)}</td></tr>' for level in ('critical', 'high', 'medium', 'low', 'info'))}
</table>
<h2>Findings</h2>
{''.join(findings_html) if findings_html else '<p>No findings recorded by the enabled skills. This is not a guarantee of security.</p>'}
<h2>Skill Activity Log</h2>
<table><tr><th>Skill</th><th>Status</th><th>Message / Findings</th></tr>{runs}</table>
{f'<h2>Errors</h2><ul>{errors}</ul>' if errors else ''}
<h2>Owner Checklist — Top 10 Vibe-Coded App Weak Spots</h2>
<p class="sub">Where attackers most often look in fast-shipped AI-generated apps, what to check, and how to verify the fix (authorized assessments only).</p>
<p><em>Each finding above includes a conceptual <strong>Attacker Path &amp; Stop Points</strong> chain and a <strong>Vulnerable vs Secure Pattern</strong> reference. Sentinel never executes exploits or modifies the target — it maps the route so you can block each stage.</em></p>
{''.join(
    f'<div class="finding"><h3>{e(item["rank"])}. {e(item["name"])}</h3>'
    f'<p><strong>Attacker mindset:</strong> {e(item["attacker_view"])}</p>'
    f'<p><strong>Sentinel checks:</strong> {e(item["sentinel_checks"])}</p>'
    f'<p><strong>Where to fix:</strong> {e(item["fix"])}</p>'
    f'<p><strong>Verify the fix:</strong> {e(item["verify"])}</p></div>'
    for item in VIBE_TOP10
)}
<footer>{e(confirmation)} Verify findings manually before remediation. Audit trail: <code>{e(result.audit_path)}</code></footer>
</body></html>"""


def render_sarif(result: ScanResult) -> dict[str, Any]:
    """Render findings as SARIF 2.1.0 for VS Code / GitHub Code Scanning."""
    levels = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    rules: list[dict[str, Any]] = []
    seen_rules: set[str] = set()
    results: list[dict[str, Any]] = []
    for finding in result.sorted_findings():
        scenario = scenario_for(finding)
        path = path_for(finding)
        if finding.id not in seen_rules:
            seen_rules.add(finding.id)
            rules.append({
                "id": finding.id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "properties": {
                    "severity": finding.severity,
                    "category": finding.category,
                    "skill": finding.skill,
                },
            })
        results.append({
            "ruleId": finding.id,
            "level": levels.get(finding.severity, "note"),
            "message": {"text": finding.title + (". " + finding.impact if finding.impact else "")},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.target},
                    "region": {"startLine": 1},
                }
            }],
            "properties": {
                "severity": finding.severity,
                "confirmed": finding.confirmed,
                "skill": finding.skill,
                "category": finding.category,
                "evidence": finding.evidence,
                "remediation": finding.remediation,
                "reproduction_steps": finding.reproduction_steps,
                "attacker_scenario": scenario["attacker"],
                "detection": scenario["detection"],
                "attacker_path": [
                    {"stage": stage, "attacker_action": action, "stop_point": stop}
                    for stage, action, stop in path["chain"]
                ],
                "insecure_pattern": path["insecure"],
                "secure_pattern": path["secure"],
            },
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": result.agent,
                    "version": result.version,
                    "informationUri": "https://github.com/theeddystudioz-sys/sentinel",
                    "rules": rules,
                }
            },
            "results": results,
            "properties": {
                "summary": result.summary,
                "targets": result.targets,
                "mode": result.mode,
            },
        }],
    }


def write_export_reports(result: ScanResult, output_dir: Path, *, stamp: str) -> tuple[Path, Path]:
    """Write HTML and SARIF exports alongside Markdown/JSON reports."""
    output_dir.mkdir(parents=True, exist_ok=True)
    html_path = output_dir / f"{stamp}.html"
    sarif_path = output_dir / f"{stamp}.sarif"
    html_path.write_text(render_html(result), encoding="utf-8")
    sarif_path.write_text(json.dumps(render_sarif(result), indent=2, ensure_ascii=False), encoding="utf-8")
    return html_path, sarif_path
