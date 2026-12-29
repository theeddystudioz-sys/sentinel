"""Localhost-only web interface for Sentinel (stdlib only).

Launch with ``python run.py ui`` and open the printed URL in a browser.
The UI builds a config from the form, enforces the same authorization and
scope checks as the CLI, and streams live skill activity and findings.
"""

from __future__ import annotations

import json
import re
import secrets
import threading
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .agent import SentinelAgent
from .config import AUTHORIZATION_PHRASE, DEFAULT_PORTS, DEFAULT_SKILLS, ROOT_DIR, Config
from .errors import ScopeError
from .scope import Scope, summarize_scope, targets_within

MAX_BODY_BYTES = 65536
REPORT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*\.(?:md|json|jsonl|html|sarif)$")

SCAN_PROFILES: dict[str, dict[str, Any]] = {
    "vibe_web": {
        "label": "Vibe-coded web app (recommended)",
        "ports": "80,443,8080,8443", "full_ports": False, "workers": 8, "timeout": 2.0,
    },
    "quick_website": {
        "label": "Quick website",
        "ports": "80,443", "full_ports": False, "workers": 8, "timeout": 2.0,
    },
    "internal_host": {
        "label": "Internal host (25 default ports)",
        "ports": "", "full_ports": False, "workers": 12, "timeout": 2.0,
    },
    "full_audit": {
        "label": "Full audit (1-65535 sweep)",
        "ports": "", "full_ports": True, "workers": 16, "timeout": 1.5,
    },
    "polite": {
        "label": "Polite / low-noise",
        "ports": "80,443", "full_ports": False, "workers": 2, "timeout": 3.0,
    },
}

UI_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sentinel — Authorized Assessment Console</title>
<style>
 :root{--bg:#0d1117;--panel:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e;--blue:#58a6ff;--green:#3fb950;--red:#f85149}
 *{box-sizing:border-box}
 body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--bg);color:var(--text);margin:0;padding:20px 24px;line-height:1.45}
 header{display:flex;align-items:baseline;gap:14px;flex-wrap:wrap;border-bottom:1px solid var(--border);padding-bottom:14px;margin-bottom:18px}
 h1{color:var(--blue);margin:0;font-size:24px;letter-spacing:.3px}
 .sub{color:var(--muted);font-size:12px}
 .pill{margin-left:auto;font-size:11px;padding:3px 9px;border-radius:99px;background:#12304a;color:var(--blue);border:1px solid #1f4b70}
 .grid{display:grid;grid-template-columns:minmax(320px,420px) minmax(0,1fr);gap:18px;align-items:start}
 @media(max-width:900px){.grid{grid-template-columns:1fr}}
 .panel{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:16px 18px;margin-bottom:16px}
 h2{font-size:14px;text-transform:uppercase;letter-spacing:.7px;color:var(--muted);margin:0 0 14px}
 h3{font-size:13px;margin:18px 0 8px;color:var(--text)}
 label{display:block;font-size:12px;color:var(--muted);margin:10px 0 4px}
 input[type=text],input[type=password],textarea,select{width:100%;background:var(--bg);border:1px solid var(--border);color:var(--text);
   border-radius:6px;padding:8px 10px;font:13px/1.4 ui-monospace,Consolas,monospace;outline:none}
 textarea{resize:vertical;min-height:62px}
 input:focus,textarea:focus,select:focus{border-color:var(--blue)}
 .check{display:flex;gap:9px;align-items:flex-start;margin:10px 0;font-size:13px;color:var(--text);cursor:pointer}
 .check input{margin-top:3px;width:15px;height:15px;accent-color:var(--blue);flex:none}
 .ack{border:1px solid #5c2d13;background:#2a1a10;border-radius:7px;padding:10px 12px;margin:12px 0}
 .ack .check{margin:0}
 .warn{font-size:12px;color:#ffa657;margin:0 0 8px}
 .row{display:flex;gap:10px}.row>*{flex:1}
 details{margin-top:12px;border-top:1px solid var(--border);padding-top:10px}
 summary{cursor:pointer;font-size:12px;color:var(--blue);user-select:none}
 .skills{display:grid;grid-template-columns:1fr 1fr;gap:2px 10px;margin-top:8px}
 .skills .check{margin:3px 0;font-size:11px;color:var(--muted)}
 .btn{background:#238636;color:#fff;border:1px solid #2ea043;border-radius:6px;padding:9px 14px;font-size:13px;font-weight:600;cursor:pointer}
 .btn:hover:not(:disabled){background:#2ea043}
 .btn.sec{background:#21262d;border-color:var(--border);color:var(--text)}
 .btn.sec:hover:not(:disabled){background:#30363d}
 .btn:disabled{opacity:.45;cursor:not-allowed}
 .actions{display:flex;gap:10px;margin-top:16px}
 .msg{margin-top:12px;padding:9px 11px;border-radius:6px;font-size:12px;white-space:pre-wrap;display:none}
 .msg.ok{display:block;background:#10261a;border:1px solid #1f4b30;color:#7ee787}
 .msg.err{display:block;background:#2d1416;border:1px solid #5a1e1e;color:#ff7b72}
 .cards{display:flex;gap:10px;flex-wrap:wrap;margin:12px 0 16px}
 .card{background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:10px 14px;min-width:105px}
 .card b{display:block;font-size:21px}.card span{font-size:11px;color:var(--muted)}
 .bar{height:6px;background:#21262d;border-radius:4px;overflow:hidden;margin:8px 0 14px}
 .bar>i{display:block;height:100%;background:var(--blue);transition:width .3s;width:0}
 table{width:100%;border-collapse:collapse;background:var(--bg);border:1px solid var(--border);border-radius:8px;overflow:hidden;font-size:12px}
 th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);vertical-align:top}
 th{background:#21262d;color:var(--muted);font-size:10px;text-transform:uppercase;letter-spacing:.5px}
 .sev{font-weight:700;padding:2px 7px;border-radius:4px;font-size:10px;text-transform:uppercase}
 .critical{background:#5a1e1e;color:#ff7b72}.high{background:#5c2d13;color:#ffa657}
 .medium{background:#5c4a12;color:#e3b341}.low{background:#12304a;color:#79c0ff}.info{background:#21262d;color:var(--muted)}
 .confirmed{color:var(--green);font-weight:700}
 .muted{color:var(--muted)}
 pre{background:var(--panel);border:1px solid var(--border);border-radius:5px;padding:7px;white-space:pre-wrap;
   max-height:140px;overflow:auto;font-size:11px;margin:0}
 code{font-family:ui-monospace,Consolas,monospace;font-size:11px}
 a{color:var(--blue);text-decoration:none}a:hover{text-decoration:underline}
 .links{display:flex;gap:14px;flex-wrap:wrap;margin-top:8px;font-size:12px}
 .status{font-size:12px;color:var(--muted)}
</style></head><body>
<header>
 <h1>Sentinel</h1>
 <div class="sub">Authorized Security Assessment Console</div>
 <span class="pill">LOCALHOST ONLY · 127.0.0.1</span>
</header>
<div class="grid">
 <div>
  <div class="panel">
   <h2>New Assessment</h2>
   <p class="warn">Only assess systems you own or have written permission to test. Sentinel refuses to run without the acknowledgement below.</p>
   <label for="profile">Scan profile</label>
   <select id="profile"></select>
   <label for="targets">Target(s) — IP, hostname, URL or host:port (one per line)</label>
   <textarea id="targets" placeholder="https://yourdomain.com"></textarea>
   <div class="ack">
    <label class="check"><input type="checkbox" id="authorized">
     <span>I AM AUTHORIZED to test the target(s) listed above. This sets <code>scope.authorization_ack</code>.</span></label>
   </div>
   <div class="actions">
    <button class="btn sec" id="btn-scope" type="button">Check Scope</button>
    <button class="btn" id="btn-start" type="button" disabled>Start Assessment</button>
    <button class="btn sec" id="btn-cancel" type="button" disabled>Stop</button>
   </div>
   <div id="form-msg" class="msg"></div>
   <details>
    <summary>Scope, ports, skills &amp; options</summary>
    <label for="extra-allow">Additional allowed hosts / CIDRs / wildcards (optional)</label>
    <textarea id="extra-allow" placeholder="192.168.56.0/24&#10;*.yourdomain.com"></textarea>
    <label for="deny">Deny list (optional — always wins)</label>
    <textarea id="deny" placeholder="192.168.56.1"></textarea>
    <label for="ports">Allowed ports (blank = 25 common ports; supports ranges like 8000-8090)</label>
    <input type="text" id="ports" placeholder="80,443,8080,8443">
    <label class="check"><input type="checkbox" id="full-ports"> Full 1–65535 TCP port sweep (slower)</label>
    <div class="row">
     <div><label for="workers">Concurrency (workers)</label><input type="text" id="workers" value="8"></div>
     <div><label for="timeout">Timeout (seconds)</label><input type="text" id="timeout" value="2.0"></div>
    </div>
    <label for="mode">Execution mode</label>
    <select id="mode"><option value="offline">Offline (deterministic pipeline)</option><option value="llm">LLM-driven (OpenAI-compatible)</option></select>
    <h3>Enabled skills</h3>
    <div class="skills" id="skills"></div>
    <h3>Opt-in capabilities</h3>
    <label class="check"><input type="checkbox" id="external"> Allow external advisory lookups (NVD / OSV / CT / Wayback)</label>
    <label class="check"><input type="checkbox" id="poc"> Allow non-destructive impact validation (PoC)</label>
    <div class="row">
     <div><label for="client">Client name (PoC)</label><input type="text" id="client" placeholder="Acme Ltd"></div>
     <div><label for="ref">Engagement reference (PoC)</label><input type="text" id="ref" placeholder="PENTEST-2026-001"></div>
    </div>
    <h3>Traffic routing (fail closed)</h3>
    <label class="check"><input type="checkbox" id="proxy-enabled"> Route all target traffic through proxy</label>
    <div class="row">
     <div><label for="proxy-kind">Kind</label><select id="proxy-kind"><option value="socks5">SOCKS5</option><option value="http">HTTP CONNECT</option></select></div>
     <div><label for="proxy-host">Host</label><input type="text" id="proxy-host" placeholder="127.0.0.1"></div>
     <div><label for="proxy-port">Port</label><input type="text" id="proxy-port" value="9050"></div>
    </div>
    <label for="baseline">Baseline JSON report to diff against (filename in reports/)</label>
    <input type="text" id="baseline" placeholder="20261226-081758.json">
   </details>
  </div>
  <div class="panel">
   <h2>Recent Runs</h2>
   <div id="history" class="muted">No assessments yet.</div>
  </div>
 </div>
 <div>
  <div class="panel">
   <h2>Live Assessment</h2>
   <div class="status" id="status">Idle — configure a target and start an assessment.</div>
   <div class="bar"><i id="progress"></i></div>
   <div class="cards" id="cards"></div>
   <div id="errors"></div>
   <div class="links" id="links"></div>
   <h3>Findings</h3>
   <table><thead><tr><th>Severity</th><th>Target</th><th>Title</th><th>Evidence</th></tr></thead><tbody id="findings"></tbody></table>
   <h3>Skill Activity</h3>
   <table><thead><tr><th>Skill</th><th>Status</th><th>Detail</th></tr></thead><tbody id="runs"></tbody></table>
  </div>
 </div>
</div>
<script>
const TOKEN = "__TOKEN__";
const ALL_SKILLS = __SKILLS__;
const PROFILES = __PROFILES__;
const esc = s => String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const $ = id => document.getElementById(id);
async function api(path, method='GET', body=null){
  const opts = {method, headers:{'X-Sentinel-Token':TOKEN,'Cache-Control':'no-store'}};
  if(body){opts.headers['Content-Type']='application/json';opts.body=JSON.stringify(body);}
  const r = await fetch(path,opts); const d = await r.json();
  if(!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
  return d;
}
function formPayload(){
  const skills = [...document.querySelectorAll('#skills input:checked')].map(i=>i.value);
  return {
    targets: $('targets').value,
    authorized: $('authorized').checked,
    extra_allow: $('extra-allow').value,
    deny: $('deny').value,
    ports: $('ports').value,
    full_ports: $('full-ports').checked,
    workers: $('workers').value,
    timeout: $('timeout').value,
    mode: $('mode').value,
    skills,
    allow_external_lookups: $('external').checked,
    allow_poc_validation: $('poc').checked,
    client_name: $('client').value,
    engagement_ref: $('ref').value,
    proxy_enabled: $('proxy-enabled').checked,
    proxy_kind: $('proxy-kind').value,
    proxy_host: $('proxy-host').value,
    proxy_port: $('proxy-port').value,
    baseline: $('baseline').value,
  };
}
function showFormMsg(text, ok){
  const el=$('form-msg'); el.textContent=text; el.className='msg '+(ok?'ok':'err');
}
$('skills').innerHTML = ALL_SKILLS.map(s=>
 `<label class="check"><input type="checkbox" value="${esc(s)}" checked><span>${esc(s)}</span></label>`).join('');
$('profile').innerHTML = Object.entries(PROFILES).map(([k,p])=>
 `<option value="${esc(k)}">${esc(p.label)}</option>`).join('');
function applyProfile(key){
  const p = PROFILES[key]; if(!p) return;
  $('ports').value = p.ports;
  $('full-ports').checked = p.full_ports;
  $('workers').value = p.workers;
  $('timeout').value = p.timeout;
}
$('profile').addEventListener('change', e=>applyProfile(e.target.value));
applyProfile('vibe_web');
$('authorized').addEventListener('change', e=>{ $('btn-start').disabled = !e.target.checked; });
$('btn-cancel').addEventListener('click', async ()=>{
  $('btn-cancel').disabled=true;
  try{ await api('/api/cancel','POST',{}); showFormMsg('Cancellation requested; stopping after the current probe.',true); }
  catch(e){ showFormMsg('Cancel failed: '+e.message,false); }
});
$('btn-scope').addEventListener('click', async ()=>{
  $('btn-scope').disabled=true;
  try{ const d=await api('/api/check-scope','POST',formPayload());
       showFormMsg('SCOPE OK\\nResolved: '+d.resolved.map(r=>r.host+' -> '+r.ip).join(', '),true); }
  catch(e){ showFormMsg('SCOPE DENIED: '+e.message,false); }
  finally{ $('btn-scope').disabled=false; }
});
$('btn-start').addEventListener('click', async ()=>{
  $('btn-start').disabled=true;
  try{ const d=await api('/api/scan','POST',formPayload());
       showFormMsg('Assessment started (job '+d.job_id+').',true); }
  catch(e){ showFormMsg('REFUSED: '+e.message,false); $('btn-start').disabled=false; }
});
function render(d){
  const running = d.status==='running';
  $('btn-start').disabled = running || !$('authorized').checked;
  $('btn-scope').disabled = running;
  $('btn-cancel').disabled = !running;
  $('status').textContent = running
    ? `Running · ${d.targets.join(', ')} · mode: ${d.mode} · started ${d.started_at}`
    : (d.finished_at
      ? `${d.status === 'cancelled' ? 'Cancelled' : 'Complete'} · ${d.targets.join(', ')} · finished ${d.finished_at}`
      : 'Idle — configure a target and start an assessment.');
  $('progress').style.width = running ? Math.min(92, Math.max(6,(d.skill_runs||[]).length*6))+'%' : (d.finished_at?'100%':'0%');
  const counts={}; (d.findings||[]).forEach(f=>counts[f.severity]=(counts[f.severity]||0)+1);
  const confirmed=(d.findings||[]).filter(f=>f.confirmed).length;
  $('cards').innerHTML =
   `<div class="card"><b>${(d.skill_runs||[]).length}</b><span>Skills run</span></div>`+
   `<div class="card"><b>${(d.findings||[]).length}</b><span>Findings</span></div>`+
   `<div class="card"><b>${confirmed}</b><span>Confirmed</span></div>`+
   ['critical','high','medium','low','info'].map(k=>
    `<div class="card"><b>${counts[k]||0}</b><span>${esc(k)}</span></div>`).join('');
  $('errors').innerHTML = (d.errors||[]).length
    ? `<div class="msg err">${(d.errors||[]).map(esc).join('\\n')}</div>` : '';
  $('links').innerHTML = (d.reports||[]).map(p=>
    `<a href="/api/report/${encodeURIComponent(p.name)}" target="_blank" rel="noopener">${esc(p.label)} ↗</a>`).join('');
  const order={critical:0,high:1,medium:2,low:3,info:4};
  const fs=[...(d.findings||[])].sort((a,b)=>(order[a.severity]??9)-(order[b.severity]??9));
  $('findings').innerHTML = fs.map(f=>
   `<tr><td><span class="sev ${esc(f.severity)}">${esc(f.severity)}</span>${f.confirmed?' <span class="confirmed">✓</span>':''}</td>`+
   `<td><code>${esc(f.target)}</code></td><td><b>${esc(f.title)}</b><div class="muted">${esc(f.remediation||'')}</div></td>`+
   `<td><pre>${esc((f.evidence||'').slice(0,600))}</pre></td></tr>`).join('')
   || '<tr><td colspan="4" class="muted">No findings yet.</td></tr>';
  $('runs').innerHTML = (d.skill_runs||[]).map(r=>
   `<tr><td><code>${esc(r.skill)}</code></td><td>${esc(r.status)}</td><td>${esc(r.message||'')}</td></tr>`).join('')
   || '<tr><td colspan="3" class="muted">Waiting for first skill...</td></tr>';
  $('history').innerHTML = (d.history||[]).length
    ? d.history.map(h=>`<div><code>${esc(h.job_id)}</code> · ${esc(h.status)} · ${esc(h.targets.join(', '))} · ${h.findings} finding(s) · ${esc(h.started_at)}</div>`).join('')
    : 'No assessments yet.';
}
async function refresh(){
  try{ render(await api('/api/state')); }
  catch(e){ $('status').textContent='UI connection lost: '+e.message; }
}
refresh(); setInterval(refresh, 850);
</script></body></html>"""


def _split_list(raw: Any) -> list[str]:
    if isinstance(raw, list):
        items = raw
    else:
        items = re.split(r"[\r\n,;]+", str(raw or ""))
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        text = str(item).strip()
        if text and text.lower() not in seen:
            seen.add(text.lower())
            out.append(text)
    return out


def _parse_ports(raw: str) -> list[int | str]:
    parts = _split_list(raw)
    result: list[int | str] = []
    for part in parts:
        if "-" in part:
            lo, hi = part.split("-", 1)
            if not (lo.strip().isdigit() and hi.strip().isdigit()):
                raise ScopeError(f"Invalid port range: {part!r}")
            result.append(f"{int(lo.strip())}-{int(hi.strip())}")
        elif part.isdigit():
            result.append(int(part))
        else:
            raise ScopeError(f"Invalid port: {part!r}")
    return result


def build_config(
    payload: dict[str, Any], *, output_dir: Path | None = None
) -> tuple[Config, bool, str | None, list[Any]]:
    """Validate a UI form payload and return (Config, full_port_range, baseline, resolved)."""
    if payload.get("authorized") is not True:
        raise ScopeError(
            "Authorization not confirmed. Tick the 'I AM AUTHORIZED' box before scanning."
        )
    targets = _split_list(payload.get("targets"))
    if not targets:
        raise ScopeError("Enter at least one target.")
    if len(targets) > 20:
        raise ScopeError("At most 20 targets per assessment.")

    allow = targets + _split_list(payload.get("extra_allow"))
    deny = _split_list(payload.get("deny"))
    ports_text = str(payload.get("ports") or "").strip()
    parsed_ports = _parse_ports(ports_text) if ports_text else list(DEFAULT_PORTS)
    full_ports = bool(payload.get("full_ports"))
    if full_ports:
        parsed_ports = ["1-65535"]

    selected = [s for s in _split_list(payload.get("skills")) if s in DEFAULT_SKILLS]
    if not selected:
        selected = list(DEFAULT_SKILLS)
    if "report_writer" not in selected:
        selected.append("report_writer")

    allow_poc = bool(payload.get("allow_poc_validation"))
    ref = str(payload.get("engagement_ref") or "").strip()
    client = str(payload.get("client_name") or "").strip()
    if allow_poc and not ref:
        raise ScopeError("PoC validation requires an engagement reference and written authorization.")

    proxy_enabled = bool(payload.get("proxy_enabled"))
    proxy_host = str(payload.get("proxy_host") or "").strip()
    try:
        proxy_port = int(payload.get("proxy_port") or 9050)
    except (TypeError, ValueError):
        raise ScopeError("Invalid proxy port.") from None
    if proxy_enabled and not proxy_host:
        raise ScopeError("Proxy is enabled but host is missing (Sentinel fails closed).")

    try:
        workers = int(payload.get("workers") or 8)
        timeout = float(payload.get("timeout") or 2.0)
    except (TypeError, ValueError):
        raise ScopeError("Invalid workers or timeout value.") from None
    if not (1 <= workers <= 64) or not (0.2 <= timeout <= 30.0):
        raise ScopeError("workers must be 1-64 and timeout 0.2-30 seconds.")

    baseline = str(payload.get("baseline") or "").strip()
    if baseline and not REPORT_NAME_RE.match(baseline):
        raise ScopeError("Baseline must be a report filename inside reports/ (no paths).")

    raw = {
        "scope": {
            "authorization_ack": AUTHORIZATION_PHRASE,
            "allow": allow,
            "deny": deny,
            "allowed_ports": parsed_ports,
        },
        "targets": targets,
        "scan": {"workers": workers, "timeout": timeout},
        "llm": {},
        "skills": {
            "enabled": selected,
            "allow_external_lookups": bool(payload.get("allow_external_lookups")),
            "allow_poc_validation": allow_poc,
        },
        "engagement": {
            "client_name": client,
            "reference": ref,
            "written_authorization": allow_poc and bool(ref),
        },
        "proxy": {
            "enabled": proxy_enabled,
            "kind": "http" if payload.get("proxy_kind") == "http" else "socks5",
            "host": proxy_host,
            "port": proxy_port,
            "resolve_via_proxy": proxy_enabled,
        },
        "rules_path": "rules/catalog.json",
        "output_dir": str(output_dir or (ROOT_DIR / "reports")),
    }
    config = Config.from_dict(raw, base_dir=ROOT_DIR)
    # Up-front check: authorization, port ranges, DNS and rebinding protection.
    scope = Scope(config.scope)
    scope.require_authorization()
    ranges = config.scope.port_ranges()
    default_port = 80 if any(lo <= 80 <= hi for lo, hi in ranges) else ranges[0][0]
    resolved = targets_within(scope, targets, default_port=default_port)
    return config, full_ports, baseline or None, resolved


class UIRuntime:
    """Thread-safe state for the web interface's background assessment jobs."""

    def __init__(self, output_dir: Path | None = None) -> None:
        self.output_dir = Path(output_dir or (ROOT_DIR / "reports")).resolve()
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.token = secrets.token_hex(24)
        self.lock = threading.Lock()
        self.job_counter = 0
        self.running = False
        self.cancel_event = threading.Event()
        self.current: dict[str, Any] = {}
        self.agent: SentinelAgent | None = None
        self.history: list[dict[str, Any]] = []

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            job = dict(self.current)
            agent = self.agent
            history = list(self.history)
        if self.running and agent is not None:
            with self.lock:
                job["findings"] = [f.to_dict() for f in agent.ctx.findings]
                job["skill_runs"] = [dict(r) for r in agent.ctx.skill_runs]
                job["errors"] = list(agent.ctx.errors)
            job["status"] = "running"
        return {**job, "history": history}

    def start(self, payload: dict[str, Any]) -> str:
        with self.lock:
            if self.running:
                raise RuntimeError("An assessment is already running.")
            config, full_ports, baseline, _resolved = build_config(payload, output_dir=self.output_dir)
            self.job_counter += 1
            job_id = f"job-{self.job_counter}"
            self.cancel_event.clear()
            self.running = True
            self.current = {
                "job_id": job_id,
                "status": "running",
                "targets": list(config.targets),
                "mode": "llm" if str(payload.get("mode")) == "llm" else "offline",
                "scope": summarize_scope(Scope(config.scope)),
                "started_at": datetime.now(timezone.utc).isoformat(),
                "finished_at": "",
                "findings": [],
                "skill_runs": [],
                "errors": [],
                "reports": [],
            }
            self.agent = None
            thread = threading.Thread(
                target=self._worker,
                args=(job_id, config, self.current["mode"] == "offline", full_ports, baseline),
                daemon=True,
            )
            thread.start()
            return job_id

    def cancel(self) -> bool:
        """Request cancellation of the running assessment."""
        with self.lock:
            if not self.running:
                return False
            self.cancel_event.set()
            self.audit_note = "cancel_requested"
            return True

    def _worker(self, job_id: str, config: Config, offline: bool, full_ports: bool, baseline: str | None) -> None:
        reports: list[dict[str, str]] = []
        status = "complete"
        try:
            agent = SentinelAgent(config, offline=offline, cancel=self.cancel_event)
            with self.lock:
                self.agent = agent
            result = agent.run(full_port_range=full_ports, baseline=baseline)
            for run in result.skill_runs:
                if run.get("skill") != "report_writer":
                    continue
                summary = run.get("data_summary", {})
                for key, label in (
                    ("markdown", "Markdown report"), ("json", "JSON report"),
                    ("html", "HTML report"), ("sarif", "SARIF"),
                ):
                    path = summary.get(key)
                    if path:
                        reports.append({"label": label, "name": Path(path).name})
            if result.audit_path:
                audit = Path(result.audit_path)
                if audit.is_file():
                    reports.append({"label": "Audit log", "name": audit.name})
            with self.lock:
                self.current.update({
                    "findings": [f.to_dict() for f in result.findings],
                    "skill_runs": list(result.skill_runs),
                    "errors": list(result.errors),
                    "reports": reports,
                })
        except Exception as exc:  # noqa: BLE001 - surface in UI
            status = "error"
            with self.lock:
                self.current["errors"].append(f"{type(exc).__name__}: {exc}")
        finally:
            if self.cancel_event.is_set():
                status = "cancelled"
            with self.lock:
                self.current["status"] = status
                self.current["finished_at"] = datetime.now(timezone.utc).isoformat()
                self.history.insert(0, {
                    "job_id": job_id,
                    "status": status,
                    "targets": list(self.current["targets"]),
                    "started_at": self.current["started_at"],
                    "findings": len(self.current["findings"]),
                })
                del self.history[5:]
                self.running = False
                self.agent = None


class UIServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, app: UIRuntime, host: str = "127.0.0.1", port: int = 8765) -> None:
        self.app = app
        super().__init__((host, port), _UIHandler)


class _UIHandler(BaseHTTPRequestHandler):
    server: UIServer

    def log_message(self, *args):
        pass

    def _allowed(self, *, require_token: bool = True) -> bool:
        host = urlsplit("//" + self.headers.get("Host", "")).hostname or ""
        if host not in ("127.0.0.1", "localhost", "::1"):
            return False
        if not require_token:
            return True
        token = self.headers.get("X-Sentinel-Token", "")
        return secrets.compare_digest(token, self.server.app.token)

    def _send(self, code: int, body: bytes, content_type: str, *, download: bool = False) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if download:
            self.send_header("Content-Disposition", "inline")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, data: dict[str, Any]) -> None:
        self._send(code, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json")

    def do_GET(self):
        if self.path == "/":
            page = UI_HTML.replace("__TOKEN__", self.server.app.token)
            page = page.replace("__SKILLS__", json.dumps(DEFAULT_SKILLS))
            page = page.replace("__PROFILES__", json.dumps(SCAN_PROFILES))
            self._send(200, page.encode("utf-8"), "text/html; charset=utf-8")
            return
        if not self._allowed(require_token=False):
            self._json(403, {"error": "Forbidden: invalid Host."})
            return
        if self.path == "/api/state":
            self._json(200, self.server.app.snapshot())
            return
        if self.path.startswith("/api/report/"):
            name = self.path[len("/api/report/"):]
            if not REPORT_NAME_RE.match(name):
                self._json(400, {"error": "Invalid report filename."})
                return
            path = (self.server.app.output_dir / name).resolve()
            if self.server.app.output_dir not in path.parents or not path.is_file():
                self._json(404, {"error": "Report not found."})
                return
            ctype = "application/json; charset=utf-8" if path.suffix in (".json", ".jsonl") else "text/plain; charset=utf-8"
            self._send(200, path.read_bytes(), ctype, download=True)
            return
        self._json(404, {"error": "Not found."})

    def do_POST(self):
        if not self._allowed():
            self._json(403, {"error": "Forbidden: invalid Host or token."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._json(400, {"error": "Invalid Content-Length."})
            return
        if length < 0 or length > MAX_BODY_BYTES:
            self._json(413, {"error": "Request body too large."})
            return
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except (OSError, json.JSONDecodeError):
            self._json(400, {"error": "Invalid JSON body."})
            return
        if not isinstance(payload, dict):
            self._json(400, {"error": "JSON body must be an object."})
            return
        try:
            if self.path == "/api/check-scope":
                config, _, _, resolved = build_config(payload, output_dir=self.server.app.output_dir)
                self._json(200, {
                    "resolved": [{"host": t.host, "ip": t.ip, "addresses": list(t.addresses), "port": t.port} for t in resolved],
                    "scope": summarize_scope(Scope(config.scope)),
                })
            elif self.path == "/api/scan":
                job_id = self.server.app.start(payload)
                self._json(200, {"job_id": job_id, "status": "running"})
            elif self.path == "/api/cancel":
                if self.server.app.cancel():
                    self._json(200, {"status": "cancelling"})
                else:
                    self._json(409, {"error": "No assessment is running."})
            else:
                self._json(404, {"error": "Not found."})
        except ScopeError as exc:
            self._json(400, {"error": str(exc)})
        except RuntimeError as exc:
            self._json(409, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001 - surface configuration errors in the UI
            self._json(400, {"error": f"{type(exc).__name__}: {exc}"})


def start_ui(
    port: int = 8765, *, open_browser: bool = True, run_forever: bool = True,
    output_dir: Path | None = None,
) -> UIServer:
    """Start the localhost Sentinel web interface."""
    app = UIRuntime(output_dir=output_dir)
    server = UIServer(app, "127.0.0.1", port)
    url = f"http://127.0.0.1:{port}"
    print(f"Sentinel UI running at {url} (localhost only). Press Ctrl+C to stop.")
    if open_browser:
        try:
            webbrowser.open(url)
        except OSError:
            pass
    if run_forever:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nStopping Sentinel UI.")
        finally:
            server.server_close()
    return server
