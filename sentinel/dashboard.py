"""Optional localhost live dashboard for Sentinel assessments (stdlib only)."""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .scope import summarize_scope

DASHBOARD_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Sentinel Live Dashboard</title>
<style>
 body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#0d1117;color:#e6edf3;margin:0;padding:24px}
 h1{color:#58a6ff;margin:0 0 4px} .sub{color:#8b949e;margin-bottom:20px;font-size:13px}
 .cards{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px}
 .card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:12px 18px;min-width:120px}
 .card b{display:block;font-size:22px} .card span{color:#8b949e;font-size:12px}
 table{width:100%;border-collapse:collapse;background:#161b22;border:1px solid #30363d;border-radius:8px;overflow:hidden}
 th,td{text-align:left;padding:8px 12px;border-bottom:1px solid #30363d;font-size:13px;vertical-align:top}
 th{background:#21262d;color:#8b949e;font-size:11px;text-transform:uppercase;letter-spacing:.5px}
 .sev{font-weight:700;padding:2px 8px;border-radius:4px;font-size:11px;text-transform:uppercase}
 .critical{background:#5a1e1e;color:#ff7b72}.high{background:#5c2d13;color:#ffa657}
 .medium{background:#5c4a12;color:#e3b341}.low{background:#12304a;color:#79c0ff}.info{background:#21262d;color:#8b949e}
 .confirmed{color:#3fb950;font-weight:700} .muted{color:#8b949e}
 pre{background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:8px;white-space:pre-wrap;max-height:140px;overflow:auto;font-size:11px}
 .bar{height:6px;background:#21262d;border-radius:4px;overflow:hidden;margin:10px 0 20px}.bar>i{display:block;height:100%;background:#58a6ff;transition:width .3s}
</style></head><body>
<h1>Sentinel — Live Assessment</h1>
<div class="sub" id="meta">Connecting...</div>
<div class="bar"><i id="progress" style="width:0%"></i></div>
<div class="cards" id="cards"></div>
<h3>Skill Activity</h3><table><thead><tr><th>Skill</th><th>Status</th><th>Detail</th></tr></thead><tbody id="runs"></tbody></table>
<h3>Findings</h3><table><thead><tr><th>Severity</th><th>Target</th><th>Title</th><th>Evidence</th></tr></thead><tbody id="findings"></tbody></table>
<script>
const esc = s => String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
async function refresh(){
 try{
  const r = await fetch('/api/state',{cache:'no-store'}); const d = await r.json();
  document.getElementById('meta').textContent =
   `Mode: ${d.mode} · Started: ${d.started_at} · Status: ${d.status} · Scope: ${(d.scope.allow||[]).join(', ')} · Proxy: ${d.proxy_enabled?'ON':'off'}`;
  const bySev = {}; (d.findings||[]).forEach(f=>bySev[f.severity]=(bySev[f.severity]||0)+1);
  const confirmed = (d.findings||[]).filter(f=>f.confirmed).length;
  document.getElementById('cards').innerHTML =
   `<div class="card"><b>${(d.skill_runs||[]).length}</b><span>Skills run</span></div>`+
   `<div class="card"><b>${(d.findings||[]).length}</b><span>Findings</span></div>`+
   `<div class="card"><b>${confirmed}</b><span>Confirmed</span></div>`+
   Object.entries(bySev).map(([k,v])=>`<div class="card"><b>${v}</b><span>${esc(k)}</span></div>`).join('');
  document.getElementById('progress').style.width = `${d.status==='complete'?100:Math.min(90,(d.skill_runs||[]).length*12)}%`;
  document.getElementById('runs').innerHTML = (d.skill_runs||[]).map(r=>
   `<tr><td><code>${esc(r.skill)}</code></td><td>${esc(r.status)}</td><td>${esc(r.message||'')}</td></tr>`).join('')
   || '<tr><td colspan="3" class="muted">Waiting for first skill...</td></tr>';
  const order={critical:0,high:1,medium:2,low:3,info:4};
  const fs=[...(d.findings||[])].sort((a,b)=>(order[a.severity]??9)-(order[b.severity]??9));
  document.getElementById('findings').innerHTML = fs.map(f=>
   `<tr><td><span class="sev ${esc(f.severity)}">${esc(f.severity)}</span>${f.confirmed?' <span class="confirmed">✓</span>':''}</td>`+
   `<td><code>${esc(f.target)}</code></td><td>${esc(f.title)}</td><td><pre>${esc((f.evidence||'').slice(0,400))}</pre></td></tr>`).join('')
   || '<tr><td colspan="4" class="muted">No findings yet.</td></tr>';
 }catch(e){document.getElementById('meta').textContent='Waiting for state file...';}
}
refresh(); setInterval(refresh,1000);
</script></body></html>"""


class LiveStateWriter:
    """Atomically write live assessment state for the dashboard."""

    def __init__(self, path: Path, config, scope) -> None:
        self.path = Path(path)
        self.config = config
        self.scope = scope
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.started_at = datetime.now(timezone.utc).isoformat()

    def write(self, ctx, *, status: str = "running") -> None:
        payload: dict[str, Any] = {
            "status": status,
            "started_at": self.started_at,
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "mode": getattr(ctx.llm, "mode", "offline"),
            "scope": summarize_scope(self.scope),
            "targets": list(self.config.targets),
            "proxy_enabled": self.config.proxy.enabled,
            "findings": [f.to_dict() for f in ctx.findings],
            "skill_runs": [
                {"skill": r["skill"], "status": r["status"], "message": r.get("message", "")}
                for r in ctx.skill_runs
            ],
            "errors": list(ctx.errors),
        }
        tmp = self.path.with_suffix(".tmp")
        with self._lock:
            tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, self.path)


class DashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, state_path: Path, host: str = "127.0.0.1", port: int = 8765) -> None:
        self.state_path = Path(state_path)
        super().__init__((host, port), _DashboardHandler)


class _DashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/":
            body = DASHBOARD_HTML.encode("utf-8")
            content_type = "text/html; charset=utf-8"
        elif self.path == "/api/state":
            try:
                body = self.server.state_path.read_text(encoding="utf-8").encode("utf-8")
            except OSError:
                body = b'{"status":"waiting","findings":[],"skill_runs":[],"scope":{}}'
            content_type = "application/json"
        else:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


def start_dashboard(state_path: Path, port: int = 8765, *, start_in_thread: bool = True) -> DashboardServer:
    server = DashboardServer(state_path, "127.0.0.1", port)
    if start_in_thread:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
    return server
