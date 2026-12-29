import json
import tempfile
import unittest
from pathlib import Path

from sentinel.audit import AuditLog
from sentinel.config import Config
from sentinel.dashboard import DashboardServer, LiveStateWriter
from sentinel.llm import OfflineLLM
from sentinel.models import Finding
from sentinel.scope import Scope
from sentinel.skills.context import SkillContext
from sentinel.skills.registry import SkillRegistry
from sentinel.skills.skill_deep_web import _csp_findings


def make_ctx():
    tmp = tempfile.mkdtemp(prefix="sentinel-adv-")
    cfg = Config.from_dict({
        "scope": {"authorization_ack": "I AM AUTHORIZED", "allow": ["127.0.0.1", "*.example.test"], "allowed_ports": [80, 443]},
        "targets": ["app.example.test"],
        "output_dir": tmp,
    }, base_dir=Path(__file__).resolve().parent.parent)
    ctx = SkillContext(config=cfg, scope=Scope(cfg.scope), audit=AuditLog(Path(tmp) / "audit.jsonl"), llm=OfflineLLM())
    return ctx, SkillRegistry(ctx), tmp


class AdvancedSkillTests(unittest.TestCase):
    def test_csp_analyzer_flags_unsafe_directives(self):
        findings = _csp_findings("default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' *", "app.example.test", 443)
        titles = [f.title for f in findings]
        self.assertTrue(any("unsafe inline" in t for t in titles))
        self.assertTrue(any("unsafe eval" in t for t in titles))
        self.assertTrue(any("wildcard script" in t for t in titles))
        self.assertTrue(any("frame ancestors" in t for t in titles))

    def test_attack_path_correlates_remote_access_and_default_creds(self):
        ctx, reg, _ = make_ctx()
        ctx.findings = [
            Finding(id="a1", skill="tunnel_discovery", target="app.example.test:22",
                    title="SSH service responding on port 22", severity="medium",
                    category="exposed-tunnel", evidence="SSH-2.0-OpenSSH", remediation="x", confirmed=True),
            Finding(id="a2", skill="poc_validation", target="app.example.test:22",
                    title="Default credentials accepted", severity="critical",
                    category="confirmed-weak-credentials", evidence="login ok", remediation="y", confirmed=True),
        ]
        result = reg.execute("attack_path", {})
        self.assertEqual(result.status, "ok")
        self.assertTrue(any("Remote access exposed" in f.title for f in result.findings))
        self.assertTrue(any(p["key"] == "remote-access-credential" for p in result.data["attack_paths"]))

    def test_ct_wayback_skipped_when_external_lookups_disabled(self):
        ctx, reg, _ = make_ctx()
        self.assertEqual(reg.execute("ct_wayback", {}).status, "skipped")

    def test_live_dashboard_state_and_http_endpoints(self):
        import urllib.request

        ctx, reg, tmp = make_ctx()
        writer = LiveStateWriter(Path(tmp) / "live.json", ctx.config, ctx.scope)
        ctx.live_writer = writer
        writer.write(ctx, status="running")
        server = DashboardServer(Path(tmp) / "live.json", "127.0.0.1", 0)
        port = server.server_address[1]
        import threading
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=2) as resp:
                html = resp.read().decode("utf-8")
            self.assertIn("Sentinel", html)
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=2) as resp:
                state = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(state["status"], "running")
            self.assertEqual(state["scope"]["allow"], ["127.0.0.1", "*.example.test"])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
