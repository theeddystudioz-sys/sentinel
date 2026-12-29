import json
import tempfile
import unittest
from pathlib import Path

from sentinel.config import Config
from sentinel.skills.context import SkillContext
from sentinel.skills.registry import SkillRegistry
from sentinel.skills.skill_dns_recon import parse_dns_packet
from sentinel.skills.skill_remediation_diff import RemediationDiffSkill


def make_ctx():
    tmp = tempfile.mkdtemp(prefix="sentinel-extra-")
    from sentinel.audit import AuditLog
    from sentinel.llm import OfflineLLM
    from sentinel.scope import Scope

    cfg = Config.from_dict({
        "scope": {"authorization_ack": "I AM AUTHORIZED", "allow": ["*.example.test"], "allowed_ports": [80, 443]},
        "targets": ["app.example.test"],
        "output_dir": tmp,
    }, base_dir=Path(__file__).resolve().parent.parent)
    ctx = SkillContext(config=cfg, scope=Scope(cfg.scope), audit=AuditLog(Path(tmp) / "audit.jsonl"), llm=OfflineLLM())
    return ctx, SkillRegistry(ctx), tmp


class ExtraSkillTests(unittest.TestCase):
    def test_secret_exposure_redacts_aws_key(self):
        ctx, reg, _ = make_ctx()
        ctx.state["http_bodies"] = {
            "app.example.test:443/": "config = {'aws_access_key_id': 'AKIAIOSFODNN7EXAMPLE'}\n"
        }
        result = reg.execute("secret_exposure", {})
        self.assertEqual(result.status, "ok")
        self.assertEqual(len(result.findings), 1)
        self.assertIn("REDACTED", result.findings[0].evidence)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", result.findings[0].evidence)

    def test_waf_cdn_detection(self):
        ctx, reg, _ = make_ctx()
        ctx.state["http"] = {"app.example.test": [{
            "port": 443,
            "responses": [{"path": "/", "status": 200, "headers": {"cf-ray": "abc123", "cf-cache-status": "HIT"}}],
        }]}
        result = reg.execute("waf_cdn_detection", {})
        self.assertTrue(any("Cloudflare" in f.title for f in result.findings))

    def test_tech_fingerprint_feeds_version_candidates(self):
        ctx, reg, _ = make_ctx()
        ctx.state["http"] = {"app.example.test": [{
            "port": 443,
            "responses": [{"path": "/", "status": 200, "headers": {"server": "Apache/2.4.52"}}],
        }]}
        ctx.state["http_bodies"] = {"app.example.test:443/": "<link href='/wp-content/themes/a.css'>"}
        result = reg.execute("tech_fingerprint", {})
        self.assertEqual(result.status, "ok")
        self.assertTrue(any("WordPress" in f.title for f in result.findings))
        self.assertTrue(any(c["product"] == "Apache" and c["version"] == "2.4.52" for c in ctx.state["version_candidates"]))

    def test_subdomain_takeover_detects_cname(self):
        ctx, reg, _ = make_ctx()
        ctx.state["dns_records"] = {"app.example.test": [{"type": "CNAME", "value": "my-site.github.io"}]}
        result = reg.execute("subdomain_takeover", {"verify_http": False})
        self.assertEqual(result.status, "ok")
        self.assertTrue(any("GitHub Pages" in f.title for f in result.findings))
        self.assertFalse(result.findings[0].confirmed)

    def test_remediation_diff_reports_fixed_and_new(self):
        ctx, reg, tmp = make_ctx()
        baseline = {
            "findings": [
                {"target": "app.example.test", "title": "Old issue"},
                {"target": "app.example.test", "title": "Still open"},
            ]
        }
        (Path(tmp) / "baseline.json").write_text(json.dumps(baseline), encoding="utf-8")
        from sentinel.models import Finding
        ctx.findings = [Finding(
            id="f1", skill="test", target="app.example.test", title="Still open",
            severity="low", category="test", evidence="x", remediation="y",
        ), Finding(
            id="f2", skill="test", target="app.example.test", title="Brand new issue",
            severity="high", category="test", evidence="x", remediation="y",
        )]
        result = reg.execute("remediation_diff", {"baseline_path": "baseline.json"})
        self.assertEqual(result.status, "ok")
        self.assertEqual(len(result.data["fixed"]), 1)
        self.assertEqual(len(result.data["new"]), 1)
        self.assertEqual(len(result.data["remaining"]), 1)

        # Reject paths outside output_dir
        bad = reg.execute("remediation_diff", {"baseline_path": "../secrets.json"})
        self.assertEqual(bad.status, "error")

    def test_dns_parser_cname(self):
        header = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
        question = b"\x03www\x07example\x04test\x00\x00\x05\x00\x01"
        answer = b"\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x3c\x00\x06\x03foo\xc0\x10"
        records = parse_dns_packet(header + question + answer)
        self.assertEqual(records[0]["type"], "CNAME")
        self.assertEqual(records[0]["value"], "foo.example.test")


if __name__ == "__main__":
    unittest.main()
