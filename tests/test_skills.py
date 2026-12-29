import base64
import json
import struct
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from sentinel.audit import AuditLog
from sentinel.config import Config
from sentinel.llm import OfflineLLM
from sentinel.scope import Scope
from sentinel.skills.context import SkillContext
from sentinel.skills.registry import SkillRegistry
from sentinel.skills.skill_dns_recon import parse_dns_packet


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/secret":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ADMIN_PASSWORD=supersecret123\n")
            return
        auth = self.headers.get("Authorization", "")
        expected = "Basic " + base64.b64encode(b"admin:admin").decode("ascii")
        if auth != expected:
            self.send_response(401)
            self.send_header("Server", "Apache/2.2.34")
            self.send_header("WWW-Authenticate", 'Basic realm="Admin"')
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Server", "Apache/2.2.34")
        self.send_header("X-Powered-By", "PHP/5.6.40")
        self.end_headers()
        self.wfile.write(b"OK")


def make_context(port, *, allow_poc=False, engagement_auth=False):
    tmp = tempfile.mkdtemp(prefix="sentinel-test-")
    cfg = Config.from_dict({
        "scope": {
            "authorization_ack": "I AM AUTHORIZED",
            "allow": ["127.0.0.1"],
            "allowed_ports": [port],
        },
        "targets": [f"127.0.0.1:{port}"],
        "scan": {"timeout": 1.0, "workers": 4, "http_paths": ["/", "/secret"]},
        "skills": {"allow_poc_validation": allow_poc, "allow_external_lookups": False},
        "engagement": {
            "client_name": "Test Client",
            "reference": "ENG-001",
            "written_authorization": engagement_auth,
        },
        "output_dir": tmp,
    }, base_dir=Path(__file__).resolve().parent.parent)
    audit = AuditLog(Path(tmp) / "audit.jsonl")
    ctx = SkillContext(config=cfg, scope=Scope(cfg.scope), audit=audit, llm=OfflineLLM())
    return ctx, registry(ctx), tmp


def registry(ctx):
    return SkillRegistry(ctx)


class DnsPacketTests(unittest.TestCase):
    def test_parse_compressed_a_record(self):
        # Header: QR=1, ANCOUNT=1
        header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        question = b"\x07example\x04test\x00" + struct.pack("!HH", 1, 1)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([127, 0, 0, 1])
        records = parse_dns_packet(header + question + answer)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["name"], "example.test")
        self.assertEqual(records[0]["type"], "A")
        self.assertEqual(records[0]["value"], "127.0.0.1")


class SkillRegistryTests(unittest.TestCase):
    def test_discovers_all_builtin_skills(self):
        ctx, reg, _ = make_context(8080)
        expected = {
            "dns_recon", "dns_zone_audit", "ct_wayback", "port_fingerprint",
            "http_tls_audit", "tls_matrix", "deep_web", "vibe_app_audit",
            "api_graphql_audit", "auth_session_audit", "tech_fingerprint",
            "secret_exposure", "waf_cdn_detection", "subdomain_takeover",
            "tunnel_discovery", "vuln_rules", "cve_lookup", "attack_path",
            "poc_validation", "remediation_diff", "report_writer",
        }
        self.assertEqual(expected, set(reg.names()))

    def test_rejects_unknown_skill_and_out_of_scope_host(self):
        ctx, reg, _ = make_context(8080)
        self.assertEqual(reg.execute("nonexistent_skill", {}).status, "error")
        result = reg.execute("dns_recon", {"host": "example.com"})
        self.assertEqual(result.status, "error")
        self.assertIn("allowlist", result.message)

    def test_external_lookup_skipped_by_default(self):
        ctx, reg, _ = make_context(8080)
        result = reg.execute("cve_lookup", {})
        self.assertEqual(result.status, "skipped")
        self.assertIn("allow_external_lookups", result.message)


class LocalAssessmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_poc_validation_skipped_without_engagement_auth(self):
        ctx, reg, _ = make_context(self.port, allow_poc=True, engagement_auth=False)
        self.assertEqual(reg.execute("poc_validation", {}).status, "skipped")

    def test_poc_validation_confirms_default_credentials(self):
        ctx, reg, _ = make_context(self.port, allow_poc=True, engagement_auth=True)
        reg.execute("port_fingerprint", {})
        reg.execute("http_tls_audit", {})
        result = reg.execute("poc_validation", {"host": "127.0.0.1"})
        self.assertEqual(result.status, "ok")
        self.assertTrue(any("Default HTTP Basic credentials" in f.title and f.confirmed for f in result.findings))

    def test_http_audit_and_rules_and_report(self):
        ctx, reg, tmp = make_context(self.port, allow_poc=True, engagement_auth=True)
        reg.execute("port_fingerprint", {})
        http_result = reg.execute("http_tls_audit", {})
        self.assertEqual(http_result.status, "ok")
        rules_result = reg.execute("vuln_rules", {})
        self.assertTrue(any("Apache/2.2" in f.evidence or "End-of-life Apache" in f.title for f in rules_result.findings))
        reg.execute("poc_validation", {})
        confirmed = [f for f in ctx.findings if f.confirmed]
        self.assertTrue(confirmed)
        report_result = reg.execute("report_writer", {"write_files": True})
        self.assertTrue(Path(report_result.data["markdown"]).is_file())
        self.assertTrue(Path(report_result.data["json"]).is_file())
        saved = json.loads(Path(report_result.data["json"]).read_text(encoding="utf-8"))
        self.assertEqual(saved["engagement"]["reference"], "ENG-001")
        self.assertGreater(saved["summary"]["total_findings"], 0)


if __name__ == "__main__":
    unittest.main()
