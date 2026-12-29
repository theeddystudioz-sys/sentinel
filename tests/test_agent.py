import base64
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from sentinel.agent import SentinelAgent
from sentinel.config import Config
from sentinel.llm import BaseLLM


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/.env":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"PASSWORD=demo-secret\n")
            return
        expected = "Basic " + base64.b64encode(b"admin:admin").decode("ascii")
        if self.headers.get("Authorization") != expected:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="Admin"')
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Server", "nginx/1.10.0")
        self.end_headers()
        self.wfile.write(b"OK")


class FakeLLM(BaseLLM):
    mode = "llm"

    def __init__(self, responses):
        self.responses = list(responses)

    @property
    def available(self):
        return True

    def complete(self, system, messages):
        return self.responses.pop(0)


class AgentTests(unittest.TestCase):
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

    def _config(self, allow_poc=False):
        tmp = tempfile.mkdtemp(prefix="sentinel-agent-test-")
        cfg = Config.from_dict({
            "scope": {
                "authorization_ack": "I AM AUTHORIZED",
                "allow": ["127.0.0.1"],
                "allowed_ports": [self.port],
            },
            "targets": [f"127.0.0.1:{self.port}"],
            "scan": {"timeout": 1.0, "workers": 4, "http_paths": ["/", "/.env"]},
            "skills": {
                "allow_poc_validation": allow_poc,
                "allow_external_lookups": False,
                "enabled": ["port_fingerprint", "http_tls_audit", "vuln_rules", "poc_validation", "report_writer"],
            },
            "engagement": {"client_name": "Lab", "reference": "LAB-1", "written_authorization": True},
            "output_dir": tmp,
        }, base_dir=Path(__file__).resolve().parent.parent)
        return cfg, tmp

    def test_offline_pipeline_writes_reports_and_audit(self):
        cfg, tmp = self._config(allow_poc=True)
        result = SentinelAgent(cfg, offline=True).run()
        self.assertGreater(result.summary["total_findings"], 0)
        self.assertTrue(any(f.confirmed for f in result.findings))
        report_runs = [r for r in result.skill_runs if r["skill"] == "report_writer"]
        self.assertEqual(len(report_runs), 1)
        self.assertTrue(Path(report_runs[0]["data_summary"]["markdown"]).is_file())
        self.assertTrue(Path(report_runs[0]["data_summary"]["json"]).is_file())
        self.assertTrue(Path(result.audit_path).is_file())
        lines = Path(result.audit_path).read_text(encoding="utf-8").splitlines()
        self.assertTrue(any("poc_attempt" in line for line in lines))

    def test_llm_cannot_invoke_out_of_scope_target(self):
        cfg, _ = self._config()
        fake = FakeLLM([
            json.dumps({"thought": "try external host", "action": {"skill": "port_fingerprint", "args": {"host": "example.com"}}}),
            json.dumps({"thought": "done", "action": None, "final_summary": "complete"}),
        ])
        result = SentinelAgent(cfg, llm=fake).run()
        self.assertEqual(result.mode, "llm")
        audit_lines = Path(result.audit_path).read_text(encoding="utf-8").splitlines()
        self.assertTrue(any("skill_rejected" in line for line in audit_lines))
        self.assertTrue(any("scope_denied" in line for line in audit_lines))
        report_runs = [r for r in result.skill_runs if r["skill"] == "report_writer"]
        self.assertEqual(len(report_runs), 1)


if __name__ == "__main__":
    unittest.main()
