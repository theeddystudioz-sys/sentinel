import json
import re
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from sentinel.config import AUTHORIZATION_PHRASE
from sentinel.errors import ScopeError
from sentinel.ui import UIRuntime, UIServer, build_config


class UIConfigTests(unittest.TestCase):
    def _payload(self, **overrides):
        payload = {
            "targets": "127.0.0.1",
            "authorized": True,
            "skills": ["dns_recon", "report_writer"],
        }
        payload.update(overrides)
        return payload

    def test_authorization_gate(self):
        with self.assertRaises(ScopeError):
            build_config(self._payload(authorized=False))

    def test_target_becomes_allowlist_and_sets_ack(self):
        cfg, full_ports, _baseline, resolved = build_config(self._payload())
        self.assertEqual(cfg.scope.authorization_ack, AUTHORIZATION_PHRASE)
        self.assertEqual(cfg.scope.allow, ["127.0.0.1"])
        self.assertEqual(cfg.targets, ["127.0.0.1"])
        self.assertEqual(resolved[0].ip, "127.0.0.1")
        self.assertFalse(full_ports)
        self.assertIn("report_writer", cfg.skills.enabled)

    def test_ports_and_full_sweep(self):
        cfg, _, _, _ = build_config(self._payload(ports="22, 8000-8010"))
        self.assertEqual(cfg.scope.allowed_ports, [22, "8000-8010"])
        cfg, full_ports, _, _ = build_config(self._payload(full_ports=True))
        self.assertTrue(full_ports)
        self.assertEqual(cfg.scope.allowed_ports, ["1-65535"])
        with self.assertRaises(ScopeError):
            build_config(self._payload(ports="not-a-port"))

    def test_poc_requires_engagement_reference(self):
        with self.assertRaises(ScopeError):
            build_config(self._payload(allow_poc_validation=True))
        cfg, _, _, _ = build_config(
            self._payload(allow_poc_validation=True, engagement_ref="ENG-001")
        )
        self.assertTrue(cfg.engagement.is_confirmed)
        self.assertTrue(cfg.skills.allow_poc_validation)

    def test_proxy_fail_closed_and_baseline_safety(self):
        with self.assertRaises(ScopeError):
            build_config(self._payload(proxy_enabled=True))
        with self.assertRaises(ScopeError):
            build_config(self._payload(baseline="../config.example.json"))


class UIHTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="sentinel-ui-test-")
        cls.app = UIRuntime(output_dir=Path(cls.tmp.name))
        cls.server = UIServer(cls.app, "127.0.0.1", 0)
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tmp.cleanup()

    def _request(self, path, *, method="GET", body=None, token=True, host=None):
        headers = {"Host": host or f"127.0.0.1:{self.port}"}
        if token:
            headers["X-Sentinel-Token"] = self.app.token
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8")

    def test_page_serves_token_and_rejects_unauthorized_requests(self):
        code, html = self._request("/", token=False)
        self.assertEqual(code, 200)
        self.assertIn(self.app.token, html)
        self.assertIn('id="targets"', html)
        self.assertEqual(self._request("/api/state", host="evil.example")[0], 403)
        self.assertEqual(
            self._request("/api/scan", method="POST", body={"targets": "127.0.0.1"}, token=False)[0],
            403,
        )

    def test_check_scope_and_scan_lifecycle(self):
        payload = {
            "targets": "127.0.0.1",
            "authorized": True,
            "skills": ["dns_recon", "report_writer"],
        }
        code, body = self._request("/api/check-scope", method="POST", body=payload)
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["resolved"][0]["ip"], "127.0.0.1")

        code, body = self._request("/api/scan", method="POST", body={**payload, "authorized": False})
        self.assertEqual(code, 400)
        self.assertIn("Authorization not confirmed", json.loads(body)["error"])

        code, body = self._request("/api/scan", method="POST", body=payload)
        self.assertEqual(code, 200)
        job_id = json.loads(body)["job_id"]
        self.assertTrue(job_id.startswith("job-"))

        deadline = time.monotonic() + 15
        state = {}
        while time.monotonic() < deadline:
            code, body = self._request("/api/state")
            self.assertEqual(code, 200)
            state = json.loads(body)
            if state["status"] != "running":
                break
            time.sleep(0.1)
        self.assertEqual(state["status"], "complete")
        self.assertEqual(state["job_id"], job_id)
        self.assertTrue(state["skill_runs"])

        names = [p["name"] for p in state["reports"]]
        self.assertTrue(any(n.endswith(".md") for n in names))
        self.assertTrue(any(n.endswith(".json") for n in names))
        self.assertTrue(any(n == "audit.jsonl" for n in names))
        md_name = next(n for n in names if n.endswith(".md"))
        code, report = self._request("/api/report/" + md_name)
        self.assertEqual(code, 200)
        self.assertIn("# Sentinel Assessment Report", report)
        self.assertEqual(self._request("/api/report/..%2Fconfig.example.json")[0], 400)
        self.assertEqual(len(state["history"]), 1)


if __name__ == "__main__":
    unittest.main()
