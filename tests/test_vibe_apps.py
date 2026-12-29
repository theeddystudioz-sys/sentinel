import base64
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from tests.test_skills import make_context


def _jwt(payload: dict) -> str:
    part = lambda obj: base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
    return f"{part({'alg': 'HS256', 'typ': 'JWT'})}.{part(payload)}.sig"


FAKE_STRIPE_KEY = "sk_" + "live_abcdefghijklmnopqrstuvwxyz1234"

ROOT_HTML = """<!doctype html><html><body>
<form action="/login" method="post">
  <input type="text" name="user"><input type="password" name="pass">
  <input type="file" name="avatar">
</form>
<script>
  const firebaseConfig = { apiKey: "AIzaSyDUMMYKEY00000000000000000000000", authDomain: "demo.firebaseapp.com" };
  const api = "%s";
  const API_TOKEN = "sk-proj-abcdefghijklmnopqrstuvwxyz";
  if (user.role === 'admin') showAdmin();
  const order = '/api/orders/1234';
  const svc = "%s";
</script>
</body></html>""" % (FAKE_STRIPE_KEY, _jwt({"role": "service_role", "sub": "demo"}))


class _VibeHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if self.path == "/":
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Set-Cookie", "session=abc123; Path=/")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self._send(200, b"")
        self.send_header("Access-Control-Allow-Origin", "https://sentinel-check.invalid")
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        if "graphql" in self.path:
            self._send(200, json.dumps({"data": {"__schema": {"queryType": {"name": "Query"}}}}).encode(), "application/json")
        else:
            self._send(204, b"")

    def do_GET(self):
        routes = {
            "/": (ROOT_HTML.encode(), "text/html"),
            "/.env.local": (b"DATABASE_URL=postgres://app:supersecret@db.internal/appdb\nJWT_SECRET=abcdefghijklmnop1234\n", "text/plain"),
            "/openapi.json": (json.dumps({
                "openapi": "3.0.0",
                "paths": {
                    "/api/admin/config": {"get": {"summary": "admin config"}},
                    "/api/orders/{id}": {"get": {"summary": "get order"}},
                },
            }).encode(), "application/json"),
            "/api/debug": (b"ERROR: SQL syntax near 'SELECT * FROM orders'", "text/plain"),
            "/api/admin": (b'{"users": [1, 2, 3]}', "application/json"),
            "/package.json": (b'{"dependencies": {"axios": "^0.21.1", "express": "^4.17.1"}}', "application/json"),
        }
        body, ctype = routes.get(self.path, (b"", "text/plain"))
        self._send(200 if body else 404, body, ctype)


class VibeAppAuditTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _VibeHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_top10_categories_are_detected_passively(self):
        ctx, reg, _ = make_context(self.port, allow_poc=False, engagement_auth=False)
        opt = {"ports": [self.port]}
        results = [
            reg.execute("vibe_app_audit", opt),
            reg.execute("api_graphql_audit", opt),
            reg.execute("auth_session_audit", opt),
        ]
        self.assertTrue(all(r.status == "ok" for r in results))
        categories = {f.category for f in ctx.findings}
        expected = {
            "client-secret", "access-control", "client-side-trust", "upload-surface",
            "api-exposure", "auth-hygiene", "development-exposure", "verbose-error",
            "dependency-risk", "cors-misconfig",
        }
        self.assertTrue(expected.issubset(categories), f"missing: {expected - categories}")
        # Secrets must never appear verbatim in evidence.
        for f in ctx.findings:
            self.assertNotIn(FAKE_STRIPE_KEY, f.evidence)
            self.assertNotIn("supersecret", f.evidence)


if __name__ == "__main__":
    unittest.main()
