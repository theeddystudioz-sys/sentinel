import socket
import struct
import tempfile
import threading
import unittest
from pathlib import Path

from sentinel.config import Config
from sentinel.proxy import ProxyConfig, proxy_connect


class _FakeSocks5:
    def __init__(self):
        self.requested = None
        self.server = socket.socket()
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(1)
        self.port = self.server.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        try:
            conn, _ = self.server.accept()
            conn.settimeout(2)
            greeting = conn.recv(4)
            conn.sendall(b"\x05\x00")
            header = conn.recv(4)  # VER CMD RSV ATYP
            atyp = header[3]
            if atyp == 0x03:
                length = conn.recv(1)[0]
                host = conn.recv(length).decode("ascii")
            elif atyp == 0x01:
                host = socket.inet_ntoa(conn.recv(4))
            else:
                host = ""
            port = struct.unpack("!H", conn.recv(2))[0]
            self.requested = (host, port)
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", 0))
            conn.close()
        except OSError:
            pass

    def close(self):
        self.server.close()


class _FakeHttpConnect:
    def __init__(self):
        self.request_line = ""
        self.server = socket.socket()
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(1)
        self.port = self.server.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        try:
            conn, _ = self.server.accept()
            conn.settimeout(2)
            data = b""
            while b"\r\n\r\n" not in data:
                data += conn.recv(1024)
            self.request_line = data.split(b"\r\n", 1)[0].decode("ascii")
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            conn.close()
        except OSError:
            pass

    def close(self):
        self.server.close()


class ProxyTests(unittest.TestCase):
    def test_socks5_sends_requested_host_to_proxy(self):
        fake = _FakeSocks5()
        try:
            proxy = ProxyConfig(enabled=True, kind="socks5", host="127.0.0.1", port=fake.port, resolve_via_proxy=True)
            sock = proxy_connect(proxy, "example.test", 443, 2.0)
            sock.close()
            self.assertEqual(fake.requested, ("example.test", 443))
        finally:
            fake.close()

    def test_http_connect_request_line(self):
        fake = _FakeHttpConnect()
        try:
            proxy = ProxyConfig(enabled=True, kind="http", host="127.0.0.1", port=fake.port)
            sock = proxy_connect(proxy, "example.test", 443, 2.0)
            sock.close()
            self.assertEqual(fake.request_line, "CONNECT example.test:443 HTTP/1.1")
        finally:
            fake.close()

    def test_proxy_enabled_but_unconfigured_fails_closed(self):
        from sentinel.agent import SentinelAgent

        tmp = tempfile.mkdtemp(prefix="sentinel-proxy-test-")
        cfg = Config.from_dict({
            "scope": {"authorization_ack": "I AM AUTHORIZED", "allow": ["127.0.0.1"], "allowed_ports": [80]},
            "targets": ["127.0.0.1:80"],
            "proxy": {"enabled": True, "host": ""},
            "skills": {
                "enabled": ["port_fingerprint", "report_writer"],
                "allow_poc_validation": False,
                "allow_external_lookups": False,
            },
            "output_dir": tmp,
        }, base_dir=Path(__file__).resolve().parent.parent)
        result = SentinelAgent(cfg, offline=True).run()
        port_run = next(r for r in result.skill_runs if r["skill"] == "port_fingerprint")
        self.assertIn("refusing a direct connection", port_run["message"])


if __name__ == "__main__":
    unittest.main()
