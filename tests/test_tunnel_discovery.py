import socket
import tempfile
import threading
import unittest
from pathlib import Path

from sentinel.audit import AuditLog
from sentinel.config import Config
from sentinel.llm import OfflineLLM
from sentinel.scope import Scope
from sentinel.skills.context import SkillContext
from sentinel.skills.registry import SkillRegistry


class _BannerServer:
    def __init__(self, banner: bytes = b"", read_first: bool = False, reply: bytes = b""):
        self.banner = banner
        self.read_first = read_first
        self.reply = reply
        self.server = socket.socket()
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(5)
        self.port = self.server.getsockname()[1]
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        self.server.settimeout(0.2)
        while not self.stop.is_set():
            try:
                conn, _ = self.server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(1)
                if self.read_first:
                    conn.recv(256)
                    conn.sendall(self.reply)
                else:
                    conn.sendall(self.banner)
            except OSError:
                pass
            finally:
                conn.close()

    def close(self):
        self.stop.set()
        self.server.close()


def make_registry(ports):
    tmp = tempfile.mkdtemp(prefix="sentinel-tunnel-")
    cfg = Config.from_dict({
        "scope": {"authorization_ack": "I AM AUTHORIZED", "allow": ["127.0.0.1", "*.example.test"], "allowed_ports": ports},
        "targets": ["127.0.0.1"],
        "scan": {"timeout": 1.0},
        "output_dir": tmp,
    }, base_dir=Path(__file__).resolve().parent.parent)
    ctx = SkillContext(config=cfg, scope=Scope(cfg.scope), audit=AuditLog(Path(tmp) / "audit.jsonl"), llm=OfflineLLM())
    return ctx, SkillRegistry(ctx)


class TunnelDiscoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ssh = _BannerServer(banner=b"SSH-2.0-OpenSSH_8.9p1\r\n")
        cls.socks = _BannerServer(read_first=True, reply=b"\x05\x00")

    @classmethod
    def tearDownClass(cls):
        cls.ssh.close()
        cls.socks.close()

    def test_detects_responding_ssh_and_open_socks5(self):
        ctx, reg = make_registry([self.ssh.port, self.socks.port])
        # Map our ephemeral ports onto known protocol probes for the test
        from sentinel.skills import skill_tunnel_discovery as mod
        original = dict(mod.TCP_PROBES)
        mod.TCP_PROBES = {
            self.ssh.port: ("ssh", None),
            self.socks.port: ("socks5", b"\x05\x01\x00"),
        }
        try:
            result = reg.execute("tunnel_discovery", {})
        finally:
            mod.TCP_PROBES = original
        self.assertEqual(result.status, "ok")
        titles = [f.title for f in result.findings]
        self.assertTrue(any("SSH service responding" in t for t in titles))
        self.assertTrue(any("Open SOCKS5 proxy responding" in t for t in titles))
        self.assertTrue(all(f.confirmed for f in result.findings))
        audit_lines = Path(ctx.audit.path).read_text(encoding="utf-8").splitlines()
        self.assertTrue(any("tunnel_probe" in line for line in audit_lines))

    def test_detects_tunnel_dns_and_entropy_indicators(self):
        ctx, reg = make_registry([80])
        ctx.state["dns_records"] = {
            "app.example.test": [
                {"name": "app.example.test", "type": "CNAME", "value": "my-tunnel.ngrok.io"},
                {"name": "a8f3k9d2e7c1b6a4f0e9d8c7b6a5f4e3d2c1b0a9.zone.example.test", "type": "TXT", "value": "v=spf1"},
            ]
        }
        result = reg.execute("tunnel_discovery", {"host": "app.example.test"})
        titles = [f.title for f in result.findings]
        self.assertTrue(any("ngrok endpoint" in t for t in titles))
        self.assertTrue(any("DNS tunneling indicator" in t for t in titles))


if __name__ == "__main__":
    unittest.main()
