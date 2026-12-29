import unittest

from sentinel.config import ScopeConfig
from sentinel.scope import Scope, ScopeError, normalize_target, targets_within


def make_scope(allow=None, deny=None, ack="I AM AUTHORIZED", ports=None):
    return Scope(ScopeConfig(
        authorization_ack=ack,
        allow=allow if allow is not None else ["127.0.0.1"],
        deny=deny or [],
        allowed_ports=ports if ports is not None else [80, 443, 8080],
    ))


class ScopeTests(unittest.TestCase):
    def test_missing_ack_blocks_everything(self):
        scope = make_scope(ack="")
        with self.assertRaises(ScopeError):
            scope.check_hostname("127.0.0.1")

    def test_empty_allowlist_blocks_everything(self):
        scope = make_scope(allow=[])
        with self.assertRaises(ScopeError):
            scope.check_hostname("127.0.0.1")

    def test_deny_wins_over_allow(self):
        scope = make_scope(allow=["127.0.0.0/8"], deny=["127.0.0.2"])
        scope.check_hostname("127.0.0.1")
        with self.assertRaises(ScopeError):
            scope.check_hostname("127.0.0.2")

    def test_cidr_and_port_ranges(self):
        scope = make_scope(allow=["192.168.56.0/24"], ports=["1-65535"])
        scope.check_hostname("192.168.56.10")
        scope.check_port(1)
        scope.check_port(65535)
        with self.assertRaises(ScopeError):
            scope.check_hostname("192.168.57.10")
        with self.assertRaises(ScopeError):
            scope.check_port(0)

    def test_wildcard_domain_suffix(self):
        scope = make_scope(allow=["*.example.test"], deny=["admin.example.test"])
        scope.check_hostname("www.example.test")
        with self.assertRaises(ScopeError):
            scope.check_hostname("admin.example.test")
        with self.assertRaises(ScopeError):
            scope.check_hostname("example.test")
        with self.assertRaises(ScopeError):
            scope.check_hostname("evil-example.test")

    def test_sensitive_metadata_ip_blocked_by_default(self):
        scope = make_scope(allow=["0.0.0.0/0"])
        with self.assertRaises(ScopeError):
            scope.check_ip("169.254.169.254")
        explicit = make_scope(allow=["169.254.169.254"])
        explicit.check_ip("169.254.169.254")

    def test_dns_rebinding_mixed_answers_rejected(self):
        scope = make_scope(allow=["93.184.216.34"])
        fake_infos = [
            (2, 1, 6, "", ("93.184.216.34", 80)),
            (2, 1, 6, "", ("169.254.169.254", 80)),
        ]
        with self.assertRaises(ScopeError):
            scope.resolve("rebind.example.test", 80, resolver=lambda *a, **k: fake_infos)

    def test_normalize_target(self):
        self.assertEqual(normalize_target("https://user:pass@Example.com:8443/path?q=1"), "example.com")
        self.assertEqual(normalize_target("[::1]:8080"), "::1")
        self.assertEqual(normalize_target("192.168.1.5:22"), "192.168.1.5")

    def test_targets_within_preserves_explicit_port(self):
        scope = make_scope(ports=[80, 8443])
        resolved = targets_within(scope, ["https://127.0.0.1:8443/"])
        self.assertEqual(resolved[0].port, 8443)
        self.assertEqual(resolved[0].ip, "127.0.0.1")


if __name__ == "__main__":
    unittest.main()
