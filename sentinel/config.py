"""Configuration loading and defaults for Sentinel."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .proxy import ProxyConfig

AUTHORIZATION_PHRASE = "I AM AUTHORIZED"

DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 587,
    993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379,
    8080, 8443, 9200, 27017,
]

DEFAULT_HTTP_PATHS = [
    "/",
    "/robots.txt",
    "/.well-known/security.txt",
    "/.env",
    "/.git/config",
    "/backup.sql",
    "/phpinfo.php",
    "/server-status",
    "/actuator/env",
    "/swagger.json",
    "/wp-login.php",
]

DEFAULT_SKILLS = [
    "dns_recon",
    "dns_zone_audit",
    "ct_wayback",
    "port_fingerprint",
    "http_tls_audit",
    "tls_matrix",
    "deep_web",
    "vibe_app_audit",
    "api_graphql_audit",
    "auth_session_audit",
    "tech_fingerprint",
    "secret_exposure",
    "waf_cdn_detection",
    "subdomain_takeover",
    "tunnel_discovery",
    "vuln_rules",
    "cve_lookup",
    "attack_path",
    "poc_validation",
    "remediation_diff",
    "report_writer",
]

DEFAULT_SUBDOMAINS = [
    "www", "api", "dev", "test", "staging", "mail", "admin",
    "portal", "app", "docs", "ftp", "vpn", "db", "metrics",
]

ROOT_DIR = Path(__file__).resolve().parent.parent


class ConfigError(ValueError):
    """Raised when the configuration is missing or invalid."""


@dataclass
class ScopeConfig:
    authorization_ack: str = ""
    allow: list[str] = field(default_factory=list)
    deny: list[str] = field(default_factory=list)
    allowed_ports: list[int | str] = field(default_factory=lambda: list(DEFAULT_PORTS))

    def port_ranges(self) -> list[tuple[int, int]]:
        """Parse integer ports and 'lo-hi' ranges into inclusive bounds."""
        from .scope import ScopeError

        ranges: list[tuple[int, int]] = []
        for entry in self.allowed_ports:
            if isinstance(entry, int):
                ranges.append((entry, entry))
            elif isinstance(entry, str) and "-" in entry:
                lo, hi = entry.split("-", 1)
                if not (lo.strip().isdigit() and hi.strip().isdigit()):
                    raise ScopeError(f"Invalid port range: {entry!r}")
                start, end = int(lo), int(hi)
                if not (1 <= start <= end <= 65535):
                    raise ScopeError(f"Port range out of bounds: {entry!r}")
                ranges.append((start, end))
            elif isinstance(entry, str) and entry.isdigit():
                port = int(entry)
                if not (1 <= port <= 65535):
                    raise ScopeError(f"Port out of bounds: {entry!r}")
                ranges.append((port, port))
            else:
                raise ScopeError(f"Invalid port specification: {entry!r}")
        return ranges

    @property
    def is_acknowledged(self) -> bool:
        return self.authorization_ack.strip().upper() == AUTHORIZATION_PHRASE


@dataclass
class ScanConfig:
    timeout: float = 2.0
    workers: int = 12
    banner_grab: bool = True
    max_bytes: int = 65536
    max_redirects: int = 2
    http_paths: list[str] = field(default_factory=lambda: list(DEFAULT_HTTP_PATHS))


@dataclass
class LLMConfig:
    base_url: str = "http://localhost:11434/v1"
    api_key_env: str = "OPENAI_API_KEY"
    model: str = "llama3.2"
    max_steps: int = 8
    temperature: float = 0.0
    timeout: float = 60.0


@dataclass
class EngagementConfig:
    client_name: str = ""
    reference: str = ""
    written_authorization: bool = False

    @property
    def is_confirmed(self) -> bool:
        return self.written_authorization and bool(self.reference.strip())


@dataclass
class SkillsConfig:
    enabled: list[str] = field(default_factory=lambda: list(DEFAULT_SKILLS))
    allow_external_lookups: bool = False
    allow_poc_validation: bool = False
    max_poc_attempts_per_service: int = 3
    subdomain_wordlist: list[str] = field(default_factory=lambda: list(DEFAULT_SUBDOMAINS))
    max_subdomain_checks: int = 20


@dataclass
class Config:
    scope: ScopeConfig = field(default_factory=ScopeConfig)
    targets: list[str] = field(default_factory=list)
    scan: ScanConfig = field(default_factory=ScanConfig)
    llm: LLMConfig = field(default_factory=LLMConfig)
    skills: SkillsConfig = field(default_factory=SkillsConfig)
    engagement: EngagementConfig = field(default_factory=EngagementConfig)
    proxy: ProxyConfig = field(default_factory=ProxyConfig)
    rules_path: Path = field(default_factory=lambda: ROOT_DIR / "rules" / "catalog.json")
    output_dir: Path = field(default_factory=lambda: ROOT_DIR / "reports")

    @classmethod
    def from_dict(cls, data: dict[str, Any], base_dir: Path | None = None) -> Config:
        base = base_dir or ROOT_DIR
        scope_data = data.get("scope", {})
        scan_data = data.get("scan", {})
        llm_data = data.get("llm", {})
        skills_data = data.get("skills", {})
        engagement_data = data.get("engagement", {})
        proxy_data = data.get("proxy", {})

        def resolve_path(value: str | Path) -> Path:
            p = Path(value)
            return p if p.is_absolute() else (base / p).resolve()

        def parse_ports(raw: list[object]) -> list[int | str]:
            return [p if isinstance(p, str) else int(p) for p in raw]

        return cls(
            scope=ScopeConfig(
                authorization_ack=str(scope_data.get("authorization_ack", "")),
                allow=[str(x) for x in scope_data.get("allow", [])],
                deny=[str(x) for x in scope_data.get("deny", [])],
                allowed_ports=parse_ports(scope_data.get("allowed_ports", DEFAULT_PORTS)),
            ),
            targets=[str(t) for t in data.get("targets", [])],
            scan=ScanConfig(
                timeout=float(scan_data.get("timeout", 2.0)),
                workers=max(1, int(scan_data.get("workers", 12))),
                banner_grab=bool(scan_data.get("banner_grab", True)),
                max_bytes=max(1024, int(scan_data.get("max_bytes", 65536))),
                max_redirects=max(0, int(scan_data.get("max_redirects", 2))),
                http_paths=[str(p) for p in scan_data.get("http_paths", DEFAULT_HTTP_PATHS)],
            ),
            llm=LLMConfig(
                base_url=str(llm_data.get("base_url", "http://localhost:11434/v1")),
                api_key_env=str(llm_data.get("api_key_env", "OPENAI_API_KEY")),
                model=str(llm_data.get("model", "llama3.2")),
                max_steps=max(1, int(llm_data.get("max_steps", 8))),
                temperature=float(llm_data.get("temperature", 0.0)),
                timeout=float(llm_data.get("timeout", 60.0)),
            ),
            skills=SkillsConfig(
                enabled=[str(s) for s in skills_data.get("enabled", DEFAULT_SKILLS)],
                allow_external_lookups=bool(skills_data.get("allow_external_lookups", False)),
                allow_poc_validation=bool(skills_data.get("allow_poc_validation", False)),
                max_poc_attempts_per_service=max(1, int(skills_data.get("max_poc_attempts_per_service", 3))),
                subdomain_wordlist=[str(w) for w in skills_data.get("subdomain_wordlist", DEFAULT_SUBDOMAINS)],
                max_subdomain_checks=max(0, int(skills_data.get("max_subdomain_checks", 20))),
            ),
            engagement=EngagementConfig(
                client_name=str(engagement_data.get("client_name", "")),
                reference=str(engagement_data.get("reference", "")),
                written_authorization=bool(engagement_data.get("written_authorization", False)),
            ),
            proxy=ProxyConfig(
                enabled=bool(proxy_data.get("enabled", False)),
                kind=str(proxy_data.get("kind", "socks5")),
                host=str(proxy_data.get("host", "")),
                port=int(proxy_data.get("port", 9050)),
                username=str(proxy_data.get("username", "")),
                password=str(proxy_data.get("password", "")),
                resolve_via_proxy=bool(proxy_data.get("resolve_via_proxy", False)),
            ),
            rules_path=resolve_path(data.get("rules_path", "rules/catalog.json")),
            output_dir=resolve_path(data.get("output_dir", "reports")),
        )

    @classmethod
    def load(cls, path: str | Path) -> Config:
        p = Path(path)
        if not p.is_file():
            raise ConfigError(f"Config file not found: {p}")
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ConfigError(f"Could not read config {p}: {exc}") from exc
        if not isinstance(raw, dict):
            raise ConfigError("Config root must be a JSON object")
        return cls.from_dict(raw, base_dir=p.resolve().parent)

    def to_template(self, target: str) -> dict[str, Any]:
        """Return an unacknowledged config template for a single target."""
        return {
            "agent": "Sentinel",
            "authorization_note": (
                "Only list systems you own or have written permission to test. "
                "Set scope.authorization_ack to 'I AM AUTHORIZED' when ready."
            ),
            "scope": {
                "authorization_ack": "",
                "allow": [target],
                "deny": [],
                "allowed_ports": list(DEFAULT_PORTS),
            },
            "targets": [target],
            "scan": {
                "timeout": 2.0,
                "workers": 12,
                "banner_grab": True,
                "max_bytes": 65536,
                "max_redirects": 2,
                "http_paths": list(DEFAULT_HTTP_PATHS),
            },
            "llm": {
                "base_url": "http://localhost:11434/v1",
                "api_key_env": "OPENAI_API_KEY",
                "model": "llama3.2",
                "max_steps": 8,
                "temperature": 0.0,
                "timeout": 60,
            },
            "skills": {
                "enabled": list(DEFAULT_SKILLS),
                "allow_external_lookups": False,
                "allow_poc_validation": False,
                "max_poc_attempts_per_service": 3,
                "subdomain_wordlist": list(DEFAULT_SUBDOMAINS),
                "max_subdomain_checks": 20,
            },
            "engagement": {
                "client_name": "",
                "reference": "",
                "written_authorization": False,
            },
            "proxy": {
                "enabled": False,
                "kind": "socks5",
                "host": "",
                "port": 9050,
                "username": "",
                "password": "",
                "resolve_via_proxy": False,
            },
            "rules_path": "rules/catalog.json",
            "output_dir": "reports",
        }


def api_key_for(env_name: str) -> str | None:
    """Read an API key from the environment without ever logging its value."""
    value = os.environ.get(env_name, "").strip()
    return value or None
