"""Command-line interface for Sentinel."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .agent import SentinelAgent
from .config import Config, ConfigError
from .report import render_markdown
from .scope import Scope, ScopeError, summarize_scope, targets_within

DEFAULT_CONFIG = Path(__file__).resolve().parent.parent / "config.example.json"


def _load_config(path: str | Path | None) -> Config:
    return Config.load(path or DEFAULT_CONFIG)


def cmd_init_config(args: argparse.Namespace) -> int:
    config = Config()
    template = config.to_template(args.target)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(template, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote template to {out}")
    print("Next: set scope.authorization_ack to 'I AM AUTHORIZED' for targets you are permitted to test.")
    return 0


def cmd_check_scope(args: argparse.Namespace) -> int:
    try:
        config = _load_config(args.config)
        scope = Scope(config.scope)
        scope.require_authorization()
        resolved = targets_within(scope, [args.target])
    except (ConfigError, ScopeError) as exc:
        print(f"SCOPE DENIED: {exc}", file=sys.stderr)
        return 2
    print("SCOPE OK")
    print(json.dumps({
        "requested": args.target,
        "resolved": [{"host": t.host, "ip": t.ip, "addresses": list(t.addresses), "port": t.port} for t in resolved],
        "scope": summarize_scope(scope),
    }, indent=2))
    return 0


def cmd_skills(args: argparse.Namespace) -> int:
    try:
        config = _load_config(args.config)
        agent = SentinelAgent(config, offline=True)
        rows = agent.registry.specs()
    except (ConfigError, ScopeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"Enabled skills ({len(rows)}):")
    for spec in rows:
        print(f"  - {spec['name']:20s} [{spec['category']:10s}] {spec['description']}")
    return 0


def cmd_check_proxy(args: argparse.Namespace) -> int:
    import ssl
    from .proxy import proxy_connect

    try:
        config = _load_config(args.config)
        proxy = config.proxy
        if not proxy.enabled:
            print("Proxy is disabled in config; target traffic would use your direct IP.", file=sys.stderr)
            return 1
        if not proxy.active:
            print("Proxy is enabled but host/port is missing; Sentinel will refuse direct connections.", file=sys.stderr)
            return 2
        host = "services.nvd.nist.gov"
        sock = proxy_connect(proxy, host, 443, 5.0)
        with ssl.create_default_context().wrap_socket(sock, server_hostname=host) as tls:
            print(f"PROXY OK: {proxy.kind} via {proxy.host}:{proxy.port}, TLS {tls.version()}")
        print("Target connections will exit via your proxy/VPN/Tor, not your direct IP.")
        print("Note: ensure DNS is routed through the same tunnel (VPN DNS / Tor DNS) to avoid DNS leaks.")
        return 0
    except Exception as exc:  # noqa: BLE001 - user-facing diagnostic
        print(f"PROXY CHECK FAILED: {type(exc).__name__}: {exc}", file=sys.stderr)
        print("Sentinel fails closed when proxy.enabled=true: no direct connection will be attempted.", file=sys.stderr)
        return 2


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        config = _load_config(args.config)
        if args.full_ports:
            config.scope.allowed_ports = ["1-65535"]
        agent = SentinelAgent(
            config, offline=args.offline,
            dashboard=args.dashboard, dashboard_port=args.dashboard_port,
        )
        if agent.dashboard_url:
            print(f"Live dashboard: {agent.dashboard_url}")
        result = agent.run(full_port_range=args.full_ports, baseline=args.baseline)
    except (ConfigError, ScopeError) as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    threshold = {"none": 99, "info": 4, "low": 3, "medium": 2, "high": 1, "critical": 0}[args.fail_on]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    breached = [f for f in result.findings if order.get(f.severity, 9) <= threshold]
    if breached:
        print(
            f"FAIL: {len(breached)} finding(s) at or above '--fail-on {args.fail_on}'",
            file=sys.stderr,
        )
    if args.format == "md":
        print(render_markdown(result))
    elif args.format == "json":
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    else:
        finds = result.to_dict().get("skill_runs", [])
        paths = [r.get("data_summary", {}).get(k) for r in finds if r.get("skill") == "report_writer" for k in ("markdown", "json")]
        print(f"Sentinel complete: {result.summary['total_findings']} finding(s), overall risk: {result.summary['overall_risk']}")
        for path in paths:
            if path:
                print(f"  Report: {path}")
        print(f"  Audit:  {result.audit_path}")
    return 1 if breached else 0


def cmd_dashboard(args: argparse.Namespace) -> int:
    from .dashboard import start_dashboard

    config = _load_config(args.config)
    state_path = config.output_dir / "live.json"
    try:
        server = start_dashboard(state_path, args.port, start_in_thread=False)
    except OSError as exc:
        print(f"Could not start dashboard: {exc}", file=sys.stderr)
        return 2
    print(f"Sentinel dashboard running at http://127.0.0.1:{args.port} (state: {state_path})")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
    return 0


def cmd_ui(args: argparse.Namespace) -> int:
    from .ui import start_ui

    try:
        start_ui(port=args.port, open_browser=not args.no_browser)
    except OSError as exc:
        print(f"Could not start Sentinel UI: {exc}", file=sys.stderr)
        return 2
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinel", description="Sentinel — authorized security assessment agent")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init-config", help="Create an unacknowledged config template")
    p.add_argument("--out", default="config.json")
    p.add_argument("--target", required=True)
    p.set_defaults(func=cmd_init_config)

    p = sub.add_parser("check-scope", help="Validate a target against the configured scope")
    p.add_argument("--config", default=None)
    p.add_argument("target")
    p.set_defaults(func=cmd_check_scope)

    p = sub.add_parser("skills", help="List enabled skills")
    p.add_argument("--config", default=None)
    p.set_defaults(func=cmd_skills)

    p = sub.add_parser("check-proxy", help="Verify configured SOCKS5/HTTP proxy routing and TLS")
    p.add_argument("--config", default=None)
    p.set_defaults(func=cmd_check_proxy)

    p = sub.add_parser("scan", help="Run a full authorized assessment")
    p.add_argument("--config", default=None)
    p.add_argument("--offline", action="store_true", help="Use the deterministic pipeline without an LLM")
    p.add_argument("--full-ports", action="store_true", help="Allow a full 1-65535 TCP port sweep")
    p.add_argument("--baseline", default=None, help="Baseline JSON report filename inside output_dir to diff against")
    p.add_argument("--dashboard", action="store_true", help="Start a localhost live dashboard during the scan")
    p.add_argument("--dashboard-port", type=int, default=8765)
    p.add_argument("--format", choices=["both", "md", "json"], default="both")
    p.add_argument("--fail-on", choices=["none", "info", "low", "medium", "high", "critical"], default="none",
                   help="Exit with code 1 if any finding is at or above this severity (for CI)")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("dashboard", help="Serve the live dashboard for an existing assessment state")
    p.add_argument("--config", default=None)
    p.add_argument("--port", type=int, default=8765)
    p.set_defaults(func=cmd_dashboard)

    p = sub.add_parser("ui", help="Start the local web interface (browser)")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--no-browser", action="store_true", help="Do not auto-open the browser")
    p.set_defaults(func=cmd_ui)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
