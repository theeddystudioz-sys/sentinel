# Sentinel — Authorized Security Assessment Agent

Sentinel is a stdlib-only Python AI agent for **authorized** security assessments.
Give it an in-scope website or host, and it performs reconnaissance, deep web/TLS
auditing, vulnerability rule matching, optional advisory lookup, gated
non-destructive impact validation, and writes a disclosure-ready Markdown + JSON
report with evidence, impact and remediation.

> **Authorization requirement:** Sentinel refuses to run unless the config has
> `scope.authorization_ack: "I AM AUTHORIZED"` plus an explicit `scope.allow`
> list. Only assess systems you own or have written permission to test.

## The seventeen skills

| Skill | What it does |
| --- | --- |
| `dns_recon` | A/AAAA/CNAME/MX/NS/TXT/CAA/DNSKEY, reverse DNS, optional in-scope subdomain checks |
| `ct_wayback` | Certificate Transparency subdomains + Wayback archived URLs (opt-in pinned read-only APIs) |
| `port_fingerprint` | TCP connect scan (default ports or `--full-ports` 1–65535) + passive banner/version fingerprinting |
| `http_tls_audit` | Security headers, cookies, CORS, TLS version/cipher/cert, robots.txt, security.txt disclosure contacts, sensitive-path indicators |
| `tls_matrix` | Per-version TLS handshake matrix, ALPN, cipher suite checks, DNSSEC/CAA records |
| `deep_web` | Script and source-map extraction, CSP/CORS matrix, TRACE/OPTIONS methods, directory listings, backup-file indicators |
| `tech_fingerprint` | CMS/framework identification from headers, cookies and HTML; feeds version candidates into CVE lookup |
| `secret_exposure` | Redacted detection of API keys, private keys, JWTs and credential assignments in fetched bodies |
| `waf_cdn_detection` | Identify WAF/CDN layers (Cloudflare, Akamai, AWS WAF, Fastly, Sucuri, etc.) to contextualize results |
| `subdomain_takeover` | Dangling CNAMEs to third-party providers plus read-only unclaimed-resource fingerprint checks |
| `tunnel_discovery` | Exposed remote-access/tunnel endpoints: read-only SSH/Telnet/RDP/VNC/SOCKS5/HTTP-proxy greeting checks, ngrok/Cloudflare Tunnel/Tailscale indicators, DNS-tunneling label heuristics |
| `vuln_rules` | Matches banners/versions against the offline `rules/catalog.json` |
| `cve_lookup` | Optional NVD/OSV advisory enrichment with CVSS severity (opt-in, pinned read-only APIs) |
| `attack_path` | Correlate findings into risk chains + optional FIRST EPSS exploit-probability ranking |
| `poc_validation` | Gated, read-only impact confirmation: curated vendor default credentials (HTTP Basic, FTP, Redis AUTH) and redacted sensitive-path confirmation — **only** with `allow_poc_validation=true` and a written engagement reference |
| `remediation_diff` | Compare current findings against a previous JSON report (`--baseline`) to show fixed/new/remaining |
| `report_writer` | Executive summary + Markdown/JSON disclosure report |

Add a skill by dropping `skill_<name>.py` into `sentinel/skills/` with a `Skill`
subclass and `SkillSpec`; the registry auto-discovers it.

## Web interface (portable, no config editing)

Requires Python 3.10+ on the machine (no pip packages). Copy the whole
Sentinel folder to another laptop, then either double-click
`START_Sentinel.bat` (Windows) or run:

```powershell
python run.py ui
```

Open `http://127.0.0.1:8765` (the browser opens automatically). Type a
target (IP, hostname, URL or `host:port`), tick **I AM AUTHORIZED**, click
**Check Scope**, then **Start Assessment**. Sentinel builds the config from
your input, enforces the same authorization/scope gates as the CLI, streams
live skill activity and findings, and links to the generated Markdown, JSON
and audit files in `reports/`. Advanced options (extra allow/CIDR lists,
ports, full sweep, skill selection, proxy, PoC engagement, baseline diff,
LLM mode) are under **Scope, ports, skills & options**.

The UI listens on `127.0.0.1` only, requires a valid `Host` header and a
per-launch token for state-changing requests, and never writes a config file.

## Quick start

Requires Python 3.10+ (no pip packages).

```powershell
python run.py init-config --out config.json --target 127.0.0.1
```

Edit `config.json`: set `scope.authorization_ack` to `"I AM AUTHORIZED"` and
list only hosts/CIDRs/wildcards you are permitted to test (e.g. `"192.168.56.0/24"`,
`"*.yourdomain.com"`).

```powershell
python run.py check-scope 127.0.0.1 --config config.json
python run.py skills --config config.json
python run.py scan --config config.json --offline
```

### Full port sweep

```powershell
python run.py scan --config config.json --offline --full-ports
```

Or permanently set `"allowed_ports": ["1-65535"]` in `scope`. Full sweeps are
rate-limited by `scan.workers` and `scan.timeout`; expect longer runtimes on
filtered networks.

To verify fixes after remediation, pass a previous report as a baseline:

```powershell
python run.py scan --config config.json --offline --baseline 20261226-120000.json
```

### LLM-driven mode

```powershell
python run.py scan --config config.json
```

Omit `--offline` to enable LLM-driven mode.

`llm.base_url` accepts any OpenAI-compatible endpoint (local Ollama by default;
set `llm.api_key_env` for hosted providers). The LLM may only request enabled
skills through the registry — it cannot run shell commands, write arbitrary
files, or contact out-of-scope hosts. Tool output is framed as untrusted data to
resist prompt injection. If the LLM is unavailable, Sentinel falls back to the
deterministic pipeline.

### Authorized impact validation (PoC skill)

For contracted engagements where demonstrating impact is required:

```json
"engagement": {
  "client_name": "Acme Ltd",
  "reference": "PENTEST-2026-001 / signed SOW",
  "written_authorization": true
},
"skills": {
  "allow_poc_validation": true,
  "max_poc_attempts_per_service": 3
}
```

This enables non-destructive checks only: a tiny curated list of vendor default
credentials, read-only `PING`-level verification, and re-reading flagged exposed
paths with secrets redacted. There is **no** brute-forcing, exploitation, file
access, payload delivery, persistence or lateral movement. Every attempt is
logged to `reports/audit.jsonl` and confirmed findings are tagged `confirmed: true`
with impact and reproduction steps in the client report.

### IP privacy / traffic routing (fail closed)

Your MAC address is a local link-layer identifier and is never sent to a remote
website; Sentinel does not spoof MAC addresses or forge source IPs (TCP scans
cannot work with a spoofed source IP). To avoid exposing your direct IP to
scanned targets, route Sentinel through your own VPN, Tor SOCKS port, or a
dedicated jump host:

```json
"proxy": {
  "enabled": true,
  "kind": "socks5",
  "host": "127.0.0.1",
  "port": 9050,
  "resolve_via_proxy": true
}
```

`kind` can be `socks5` (with optional `username`/`password`) or `http` (HTTP
CONNECT). Verify the path before scanning:

```powershell
python run.py check-proxy --config config.json
```

When `proxy.enabled` is true, Sentinel **fails closed**: if the proxy is
misconfigured or unreachable, no direct connection is attempted. Every target
connection (port sweep, HTTP/TLS, banners, validation checks, advisory API)
uses the proxy path.

**Anonymity is not guaranteed.** The target sees your proxy/VPN/Tor exit IP,
not your home IP, but DNS queries made by `dns_recon` use the system resolver
unless your OS/VPN routes DNS through the same tunnel; proxy/VPN operators can
log traffic; and traffic correlation or account reuse can deanonymize you.
Always use your own trusted exit and keep the authorization scope intact.

### Advisory lookup (opt-in)

Set `skills.allow_external_lookups: true` to allow read-only queries to pinned
`services.nvd.nist.gov` / `api.osv.dev`. Product/version strings from banners
are sent to those APIs; all other destinations are blocked.

## Live dashboard

Run a scan with `--dashboard` (localhost only, `127.0.0.1`):

```powershell
python run.py scan --config config.json --offline --dashboard --dashboard-port 8765
```

Open `http://127.0.0.1:8765` to watch skills run, findings appear live, severity
counts and confirmed-impact badges update in real time. State is written to
`reports/live.json`; you can also view it later with `python run.py dashboard`.

## Reports

`reports/<timestamp>.md`, `reports/<timestamp>.json`, and `reports/audit.jsonl`.
Reports include scope, engagement reference, severity table, evidence, impact,
reproduction steps, remediation, security.txt contacts, and a skill activity log.

## Tests

```powershell
python -m unittest discover -s tests -v
```

## Design notes

- **Deny by default:** empty allowlist or missing acknowledgement stops the run.
- **DNS rebinding protection:** every resolved IP for a hostname is checked
  against the allowlist before connecting; connections go to the validated IP
  while preserving `Host` and TLS SNI.
- **Sensitive ranges:** link-local / cloud metadata (`169.254.169.254`) and
  reserved ranges are blocked unless explicitly allowlisted.
- **Auditability:** every skill start/end, scope denial, redirect block, PoC
  attempt and finding is recorded in JSONL.
