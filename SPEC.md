# warren spec (working name)

Rust DNS server replacing Technitium on Tower (UnPlex, Unraid, x86_64) and DietPi (Raspberry Pi, aarch64), behind keepalived VIP. No UI. Managed by agents via CLI (`--json`) + local control socket + optional MCP.

## Stack
- tokio, hickory-proto / hickory-server / hickory-resolver 0.26.x
- Cache: moka or quick_cache, serve-stale (RFC 8767), prefetch, persisted to disk + restored on boot (cache warming), top-N domain warm on boot.
- Config: JSONC directory (`*.jsonc` / `*.json`, comments + trailing commas, deep-merged), JSON Schema published (schemars, `$schema` reference in every file), git is source of truth on both nodes.
- Control: Unix socket JSON-RPC used by CLI; `/metrics` + `/health` HTTP on a separate port.

## Resolution pipeline (in order)
1. ACL: allow 127.0.0.1, ::1, 192.168.0.0/16, 100.64.0.0/10 (Tailscale). Drop ANY and malformed.
2. Temporary rules (expiring allow/block, per group).
3. Split DNS rewrites, most specific wins (exact > longer wildcard > shorter wildcard):
   - static rewrites from config (`answer = ip` | `action = "upstream"`)
   - Pangolin provider: resources on local sites ("Home", "Home Host") -> Caddy IP; remote sites -> upstream
   - Docker provider: containers on network `shipyard` -> Caddy IP for `<name>.asdf.cafe` (configurable)
4. Local zones / conditional forwarding: `lan` and `0.168.192.in-addr.arpa` -> 192.168.0.1.
5. Blocking: per-client-group via CIDR map; list URLs (domain lists, hagezi wildcard format = suffix match), allowlist, blocked list; response NXDOMAIN TTL 30; refresh 24h.
6. Cache -> upstream forwarders (default tier, then optional `upstream.fallback_servers` on failure only). Default and conditional forwarders accept UDP, TCP, DoT (`tls://`), DoH (`https://`), forced HTTP/3 DoH (`h3://`), DoQ (`quic://`), and supported `sdns://` resolver stamps. DoH uses POST to `/path`. Configure literal UDP `upstream.bootstrap_servers` to resolve endpoint hostnames. For literal endpoints such as `https://[IPv6]:port/path#dns-name`, the optional fragment sets the verified certificate identity without resolving that name. Without it, the certificate must cover the IP. No userinfo or query string.
7. Rebinding protection: strip private IPs from upstream answers unless domain is in private_domains (home.arpa, lan, asdf.cafe) or rule is local.

Every decision is recorded in a `Trace` so `explain <name> --client <ip>` returns which stage/rule decided.

## Ops features
- `import-technitium <dir>`: convert Technitium config dir (apps/*/dnsApp.config, zones) to our JSONC.
- Snapshots: every apply stores config snapshot; `rollback`, `diff` (compare answers for top-1000 queried domains between current and candidate config).
- Temp rules: `allow youtube.com --for 1h --group iot`.
- ntfy alerts: failover, list update failure, upstream failure, node config drift.
- Prometheus metrics + Grafana dashboard JSON in `deploy/`.
- Query log: SQLite (local per node).
- Peer sync: nodes compare config hash; drift alerts.
- Deploy: static musl builds x86_64 + aarch64, Dockerfile, systemd unit, keepalived check script (real `dig` query).
