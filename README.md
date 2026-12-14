# warren

`warren` is a single-binary Rust DNS server with native iterative recursive resolution and local DNSSEC validation, full authoritative DNS, ad/tracker blocking, encrypted transports, WASI-p2 WebAssembly plugins, peer-to-peer HA config sync, and an embedded Web UI. Configuration is plain JSONC (`*.jsonc` / `*.json`) with full JSON Schema validation, and every operational workflow is scriptable via the CLI (`--json`), REST API, Unix control socket, or native MCP server.

## Features

- **Resolution & Caching**
  - Forwarding over UDP, TCP, DoT (`tls://`), DoH (`https://`), HTTP/3 (`h3://`), DoQ (`quic://`), and `sdns://` stamps with `race_all`, `fastest_n`, and `strict_order` routing, EWMA health scoring, circuit breakers, and optional fallback servers.
  - Native iterative recursive resolver (`upstream.mode: "recursive"`) from IANA root hints with configurable QNAME minimization (relaxed by default), local cryptographic DNSSEC validation, IPv4-only auto-detection, and root/TLD priming.
  - In-memory cache with RFC 8767 serve-stale, background prefetch, optional hour-of-week predictive prefetch, and disk persistence (`cache.bin`).
- **Authoritative DNS**
  - `primary`, `secondary`, and `stub` zones defined inline in JSONC or loaded from BIND master zone files.
  - `ANAME` / `ALIAS` apex flattening and split-horizon view- or CIDR-scoped zones.
  - TSIG (`hmac-sha256` / `hmac-sha384` / `hmac-sha512`), RFC 2136 Dynamic DNS (`UPDATE`), `AXFR`, `IXFR`, `NOTIFY`, and RFC 9103 XFR-over-TLS (`XoT`).
  - Online DNSSEC signing (`ecdsa-p256-sha256`, `ecdsa-p384-sha384`, `ed25519`), `NSEC` / `NSEC3`, registrar `DS` export, and 2-step ZSK/KSK rollovers.
- **Blocking & Split-Horizon**
  - High-speed compiled domain/regex/IP blocklists with auto-detected formats (hosts, Adblock, wildcard, dnsmasq, RPZ, Unbound, Clash), CNAME uncloaking, per-client/group rules, allowlist mode, audit/shadow lists, service bundles, schedules, SafeSearch, and expiring temporary allow/block rules.
  - Split-horizon `views`, static rewrites (`A`/`AAAA`/`CNAME`/`TXT`/`MX`/`SRV`/`PTR`/`CAA`), conditional forwarders, DNS rebinding protection, and built-in Docker/Pangolin rewrite providers.
- **Encrypted Transports & Security**
  - Client-facing DNS-over-TLS (DoT), DNS-over-HTTPS (DoH), and DNS-over-QUIC (DoQ) with hot-reloaded PEM certificates or ACME DNS-01 (Cloudflare), per-client IDs, and RFC 9462 DDR (`_dns.resolver.arpa`).
  - Client ACLs (`acl.allow` / `acl.deny`), RFC 7873 DNS Cookies, and lock-free per-client rate limiting.
- **Extensibility, HA & Operations**
  - Sandboxed WASI-p2 WebAssembly plugins (hot pipeline hooks, background rule/blocklist providers, query loggers, and control endpoints). See [`PLUGINS.md`](PLUGINS.md).
  - Embedded Web UI + `/api/v1` REST API with local users (argon2id), static tokens, and OpenID Connect (OIDC).
  - Built-in local query log ring buffer, Prometheus `/metrics`, `/health`, peer-to-peer config & DNSSEC key sync (`cluster.sync`), keepalived/VRRP integration, and a native MCP server (`warren mcp`).

## Quick Start

### Minimal `config.jsonc`

Create `/etc/warren/config.jsonc` (or `./config/config.jsonc` for Docker):

```jsonc
{
  "$schema": "./warren.schema.json",
  "server": {
    "listen": ["0.0.0.0:53", "[::]:53"],
    "http_listen": "127.0.0.1:8053",
    "control_socket": "/var/lib/warren/control.sock",
    "state_dir": "/var/lib/warren",
  },
  "acl": {
    "allow": ["127.0.0.1/32", "::1/128", "192.168.1.0/24"],
  },
  "upstream": {
    "servers": [
      "tls://1.1.1.1:853#cloudflare-dns.com",
      "tls://9.9.9.9:853#dns.quad9.net",
    ],
  },
  "blocking": {
    "lists": {
      "oisd": { "url": "https://big.oisd.nl/domainswild2" },
    },
    "groups": [
      {
        "name": "lan",
        "clients": ["192.168.1.0/24"],
        "lists": ["oisd"],
      },
    ],
  },
  "querylog": {
    "enabled": true,
  },
}
```

`server.http_listen` binds to loopback (`127.0.0.1:8053`) by default so the management UI and `/api/v1` API are not exposed over plain HTTP. Put a TLS-terminating HTTPS reverse proxy (such as Caddy or nginx) in front—and set `api.trusted_proxies`—before exposing the UI/API on a LAN or untrusted network.

### Docker

Multi-arch images (`linux/amd64`, `linux/arm64`) are published to GHCR with the Web UI and bundled WASM plugins included:

```sh
mkdir -p config state
# Put the config above into config/config.jsonc, then add a Web UI admin user:
docker run --rm -it -v "$PWD/config:/etc/warren" \
  ghcr.io/abs3ntdev/warren:latest -c /etc/warren/config.jsonc user add admin --role admin

# Start warren (host networking preserves real client IPs for ACLs and groups)
docker run -d --name warren \
  --network host \
  --restart unless-stopped \
  --cap-drop ALL --cap-add NET_BIND_SERVICE \
  -v "$PWD/config:/etc/warren" \
  -v "$PWD/state:/var/lib/warren" \
  ghcr.io/abs3ntdev/warren:latest
```

### Static Linux Binaries

Download the static musl binary (`x86_64` or `aarch64`) from [GitHub Releases](https://github.com/abs3ntdev/warren/releases):

```sh
ARCH=x86_64 # or aarch64
curl -fL "https://github.com/abs3ntdev/warren/releases/latest/download/warren-${ARCH}-unknown-linux-musl" \
  -o /usr/local/bin/warren
chmod +x /usr/local/bin/warren

warren -c /etc/warren validate
warren -c /etc/warren serve
```

Verify DNS resolution and health:

```sh
dig @127.0.0.1 example.com
curl -s http://127.0.0.1:8053/health
```

## Diagnostics in the Web UI

- **DNS → Upstreams** compares attempts (including cancelled races) with wins. Recursive failures occur before fallback, so they need not cause a final SERVFAIL. In **Topology**, select **Upstreams** (or **Resolution** in recursive mode) for the final count since start.
- **DNS → Cache** shows stale age, refresh outcomes and predictive hits. Top stale names are approximate since reload and require `querylog.enabled` with `anonymize_client_ip` off. They exclude `stats.system` and query-log exclusions and never appear in `/metrics`.
- **Observe → Readiness** shows passive health samples, rewrite parity and recent incidents. It neither probes DNS nor moves the VIP. Standby popularity sharing is off by default.
- **Devices → Docker and blocked retries** (or **Blocked retries** on a client) groups the last hour of available history by IP and name. Repeats don't prove retries. Current Docker mappings can't identify the sender behind shared NAT.
- **Devices → UniFi name conflicts** compares claims from the `devices` plugin (`unifi.records`) with rewrites. Read-only users need `devices:names` and `devices:unifi` in `api.read_methods` to see this inventory. Admins can add a static alias or pin an address across views. Neither follows DHCP or clears the UniFi conflict.

**Keep pg-querylog unchanged:** omit `config.system_logging` in the plugin. The default `all` writes every event it receives, including system traffic hidden in the UI. [Other modes](PLUGINS.md#system-query-logging) are opt-in. See [rolling upgrades](deploy/README.md#rolling-upgrade) and the [implementation walkthrough](specs/warren-diagnostics.md).

## CLI Quick Reference

All commands accept `-c / --config <path>` (default `/etc/warren`, env `WARREN_CONFIG`), `--socket <path>` (env `WARREN_SOCKET`), and `--json` for machine-readable output.

| Command | Description |
|---|---|
| `warren serve` | Start the DNS server (`SIGHUP` reloads config; `SIGTERM`/`Ctrl-C` persists cache and exits). |
| `warren validate [path]` | Parse and validate a config file or directory (`file:line:col` errors). |
| `warren explain <name> [--client IP] [-t TYPE]` | Trace how the pipeline handles a query stage by stage. |
| `warren why <name> [--client IP] [-t TYPE]` | `explain` plus a one-line verdict and unblock suggestion (`warren allow ...`). |
| `warren triage --client <IP> [--since 5m]` | Rank recent blocked domains for a client to pinpoint breakage. |
| `warren allow\|block <domain> [--for 1h] [--group G]` | Add an expiring temporary allow/block rule (manage with `warren temp list\|remove`). |
| `warren zone <subcommand>` | Manage authoritative zones (`list`, `show`, `check`, `export`, `transfer`, `notify`, `dnssec`). |
| `warren user add\|passwd\|remove\|list <name>` | Manage local Web UI / API users (`api.users`, argon2id). |
| `warren import-pihole <dir> [-o out.jsonc]` | Convert Pi-hole v5/v6 config into warren JSONC. |
| `warren import-adguard <path> [-o out.jsonc]` | Convert `AdGuardHome.yaml` into warren JSONC. |
| `warren import-technitium <dir> [-o out.jsonc]` | Convert Technitium appdata into warren JSONC. |
| `warren mcp [--allow-writes]` | Run a native MCP server over stdio (`--allow-writes` enables temp rules and rollback). |

Run `warren --help` for additional commands (`reload`, `ping`, `stats`, `upstreams`, `diff`, `snapshots`, `rollback`, `test`, `plugin`, `schema`).

## Documentation

- [Getting Started](docs/GETTING_STARTED.md) — Docker and systemd deployment, Web UI auth (local users, OIDC, API tokens), migrating from Pi-hole / AdGuard Home / Technitium, and two-node HA.
- [Recursive Mode & DNSSEC](docs/RECURSIVE.md) — Native iterative resolution, local cryptographic DNSSEC validation, caching, predictive prefetch, verification, and metrics.
- [Authoritative DNS](docs/AUTHORITATIVE.md) — Primary/secondary/stub zones, BIND files, `ANAME` flattening, split-horizon views, TSIG, Dynamic DNS (`UPDATE`), `AXFR`/`IXFR`/`NOTIFY`/`XoT`, online DNSSEC signing, and HA replication.
- [Management API](docs/API.md) — `/api/v1` REST reference, authentication, and OpenAPI/JSON Schema details.
- [WASM Plugins](PLUGINS.md) — WASI-p2 plugin architecture, hooks, capabilities, and SDKs.

## Building from Source

Requires Rust (2024 edition) and, to embed the real Web UI, Node.js 24 + `pnpm` (`just ui`). Without `ui/build`, `cargo build` embeds a placeholder page.

```sh
# 1. Build the embedded Web UI (optional; requires pnpm and just)
just ui

# 2. Build the release binary
cargo build --release
# Output: target/release/warren
```

To build the static Linux musl binaries with the embedded UI using `cargo-zigbuild`:

```sh
just cross
```
