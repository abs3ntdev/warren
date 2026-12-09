# Getting Started

This guide covers deploying `warren` with Docker or systemd, enabling Web UI and API authentication, migrating from existing DNS servers, and configuring a two-node HA cluster.

## Minimal Configuration

`warren` reads either a single `.jsonc` file or a directory of `*.jsonc` / `*.json` files merged in lexical order (objects merge, arrays concatenate). A sibling or directory file named `local.jsonc` is applied last as a node-local overlay and is never synced between peers.

Generate the JSON Schema next to your config for editor autocompletion:

```sh
warren schema -o /etc/warren/warren.schema.json
```

Minimal `/etc/warren/config.jsonc`:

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
  "cache": {
    "max_entries": 100000,
    "serve_stale_secs": 259200,
    "prefetch_secs": 10,
    "persist": true,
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
    "max_entries": 50000,
  },
}
```

`server.http_listen` binds to loopback (`127.0.0.1:8053`) by default so the management UI and `/api/v1` API are not exposed over plain HTTP. Put a TLS-terminating HTTPS reverse proxy (such as Caddy or nginx) in front—and set `api.trusted_proxies`—before exposing the UI/API on a LAN or untrusted network.

Validate before starting:

```sh
warren -c /etc/warren validate
```

## Running with Docker

Host networking (`network_mode: host`) is recommended so `warren` sees real client IP addresses for ACLs, split-horizon views, and per-group blocking.

`docker-compose.yml`:

```yaml
services:
  warren:
    image: ghcr.io/abs3ntdev/warren:latest
    container_name: warren
    network_mode: host
    restart: unless-stopped
    user: "65532:65532"
    read_only: true
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE
    security_opt:
      - no-new-privileges:true
    tmpfs:
      - /tmp
    environment:
      RUST_LOG: info
      WARREN_CONFIG: /etc/warren
    volumes:
      - ./config:/etc/warren
      - ./state:/var/lib/warren
    healthcheck:
      test: ["CMD", "/usr/local/bin/warren", "ping"]
      interval: 60s
```

Ensure `./config` and `./state` are writable by UID/GID `65532` (the distroless `nonroot` user), or adjust `user:` to match your host directory ownership:

```sh
mkdir -p config state
chown 65532:65532 config state
docker compose up -d
```

Run CLI commands against a running container with `docker exec`:

```sh
docker exec warren warren stats
docker exec warren warren why ads.example.com --client 192.168.1.50
```

## Running with systemd

Install the static binary and systemd unit from [`deploy/systemd/warren.service`](../deploy/systemd/warren.service):

```sh
ARCH=x86_64 # or aarch64
curl -fL "https://github.com/abs3ntdev/warren/releases/latest/download/warren-${ARCH}-unknown-linux-musl" \
  -o /usr/local/bin/warren
chmod 755 /usr/local/bin/warren

install -Dm644 deploy/systemd/warren.service /etc/systemd/system/warren.service
systemctl daemon-reload
systemctl enable --now warren
```

Key properties of the shipped unit:
- Runs `warren -c /etc/warren validate` in `ExecStartPre` before starting.
- Uses `DynamicUser=yes`, `StateDirectory=warren` (`/var/lib/warren`), and `AmbientCapabilities=CAP_NET_BIND_SERVICE` so port 53 binds without running as root.
- `systemctl reload warren` sends `SIGHUP` for zero-downtime config reload.

If `systemd-resolved` is already listening on `127.0.0.53:53`, either disable its stub listener (`DNSStubListener=no` in `/etc/systemd/resolved.conf`) or bind `server.listen` to specific host interface IPs instead of `0.0.0.0:53`.

## Web UI and API Authentication

The embedded Web UI is served on `server.http_listen` (default `http://127.0.0.1:8053`). The `/api/v1` management API stays disabled (`404`) until at least one local user, static token, or OIDC provider is configured under `api`.

Set `"api": { "ui": false }` if you want to serve `/api/v1`, `/health`, and `/metrics` without the Web UI.

### Local Admin User (`warren user add`)

Create a local user with an argon2id password hash. The command edits your config file in place while preserving comments:

```sh
warren -c /etc/warren/config.jsonc user add admin --role admin
warren reload
```

For non-interactive scripts, pipe the password via stdin:

```sh
printf '%s\n' "$ADMIN_PASSWORD" | warren -c /etc/warren/config.jsonc user add admin --role admin --password-stdin
```

Other user commands: `warren user passwd <name>`, `warren user remove <name>`, and `warren user list`. Valid roles are `admin` (read/write) and `read` (read-only).

### Static API Tokens

Use `api.tokens` for automation, scripts, Prometheus/Grafana queries, or HA peer sync. Keep secrets in environment variables (`env`) or separate files (`file`, relative to the config directory):

```jsonc
"api": {
  "tokens": [
    { "name": "automation", "role": "admin", "secret": { "env": "WARREN_API_TOKEN" } },
    { "name": "metrics", "role": "read", "secret": { "file": "metrics.token" } },
  ],
}
```

Pass the token in `Authorization: Bearer <token>`.

### OpenID Connect (OIDC)

Configure `api.oidc` to sign in through any standard OIDC provider (such as Pocket ID, Authelia, Authentik, or Keycloak):

```jsonc
"api": {
  "session_secret": { "file": "session.secret" }, // >= 32 bytes; share across HA nodes
  "oidc": {
    "issuer": "https://id.example.com",
    "client_id": "warren",
    "client_secret": { "file": "oidc-client.secret" }, // omit for public PKCE clients
    "redirect_url": "https://dns.example.com/api/v1/auth/oidc/callback",
    "admin_groups": ["dns-admins"],
    "read_groups": ["dns-readers"],
    "default_role": "deny", // "deny" | "read" | "admin"
    "display_name": "SSO",
  },
}
```

See [`docs/API.md`](API.md) for session lifetimes, login lockouts, and reverse proxy (`api.trusted_proxies`) configuration.

## Migrating from Other DNS Servers

`warren` includes offline importers that convert existing configs into validated JSONC. Review the generated file, adjust `server` and `acl.allow` as needed, then run `warren validate`.

### Pi-hole (v5 or v6)

Imports `pihole.toml`, `custom.list`, `adlists.list`, and related local DNS / allow / block rules:

```sh
warren import-pihole /etc/pihole -o /etc/warren/config.jsonc
warren -c /etc/warren/config.jsonc validate
```

### AdGuard Home

Imports upstreams, blocklists, rewrites, filters, and client rules from `AdGuardHome.yaml` (or the directory containing it):

```sh
warren import-adguard /opt/AdGuardHome/AdGuardHome.yaml -o /etc/warren/config.jsonc
warren -c /etc/warren/config.jsonc validate
```

To convert a standalone AdGuard upstream rule file into conditional forwarders:

```sh
warren import-adguard-upstreams upstreams.txt --bootstrap-server 1.1.1.1
```

### Technitium DNS Server

Imports `apps/*/dnsApp.config` and `zones/*.zone` from a Technitium appdata directory:

```sh
warren import-technitium /etc/dns -o /etc/warren/config.jsonc
warren -c /etc/warren/config.jsonc validate
```

## Two-Node HA Setup

A standard HA deployment runs two `warren` nodes behind a shared keepalived VRRP virtual IP (for example, `192.168.1.53`), with peer-to-peer config sync keeping shared files identical while `local.jsonc` holds host-specific overrides.

### 1. Shared Config (`/etc/warren/config.jsonc`)

Create a shared peer token file (`/etc/warren/peer.token`) and session secret (`/etc/warren/session.secret`, at least 32 random bytes) on both nodes (`chmod 600`), and reference them in `config.jsonc`:

```jsonc
{
  "api": {
    "session_secret": { "file": "session.secret" },
    "advertise_addresses": ["192.168.1.53"],
    "tokens": [
      { "name": "peer-sync", "role": "admin", "secret": { "file": "peer.token" } },
    ],
  },
  "cluster": {
    "peer_token_file": "peer.token",
    "sync": {
      "mode": "auto",            // "auto" | "manual" | "off"
      "sync_temp_rules": true,   // replicate temporary allow/block rules
      "sync_dnssec_keys": false, // set true if both nodes serve signed primary zones
    },
  },
}
```

### 2. Node-Local Overlay (`/etc/warren/local.jsonc`)

`local.jsonc` is merged last on each host and never leaves the node. Point each node at its peer over `https://` (via each node's TLS reverse proxy) so bearer tokens, synced configs, and optional DNSSEC keys are encrypted in transit:

**Node 1 (`192.168.1.10`) `/etc/warren/local.jsonc`:**

```jsonc
{
  "cluster": {
    "node_name": "dns1",
    "peers": ["https://dns2.example.com"],
  },
}
```

**Node 2 (`192.168.1.11`) `/etc/warren/local.jsonc`:**

```jsonc
{
  "cluster": {
    "node_name": "dns2",
    "peers": ["https://dns1.example.com"],
  },
}
```

> **Note:** Only use plain `http://` peer URLs if inter-node traffic is already protected by an encrypted private tunnel (such as WireGuard or a tailnet).

With `cluster.sync.mode: "auto"`, any config edit (Web UI, API, or file edit on disk) is pushed to the peer after `debounce_ms` (default 2000 ms). Sync is fast-forward only: if both nodes are edited independently, the receiver returns a conflict instead of silently overwriting changes.

### 3. Optional DNSSEC Key Sync (`sync_dnssec_keys`)

If you host DNSSEC-signed primary authoritative zones on both HA nodes (instead of primary-to-secondary AXFR/IXFR), enable `"sync_dnssec_keys": true` under `cluster.sync` (or toggle it under **Settings -> Cluster Sync** in the Web UI). This includes `<state_dir>/dnssec/` key files in authenticated peer pushes so both nodes sign with identical KSK/ZSK material.

### 4. keepalived / VRRP Failover

Use [`deploy/keepalived/keepalived.conf`](../deploy/keepalived/keepalived.conf), `check_dns.sh`, and `notify.sh` to float a virtual IP (`192.168.1.53`) across both nodes:

- Both nodes use `state BACKUP` + `nopreempt` with different `priority` values (e.g., `150` on `dns1`, `100` on `dns2`) so a recovered node does not flap traffic back unexpectedly.
- `check_dns.sh` probes local DNS health and lowers priority if resolution fails.
- `notify.sh` calls `warren notify-state MASTER|BACKUP|FAULT|STOP`, which records `warren_vrrp_state` in Prometheus metrics and sends configured alerts.
