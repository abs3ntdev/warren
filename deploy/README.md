# Deploying splitdns

Two nodes behind a keepalived VIP: **Tower** (Unraid, x86_64, Docker) and **DietPi** (Raspberry Pi, aarch64, systemd).
Config is a git repo checked out at `/etc/splitdns` on both nodes: a directory of `*.jsonc` / `*.json` files
(JSON with comments and trailing commas, merged in lexical order), each starting with
`"$schema": "./splitdns.schema.json"`. Keep `splitdns.schema.json` in the repo root for editor completion and
refresh it after upgrading the binary: `splitdns schema -o /etc/splitdns/splitdns.schema.json` (sync.sh does this
automatically when the repo is writable). Node-local settings (`server`, `cluster`) go in e.g. `99-node.jsonc`.
Bootstrap from Technitium with `splitdns import-technitium <appdata> -o 10-imported.jsonc`.

| Path | Purpose |
|---|---|
| `../Dockerfile` | multi-arch static musl image (distroless) |
| `docker/docker-compose.yml` | Unraid example (host network) |
| `systemd/splitdns.service` | DietPi unit |
| `systemd/splitdns-sync.{service,timer}` | git pull + validate + reload every 2 min |
| `sync.sh` | the sync logic, rolls back to the previous commit if validate/reload fails |
| `keepalived/keepalived.conf` | VIP `192.168.0.53`, unicast VRRP |
| `keepalived/check_dns.sh` | real `dig` against `127.0.0.1` (needs `dnsutils`) |
| `keepalived/notify.sh` | calls `splitdns notify-state MASTER|BACKUP|FAULT` |
| `grafana/splitdns.json` | dashboard (import, choose Prometheus datasource) |

## Build

```sh
just cross            # dist/splitdns-{x86_64,aarch64}-unknown-linux-musl (cargo-zigbuild)
just docker           # buildx linux/amd64 + linux/arm64
```

CI (`.github/workflows/ci.yml`) runs clippy/tests/shellcheck, builds both musl targets and pushes `ghcr.io/<repo>` on main/tags.

## DietPi (aarch64)

```sh
apt install keepalived dnsutils git
just install aarch64-unknown-linux-musl          # or copy dist/ binary + deploy files by hand
git clone <config-repo> /etc/splitdns
systemctl enable --now splitdns splitdns-sync.timer keepalived
```

The service runs as a `DynamicUser` with `CAP_NET_BIND_SERVICE`. The control socket is `/var/lib/splitdns/control.sock`; run CLI commands as root.
`sync.sh` uses `SPLITDNS_CONFIG_REPO` (default `/etc/splitdns`) and `SPLITDNS_BRANCH` (default `main`).

## Tower (Unraid)

Use `docker/docker-compose.yml` (or an equivalent Unraid template). Run keepalived and the git sync on the host:
copy the static x86_64 binary to the host (e.g. `/boot/config/splitdns/splitdns`) and schedule `sync.sh` every 2 min
with the User Scripts plugin, using
`SPLITDNS_CONFIG_REPO=/mnt/user/appdata/splitdns/config SPLITDNS_BIN=/boot/config/splitdns/splitdns SPLITDNS_SOCKET=/mnt/user/appdata/splitdns/run/control.sock`.
The host binary only validates and talks to the container over the mounted control socket.

## keepalived

Copy `keepalived/keepalived.conf`, set `interface`, `priority`, `unicast_src_ip`/`unicast_peer` per node. `check_dns.sh`
queries `splitdns-health.asdf.cafe` (any name works: NOERROR with answers or NXDOMAIN = healthy; SERVFAIL/timeout = unhealthy).
Every transition runs `notify.sh`, which records the state on `/metrics` (`splitdns_vrrp_state`) and sends an ntfy alert.

## Monitoring

Prometheus scrape config:

```yaml
- job_name: splitdns
  static_configs:
    - targets: ["tower:8053", "dietpi:8053"]
```

`server.http_listen` defaults to `127.0.0.1:8053`; set `0.0.0.0:8053` for Prometheus and peer drift checks.
`GET /health` returns `config_hash`; with `cluster.peers` each node compares hashes every `interval_secs` and alerts
after `drift_grace_checks` consecutive mismatches. The hash excludes `server` and `cluster`, so keep those node-local.

Alerts (`alerts.ntfy`): blocklist download failure, all upstreams failing, provider (Pangolin/Docker) failing,
config drift, peer unreachable, VRRP state change. Each alert key is deduped for `dedupe_secs` and reset on recovery.

## Tailscale (tailnet DNS)

The default ACL already allows `100.64.0.0/10`, so tailnet clients can query directly. To make splitdns the resolver for
`asdf.cafe` on every tailnet device:

1. Make sure the nodes are on the tailnet (`tailscale up` on DietPi; Tailscale plugin on Unraid). Note their `100.x` IPs.
2. Ensure splitdns listens on those addresses (`"server": { "listen": ["0.0.0.0:53", "[::]:53"] }` covers it).
3. Tailscale admin console -> **DNS** -> **Nameservers** -> **Add nameserver** -> **Custom**: enter both nodes' `100.x` IPs,
   enable **Restrict to domain** (split DNS) with domain `asdf.cafe`. Optionally add `lan` too.
4. Do not use the LAN VIP here: it is not reachable from off-LAN tailnet devices unless a subnet router advertises it.
5. Verify from a tailnet device: `dig @100.x.y.z app.asdf.cafe` and `splitdns explain app.asdf.cafe --client 100.x.y.z --json`
   (the client falls into whatever blocking group covers `100.64.0.0/10`, if any).
