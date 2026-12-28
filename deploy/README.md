# Deploying warren

Two nodes behind a keepalived VIP: Unraid (x86_64, Docker) and DietPi (aarch64, systemd).
Config is a git repo checked out at `/etc/warren` on both nodes: a directory of `*.jsonc` / `*.json` files
(JSON with comments and trailing commas, merged in lexical order), each starting with
`"$schema": "./warren.schema.json"`. Keep `warren.schema.json` in the repo root for editor completion and
refresh it after upgrading the binary: `warren schema -o /etc/warren/warren.schema.json` (sync.sh does this
automatically when the repo is writable). Node-local settings (`server`, `cluster.peers`, `cluster.node_name`, host-specific plugin `allow_net`, ...) go in
`local.jsonc`, which is never synced between peers (see "Config sync" below).
Bootstrap from Technitium with `warren import-technitium <appdata> -o 10-imported.jsonc`.

| Path | Purpose |
|---|---|
| `../Dockerfile` | multi-arch static musl image (distroless) |
| `docker/docker-compose.yml` | Unraid example (host network) |
| `systemd/warren.service` | DietPi unit |
| `systemd/warren-sync.{service,timer}` | git pull + validate + reload every 2 min |
| `sync.sh` | the sync logic, rolls back to the previous commit if validate/reload fails |
| `keepalived/keepalived.conf` | VIP `192.168.0.53`, unicast VRRP |
| `keepalived/check_dns.sh` | real `dig` against `127.0.0.1` (needs `dnsutils`) |
| `keepalived/notify.sh` | calls `warren notify-state MASTER|BACKUP|FAULT` |
| `grafana/warren.json` | dashboard (import, choose Prometheus datasource) |

## Build

```sh
just cross            # dist/warren-{x86_64,aarch64}-unknown-linux-musl (cargo-zigbuild)
just docker           # buildx linux/amd64 + linux/arm64
```

The web UI (`ui/`, SvelteKit static build) is embedded into the binary: `ui/build` is compiled in when it
exists (`just cross` runs `just ui` first, the Dockerfile has a node stage, CI builds it before
`cargo zigbuild`, all with the same `WARREN_GIT_SHA`). A plain `cargo build` without `ui/build` serves a
placeholder page instead. The DietPi binary copied out of the arm64 image carries the same UI.

CI (`.github/workflows/ci.yml`) runs clippy/tests/shellcheck, builds both musl targets and pushes `ghcr.io/<repo>` on main/tags.

## Rolling upgrade

1. Keep the previous image or binary, plugin files and config. Check that pinned components are available on both nodes. Leave new keys out of shared config until both nodes support them. Omit pg-querylog's `config.system_logging`: **`all` is the default** and preserves raw writes without a new table.
2. Upgrade BACKUP first with the matching embedded UI. Run `warren validate` with the new binary, restart the service or replace the container, then check DNS directly, `/health` and `warren plugin list`. Transfer the VIP, verify DNS through it, then upgrade the former MASTER. To roll back, remove new keys before restoring old artifacts and pins.
3. After a peer check, inspect **Observe → Readiness** (`GET /api/v1/readiness`, read access). Samples update every five seconds. Parity can be `unknown` with an older peer and is `disabled` without peers or a local token. Investigate answer `mismatch` separately from config drift; `ttl_only` alone does not degrade readiness. Keep the keepalived DNS probe.

**Peer access:** Configure `cluster.peers` over HTTPS or an encrypted tunnel. On both nodes, point `cluster.peer_token_file` and an admin `api.tokens[].secret.file` at the same shared secret. `GET /api/v1/cluster/parity` requires that exact bearer token, not just any admin. For parity without config replication set `cluster.sync.mode` to `off` (default `auto`).

**Standby sharing is off by default.** To opt in, enable caching, `cache.predictive.enabled` and `cache.predictive.share_popularity` on both peers and verify `notify-state` roles. MASTER can disclose up to ten eligible A/AAAA names and types, not clients or answers. Learning skips system traffic and query-log exclusions, but client anonymization does not hide these names. BACKUP uses hints only in sync with matching parity, at most one fill per exchange and one predictive refresh per second overall. FAULT and STOP suspend prediction.

**Optional pg-querylog policies** require the new `pg-querylog.wasm` on each writer, not just a server upgrade. Use the matching image bundle or `just plugins` output in `plugins/dist/`; update configured paths or OCI sources and SHA-256 pins, reload and verify `warren plugin info <name>`. Only then opt into [sample, errors, aggregate or off](../PLUGINS.md#system-query-logging). Aggregate needs a separate minute table; history and rollups still use raw rows only.

## DietPi (aarch64)

**Bootstrap the clock before relying on DNS.** Without a battery-backed RTC, a cold boot can leave the
clock too far off for DNSSEC or TLS. If NTP needs Warren to resolve a hostname, neither may recover.
Configure the active time service with a trusted numeric NTP address reachable without DNS (prefer a LAN
source; allow UDP/123). For `systemd-timesyncd`, for example, use a drop-in under
`/etc/systemd/timesyncd.conf.d/` with `[Time]` and `NTP=192.168.0.1` on separate lines, substituting an
actual NTP server. Don't run a second time client. After a cold boot check `date -u`, `timedatectl status`
and, for timesyncd, `timedatectl timesync-status` for the selected IP and successful sync.

```sh
apt install keepalived dnsutils git
just install aarch64-unknown-linux-musl          # or copy dist/ binary + deploy files by hand
git clone <config-repo> /etc/warren
systemctl enable --now warren warren-sync.timer keepalived
```

The service runs as a `DynamicUser` with `CAP_NET_BIND_SERVICE`. The control socket is `/var/lib/warren/control.sock`; run CLI commands as root.
`sync.sh` uses `WARREN_CONFIG_REPO` (default `/etc/warren`) and `WARREN_BRANCH` (default `main`).
Tracked files and the index must be clean. If HEAD, tracked files or the index change during a failed update, sync stops for manual recovery rather than discarding edits. Check `git status` and the sync log before retrying.

### DietPi listen addresses (VIP holder)

On Linux, warren uses packet info on wildcard UDP sockets to reply from the queried address.
If packet info is unavailable, list explicit addresses and allow binding the VIP while BACKUP:

```jsonc
// local.jsonc
"server": {
  "listen": ["127.0.0.1:53", "192.168.0.<node>:53", "192.168.0.53:53", "[<vip v6>]:53"]
}
```

```sh
printf 'net.ipv4.ip_nonlocal_bind=1\nnet.ipv6.ip_nonlocal_bind=1\n' > /etc/sysctl.d/99-warren-vip.conf
sysctl --system
```

## Web UI behind Caddy

warren serves the UI itself on `server.http_listen` (`api.ui`, default true): `/api/*`, `/health`,
`/metrics` and `/plugins/*` go to the server, everything else is the SPA. No static file root is needed,
just proxy everything:

```caddy
dns.example.com {
	reverse_proxy 127.0.0.1:8053
}
```

Add the proxy to `api.trusted_proxies` if it is not on loopback so client IPs come from `X-Forwarded-For`.

## Unraid (x86_64)

Use `docker/docker-compose.yml` (or an equivalent Unraid template). Run keepalived and the git sync on the host:
copy the static x86_64 binary to the host (e.g. `/boot/config/warren/warren`) and schedule `sync.sh` every 2 min
with the User Scripts plugin, using
`WARREN_CONFIG_REPO=/mnt/user/appdata/warren/config WARREN_BIN=/boot/config/warren/warren WARREN_SOCKET=/mnt/user/appdata/warren/run/control.sock`.
The host binary only validates and talks to the container over the mounted control socket.

## keepalived

Copy `keepalived/keepalived.conf`, set `interface`, `priority`, `unicast_src_ip`/`unicast_peer` per node. `check_dns.sh`
queries `WARREN_CHECK_NAME` (default `example.com`; any name works: NOERROR with answers or NXDOMAIN = healthy; SERVFAIL/timeout = unhealthy).
Start both nodes as `BACKUP` with `nopreempt`. Priorities (150 vs 100) favor the higher priority in a simultaneous
election, not on recovery. Keep `weight 0`: the check is mandatory. After two consecutive failures the instance
enters `FAULT` and releases the VIP so a healthy peer can take over. A priority penalty alone would not force
handoff with `nopreempt`. Two consecutive successes restore eligibility without displacing a healthy master.
Every transition runs `notify.sh`, which records the state on `/metrics` (`warren_vrrp_state`) and sends an ntfy alert.

## Monitoring

Prometheus scrape config:

```yaml
- job_name: warren
  static_configs:
    - targets: ["dns1.example.com:8053", "dns2.example.com:8053"]
```

`server.http_listen` defaults to `127.0.0.1:8053`. Restrict access to the management listener.
Peer drift checks compare `/health` shared-file `sync_hash` when available, otherwise `config_hash`.

Alerts (`alerts.ntfy`): blocklist download failure, all upstreams failing, provider (Pangolin/Docker) failing,
config drift, peer unreachable, missing peers, VRRP state change. Each alert key is deduped for `dedupe_secs` and reset on recovery.

### Verify WAN and fallback recovery

1. Check the clock and route on each node. Query a known local rewrite, then a **different uncached public
   name** with a known positive answer through each node and the VIP (`dig @<address> <name> A`). Local,
   cached and stale answers alone don't prove WAN recovery. Confirm an upstream answer in the query log.
2. Compare `GET /api/v1/resolution-diagnostics` before and after. `retry.outage` should clear; cumulative
   `suppressed`, `refresh_deferred` and `fallback_deferred` should stop rising. In `/api/v1/readiness`, look
   for a five-second window with `current.traffic.external_success > 0`, zero `servfail` and no outage.
   This retires old scores for idle fallbacks until used again. Check that `retry_storm` has a recovery time.
3. Verify fallback separately. A direct probe of the configured fallback in `/tools/dns` tests reachability,
   not automatic failover. With a primary timeout in a test environment, allow up to 10 s for backoff, then
   query a fresh public name through Warren. Confirm the fallback wins in `upstream.efficiency` and that
   fresh misses use the primary again after recovery. A returned DNSSEC SERVFAIL must not trigger fallback.

## Tailscale (tailnet DNS)

The default ACL already allows `100.64.0.0/10`, so tailnet clients can query directly. To make warren the resolver for
`example.com` on every tailnet device:

1. Make sure the nodes are on the tailnet (`tailscale up` on DietPi; Tailscale plugin on Unraid). Note their `100.x` IPs.
2. Ensure warren listens on those addresses (`"server": { "listen": ["0.0.0.0:53", "[::]:53"] }` covers it).
3. Tailscale admin console -> **DNS** -> **Nameservers** -> **Add nameserver** -> **Custom**: enter both nodes' `100.x` IPs,
   enable **Restrict to domain** (split DNS) with domain `example.com`. Optionally add `lan` too.
4. Do not use the LAN VIP here: it is not reachable from off-LAN tailnet devices unless a subnet router advertises it.
5. Verify from a tailnet device: `dig @100.x.y.z app.example.com` and `warren explain app.example.com --client 100.x.y.z --json`
   (the client falls into whatever blocking group covers `100.64.0.0/10`, if any).

## Config sync (peer to peer)

With `cluster.peers` and `cluster.peer_token_file` set, `cluster.sync.mode` `auto` (default) pushes every change of
the shared config files (UI/API edit, or a file edit picked up by the watcher) to the peers; `manual` only pushes on
`POST /api/v1/cluster/sync` (UI: Settings -> Cluster -> Push); `off` disables it both ways. Conflicting edits are never
overwritten: they show in the UI until you push with force or pull. The config path must be writable by warren
(drop `:ro` from the Docker volume). If you use peer sync, disable the git sync timer (`warren-sync.timer`) or keep
git as the single source and set `cluster.sync.mode` to `off`: two sync mechanisms will fight.

Both nodes should use the same layout: one shared `config.jsonc` (or the same set of `*.jsonc` fragments) plus a
per-node `local.jsonc`. If `GET /api/v1/cluster/sync` reports `missing_peers`, a previously peered node
still has a token file configured but no peers. Check that node's `local.jsonc`, restore `cluster.peers`
from a known-good copy, validate and reload. For an intentional standalone node remove the unused peer
token setting. Verify a fresh `in_sync` observation on both peers; `last_ok` alone can be historical.
`drift` means different shared hashes, not necessarily a write conflict. Don't force a push to fix a
missing local overlay.

On systemd with `DynamicUser=yes`, pass the peer token via `LoadCredential=peer.token:/etc/warren/peer.token`
(e.g. in a `systemctl edit warren` drop-in) and set `peer_token_file: "/run/credentials/warren.service/peer.token"`
in `local.jsonc` so the source token file can stay `0600 root:root`.
