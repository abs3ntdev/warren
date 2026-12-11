# Authoritative DNS

`warren` can act as an authoritative nameserver alongside its recursive/forwarding resolver. Authoritative zones are evaluated ahead of blocking and forwarding and support primary, secondary, and stub roles, BIND master files, `ANAME` apex flattening, split-horizon scoping, TSIG, RFC 2136 Dynamic DNS, `AXFR`/`IXFR`/`NOTIFY`, XFR-over-TLS (`XoT`), and online DNSSEC signing.

## Zone Types

Configure zones under the top-level `zones` array.

### Primary Zone (Inline JSONC)

```jsonc
{
  "zones": [
    {
      "name": "home.arpa",
      "kind": "primary", // default
      "default_ttl": 3600,
      "soa": {
        "mname": "ns1.home.arpa.",
        "rname": "hostmaster.home.arpa.",
        "serial": 2026010101,
        "refresh": 3600,
        "retry": 600,
        "expire": 604800,
        "minimum": 300,
      },
      "records": [
        { "name": "@", "rtype": "NS", "value": "ns1.home.arpa." },
        { "name": "ns1", "rtype": "A", "value": "192.168.1.10" },
        { "name": "router", "rtype": "A", "value": "192.168.1.1" },
        { "name": "app", "rtype": "CNAME", "value": "nas.home.arpa." },
        { "name": "nas", "rtype": "A", "ttl": 300, "value": "192.168.1.20" },
        { "name": "@", "rtype": "TXT", "value": "\"v=spf1 -all\"" },
      ],
    },
  ],
}
```

Supported record types include `A`, `AAAA`, `CNAME`, `NS`, `SOA`, `TXT`, `MX`, `SRV`, `PTR`, `CAA`, `HTTPS`, `SVCB`, `NAPTR`, `DS`, and `ANAME`/`ALIAS`.

### Primary Zone (BIND Master File)

Point `file` to a standard BIND zone file (relative paths resolve against the config directory):

```jsonc
{
  "zones": [
    {
      "name": "example.com",
      "kind": "primary",
      "file": "zones/example.com.zone",
      "default_ttl": 3600,
    },
  ],
}
```

Example `zones/example.com.zone`:

```bind
$TTL 3600
@       IN SOA  ns1.example.com. hostmaster.example.com. (
                2026010101 ; serial
                3600       ; refresh
                600        ; retry
                604800     ; expire
                300 )      ; minimum
@       IN NS   ns1.example.com.
ns1     IN A    192.0.2.10
www     IN A    192.0.2.20
@       IN MX   10 mail.example.com.
mail    IN A    192.0.2.30
```

**Mixing a file with inline values.** Inline `soa` and `records` are seeds for an
unmarked primary file. Warren adds the inline records and gives the inline SOA
precedence. A management edit or DNS `UPDATE` that persists the mixed zone writes
a complete BIND snapshot marked `; Warren primary snapshot v1` on the first line.
The snapshot now owns the SOA and records, including deletions. Keep the header
and make later changes through the records API, DNS `UPDATE`, or the BIND file
(bump the serial and reload). Editing the seeds does not update a snapshot.

New snapshots include a seed hash. If a reload finds changed inline values, it
fails rather than silently ignoring the edit. Restore the original seeds or remove
both `soa` and `records`, then apply the change to the snapshot. Older marked
files without a hash still ignore inline values and log a warning.

Validate a zone file offline before reloading:

```sh
warren zone check /etc/warren/zones/example.com.zone --origin example.com.
```

### Secondary Zone

Replicates records from one or more `primaries` via `IXFR` (falling back to `AXFR` when cold or when the primary's journal does not cover the serial):

```jsonc
{
  "zones": [
    {
      "name": "example.com",
      "kind": "secondary",
      "primaries": ["192.0.2.10:53"],
      "primary_tsig": "xfr-key.example.com.", // optional; defined in tsig_keys
    },
  ],
}
```

### Stub Zone

Forwards matching zone queries directly to `primaries` (plain IP, `ip:port`, or `tcp://ip:port`; `tls://` is not used on stub zones):

```jsonc
{
  "zones": [
    {
      "name": "corp.example.com",
      "kind": "stub",
      "primaries": ["192.168.1.50:53"],
    },
  ],
}
```

## `ANAME` / Apex Flattening

Standard DNS forbids `CNAME` at a zone apex (`@`) alongside `SOA`/`NS`. Use `ANAME` (or `ALIAS`) in inline records or BIND zone files to dynamically flatten `A` and `AAAA` queries against a target hostname:

```jsonc
"records": [
  { "name": "@", "rtype": "ANAME", "ttl": 120, "value": "edge.cdn.example.net." },
  { "name": "*.app", "rtype": "ANAME", "ttl": 60, "value": "pool.cdn.example.net." },
]
```

In a BIND master file:

```bind
@       120 IN ANAME edge.cdn.example.net.
```

- When a client queries `A` or `AAAA`, `warren` resolves the target hostname (bypassing blocking and plugins so flattening never self-blocks), synthesizes `A`/`AAAA` records at the queried owner name, and clamps the TTL to the `ANAME` record's TTL.
- Non-`A`/`AAAA` queries on an `ANAME`-only owner return `NODATA`.

## Split-Horizon Scoped Zones (`views` and `clients`)

Define multiple `zones` entries with the same `name` scoped by top-level `views` or direct `clients` CIDRs, plus an optional unscoped default fallback:

```jsonc
{
  "views": [
    { "name": "lan", "clients": ["192.168.1.0/24"] },
  ],
  "zones": [
    {
      "name": "example.com",
      "kind": "primary",
      "views": ["lan"],
      "soa": { "mname": "ns1.example.com.", "rname": "hostmaster.example.com." },
      "records": [
        { "name": "app", "rtype": "A", "value": "192.168.1.25" },
      ],
    },
    {
      "name": "example.com",
      "kind": "primary",
      "clients": ["192.0.2.0/24"],
      "soa": { "mname": "ns1.example.com.", "rname": "hostmaster.example.com." },
      "records": [
        { "name": "app", "rtype": "A", "value": "192.0.2.25" },
      ],
    },
    {
      "name": "example.com",
      "kind": "primary",
      // Empty views + clients = default zone for all other clients
      "soa": { "mname": "ns1.example.com.", "rname": "hostmaster.example.com." },
      "records": [
        { "name": "app", "rtype": "A", "value": "198.51.100.25" },
      ],
    },
  ],
}
```

## TSIG Keys and RFC 2136 Dynamic DNS (`UPDATE`)

Define shared secrets in `tsig_keys` (`algorithm`: `hmac-sha256` default, `hmac-sha384`, or `hmac-sha512`). Provide exactly one of `secret`, `secret_env`, or `secret_file` (base64-encoded):

```sh
# Generate a 32-byte base64 TSIG secret
openssl rand -base64 32 > /etc/warren/ddns.key
chmod 600 /etc/warren/ddns.key
```

```jsonc
{
  "tsig_keys": [
    {
      "name": "ddns-key.example.com.",
      "algorithm": "hmac-sha256",
      "secret_file": "ddns.key",
    },
  ],
  "zones": [
    {
      "name": "example.com",
      "kind": "primary",
      "file": "zones/example.com.zone",
      "allow_update": [
        { "cidr": "192.168.1.0/24", "tsig_key": "ddns-key.example.com." },
      ],
    },
  ],
}
```

Each entry in `allow_update` (and `allow_transfer`) requires `cidr`, `tsig_key`, or both (when both are specified, both must match).

Update records with `nsupdate`:

```sh
SECRET=$(cat /etc/warren/ddns.key)
nsupdate -y "hmac-sha256:ddns-key.example.com.:${SECRET}" <<'EOF'
server 127.0.0.1 53
zone example.com.
update delete host1.example.com. A
update add host1.example.com. 300 A 192.0.2.44
send
EOF
```

Successful updates bump the SOA serial, persist changes atomically when the zone is backed by a `file`, re-sign when DNSSEC is enabled, and send `NOTIFY` to `also_notify` targets.

## Zone Transfers (`AXFR` / `IXFR`), `NOTIFY`, and XFR-over-TLS (`XoT`)

### Primary Side

Allow secondary servers via `allow_transfer` and push updates via `also_notify`:

```jsonc
{
  "tsig_keys": [
    { "name": "xfr-key.example.com.", "algorithm": "hmac-sha256", "secret_file": "xfr.key" },
  ],
  "zones": [
    {
      "name": "example.com",
      "kind": "primary",
      "file": "zones/example.com.zone",
      "allow_transfer": [
        { "cidr": "192.0.2.11/32", "tsig_key": "xfr-key.example.com." },
      ],
      "also_notify": [
        { "addr": "192.0.2.11:53", "tsig_key": "xfr-key.example.com." },
      ],
    },
  ],
}
```

### XFR-over-TLS (`XoT`, RFC 9103)

- **Inbound (Primary)**: Enable `server.tls.dot_listen` (port `853`) with valid TLS certificates (`cert_file`/`key_file` or `acme`). `warren` automatically serves `AXFR` and `IXFR` transfers over TLS on the DoT listener.
- **Outbound (Secondary)**: Use `tls://<ip>[:853][#<sni>]` in `primaries`:

```jsonc
{
  "zones": [
    {
      "name": "example.com",
      "kind": "secondary",
      "primaries": ["tls://192.0.2.10:853#ns1.example.com"],
      "primary_tsig": "xfr-key.example.com.", // optional; defined in tsig_keys
    },
  ],
}
```

Trigger transfers or notifications manually at any time:

```sh
warren zone notify example.com     # from primary
warren zone transfer example.com   # from secondary
```

## Online DNSSEC Signing

Enable automatic online signing on any `primary` zone under `zones[].dnssec`:

```jsonc
{
  "zones": [
    {
      "name": "example.com",
      "kind": "primary",
      "file": "zones/example.com.zone",
      "dnssec": {
        "enabled": true,
        "algorithm": "ecdsa-p256-sha256", // "ecdsa-p256-sha256" (13) | "ecdsa-p384-sha384" (14) | "ed25519" (15)
        "nsec3": true,                    // false = NSEC
        "nsec3_iterations": 0,            // 0..100
        "nsec3_salt_len": 0,              // 0..32 bytes
        "sig_validity_days": 14,
        "resign_before_days": 3,
        // Optional custom key directory (default: <state_dir>/dnssec/<zone>/)
        // "key_dir": "dnssec/example.com",
      },
    },
  ],
}
```

On first load, `warren` generates a KSK (flags `257`) and ZSK (flags `256`), stores key material under `<state_dir>/dnssec/<zone>/`, signs all authoritative RRsets, builds the `NSEC` or `NSEC3` + `NSEC3PARAM` chain, and automatically re-signs before `resign_before_days`.

### Registrar `DS` Export

Export the Delegation Signer (`DS`) records to submit to your registrar / parent zone:

```sh
warren zone dnssec ds example.com
```

### Key Rollovers (ZSK and KSK)

`warren` implements safe 2-step RFC 6781 rollovers:

- **ZSK pre-publish rollover** (`--kind zsk`):
  1. Run `warren zone dnssec rollover example.com --kind zsk` — pre-publishes a new `Published` ZSK in `DNSKEY` while keeping signatures on the current `Active` ZSK.
  2. Wait at least the `DNSKEY` / zone maximum TTL so resolvers cache the new key.
  3. Run `warren zone dnssec rollover example.com --kind zsk` again — promotes the new ZSK to `Active` and moves the old ZSK to `Retiring`.
- **KSK double-KSK rollover** (`--kind ksk`):
  1. Run `warren zone dnssec rollover example.com --kind ksk` — adds a second `Active` KSK alongside the current one.
  2. Run `warren zone dnssec ds example.com` and publish the new `DS` record at your registrar; wait for parent TTL propagation.
  3. Run `warren zone dnssec rollover example.com --kind ksk` again — retires the old KSK so you can remove the old `DS` record at your registrar.

Force an immediate re-sign at any time with `warren zone dnssec sign example.com`.

## HA Replication for Authoritative Zones

There are two ways to run authoritative zones across a two-node HA cluster:

1. **Primary -> Secondary via `Replicate to HA peer` (Web UI)**:
   Open the primary zone in **Zones -> `<zone>` -> Settings** and click **Replicate to HA peer** (optionally check **Use TLS (XoT port 853)** or set a primary address override). `warren` creates/updates a shared `ha-zone-sync` TSIG key, updates `allow_transfer` and `also_notify` on the primary, provisions the matching `secondary` zone on the HA peer, and triggers `NOTIFY`.
2. **Active/Active Primary with `cluster.sync.sync_dnssec_keys`**:
   If both HA nodes serve the same `primary` zone from synced config files and DNSSEC is enabled, set `"cluster": { "sync": { "sync_dnssec_keys": true } }` (or enable it under **Settings -> Cluster Sync**). Both nodes then receive identical `<state_dir>/dnssec/` key files so signatures and `DS` records stay identical across failover.

## `warren zone` CLI Quick Reference

All commands support `--json`.

| Command | Description |
|---|---|
| `warren zone list` | List configured authoritative zones on the running server. |
| `warren zone show <name>` | Show zone metadata and live records. |
| `warren zone check <file> --origin <origin> [--default-ttl 3600]` | Validate a BIND master zone file offline. |
| `warren zone export <name>` | Export a zone in BIND master format. |
| `warren zone transfer <name>` | Trigger an immediate `AXFR`/`IXFR` pull for a secondary zone. |
| `warren zone notify <name>` | Send `NOTIFY` to all `also_notify` targets of a zone. |
| `warren zone dnssec ds <name>` | Print registrar `DS` records and key states for a signed zone. |
| `warren zone dnssec sign <name>` | Force an immediate DNSSEC re-sign of a primary zone. |
| `warren zone dnssec rollover <name> --kind zsk\|ksk` | Advance a 2-step ZSK or KSK rollover and re-sign. |
