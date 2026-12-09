# Recursive Mode & Local DNSSEC Validation

By default, `warren` runs in `forward` mode and sends non-local queries to `upstream.servers`. Switching to `recursive` mode replaces upstream forwarders with a built-in iterative resolver that walks directly from the IANA DNS root servers with strict QNAME minimization (RFC 9156), NXDOMAIN short-circuiting (RFC 8020), and local cryptographic DNSSEC validation (RFC 4035).

## Switching from Forwarding to Recursive Mode

### Via `config.jsonc`

Set `"mode": "recursive"` under `upstream`. In recursive mode, `upstream.servers` may be empty (`[]`).

```jsonc
{
  "upstream": {
    "mode": "recursive",
    "servers": [],
    "recursor": {
      "dnssec": true,
      "ipv4_only": false,
      "prime": true,
      "ns_cache_size": 4096,
      "record_cache_size": 65536,
      "validation_cache_size": 8192,
      "max_recursion_depth": 24,
      // Optional BIND-format root hints file (omit to use built-in IANA root hints):
      // "root_hints_file": "/etc/warren/root.hints",
    },
    // Optional DoT fallback used only if iterative resolution fails completely:
    "fallback_servers": [
      "tls://1.1.1.1:853#cloudflare-dns.com",
      "tls://9.9.9.9:853#dns.quad9.net",
    ],
  },
  "cache": {
    "max_entries": 100000,
    "serve_stale_secs": 259200,
    "prefetch_secs": 10,
    "predictive": {
      "enabled": true,
      "max_names": 5000,
      "max_qps": 20,
      "interval_secs": 60,
      "lead_secs": 300,
      "min_count": 3,
    },
  },
}
```

Validate and reload:

```sh
warren -c /etc/warren validate
warren reload
```

> Make sure outbound UDP and TCP port `53` are allowed from the `warren` host to the internet. Conditional `forwarders` and per-group `upstream.pools` still work as configured when `upstream.mode` is `"recursive"`.

### Via the Web UI

1. Open **Settings** in the Web UI.
2. In the **DNS Settings** panel, change **Resolution mode** from `Forward` to `Recursive (root + DNSSEC)`.
3. Adjust the recursor options (**Validate DNSSEC signatures**, **Force IPv4-only queries**, **Prime root & common TLD caches on startup**, cache sizes, and optional root hints file).
4. Save to validate and reload live.

## Configuration Details

### Local Cryptographic DNSSEC Validation (`recursor.dnssec`)

- Default: `true`.
- Uses `ring` and the built-in IANA root trust anchor to verify signatures locally from root to leaf.
- Validated signed answers return with the `AD` (Authenticated Data) flag set when the client requests DNSSEC (`DO=1` or `AD=1`).
- Unsigned zones return `NOERROR` without `AD` (`insecure`).
- Invalid or tampered signatures (`bogus`) are rejected with `SERVFAIL`.

### `CD=1` Bypass

When a client explicitly sets the Checking Disabled bit (`CD=1`, e.g. `dig +cd`) for troubleshooting, `warren` routes that query through a secondary non-validating recursor instance so broken DNSSEC zones can be inspected without disabling validation globally.

### IPv4-Only Auto-Detection (`recursor.ipv4_only`)

- Default: `false`.
- When `false`, `warren` checks the host routing table at startup/reload without sending packets. If the host has no IPv6 route, the recursor automatically switches to IPv4-only (`ipv4_only_mode: "auto-detected"`) and skips IPv6 nameserver glue so queries never stall waiting on unreachable AAAA addresses.
- Set `"ipv4_only": true` to force IPv4-only outbound queries even on dual-stack hosts (`ipv4_only_mode: "configured"`).

### Root and TLD Priming (`recursor.prime`)

- Default: `true`.
- On startup and reload, warms the root nameserver set and common TLDs (`.com`, `.net`, `.org`, `.io`, `.dev`, `.app`, `.co`, `.gg`, `.cloud`, `.me`) in the background so cold-start latency for early client queries stays low.

### Recursor Cache Sizing

The recursor maintains three internal caches in addition to `warren`'s main response cache (`cache.max_entries`):

| Key | Default | Purpose |
|---|---|---|
| `recursor.ns_cache_size` | `4096` | Cached nameserver delegation records (NS + glue). |
| `recursor.record_cache_size` | `65536` | Internal recursor response entries. |
| `recursor.validation_cache_size` | `8192` | Cached cryptographic DNSSEC validation results. |
| `recursor.max_recursion_depth` | `24` | Maximum iterative referral / CNAME follow depth. |

Increase `ns_cache_size` and `validation_cache_size` on busy multi-subnet networks to minimize repeated referral walks and signature checks.

### Optional DoT Fallback (`upstream.fallback_servers`)

If configured, `upstream.fallback_servers` acts as a second tier that is only queried if the recursor fails without producing a DNS response (for example, if outbound port 53 is temporarily blocked). Normal `NXDOMAIN`, `NODATA`, DNSSEC `bogus` rejections, and conditional forwarder failures do not fall back.

### Predictive Prefetch (`cache.predictive`)

Iterative lookups take more round trips on a cache miss than forwarding to a large public resolver. Enabling `cache.predictive` (off by default) tracks hour-of-week popularity for the top `max_names` domains and proactively refreshes entries expected in the current or next hour within `lead_secs` of expiry, capped at `max_qps` background refreshes per second.

## Verification with `dig`

Test a DNSSEC-signed domain (expect `NOERROR` and the `ad` flag):

```sh
dig @127.0.0.1 +dnssec cloudflare.com A
# flags: qr rd ra ad; ... status: NOERROR
```

Test a deliberately broken DNSSEC domain (expect `SERVFAIL` with no answer):

```sh
dig @127.0.0.1 +dnssec dnssec-failed.org A
# status: SERVFAIL
```

Bypass validation on the same broken domain with `+cd` (expect `NOERROR` with the `cd` flag and an answer):

```sh
dig @127.0.0.1 +cd dnssec-failed.org A
# flags: qr rd ra cd; ... status: NOERROR
```

Trace how `warren` routed a query:

```sh
warren explain example.com --client 192.168.1.50
```

## Observability

### REST API (`GET /api/v1/recursor`)

Returns recursor status, mode, cache hit ratio, priming stats, and DNSSEC counters:

```sh
curl -s -H "Authorization: Bearer $WARREN_API_TOKEN" \
  http://127.0.0.1:8053/api/v1/recursor | jq
```

Key fields in `snapshot`: `dnssec`, `ipv4_only_mode` (`"configured"`, `"auto-detected"`, or `"off"`), `roots`, `primed`, `prime_ok`, `prime_failed`, `prime_elapsed_ms`, `queries_total`, `dnssec_secure`, `dnssec_insecure`, `dnssec_bogus`, `dnssec_ds_fallback`, `cname_revalidated`, `timeouts`, and `errors`.

### Prometheus (`GET /metrics`)

When recursive mode is active, `/metrics` exports:

- `warren_recursor_queries_total`
- `warren_recursor_dnssec_total{outcome="secure|insecure|bogus|ds_fallback"}`
- `warren_recursor_cname_revalidated_total`
- `warren_recursor_timeouts_total`
- `warren_recursor_errors_total`
- `warren_recursor_primed` (`1` once startup priming finishes)
- `warren_recursor_ipv4_only` (`1` when configured or auto-detected)

### Web UI

Open the **Upstreams** page (`/upstreams`) to view the **Built-in Recursor** card, which displays live mode chips (`Recursive`, `DNSSEC on/off`, `IPv4-only`, `Primed`), recursive query count, cache hit ratio, DNSSEC outcome counts (`secure`, `insecure`, `bogus rejected`), DS fallback / CNAME revalidation stats, and timeouts/errors.
