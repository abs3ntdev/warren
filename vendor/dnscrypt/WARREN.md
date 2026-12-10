# Warren adapter notes

Source: crates.io `dnscrypt` 0.3.0, upstream revision `66fb1214f0ad3c171792f5b2ddf4df354e086b2f`, crate tarball SHA-256 `d78a3b3f35ff7e43aa866ff34add6a026cf0e09c9d1c2f34cd5bb1f6d25c8c1b`. See LICENSE for the upstream 0BSD license.

Upstream's public API reconstructs IN queries from names and record types. A forwarding resolver must preserve the caller's entire DNS message, including flags, EDNS options and error response codes. `client.rs` and `session.rs` therefore expose a raw query using the upstream certificate/session and authenticated exchange code.

Additional Warren operational extensions (no cryptographic code is changed):
- `cert.rs` / `session.rs` / `crypto.rs`: retain certificate `ts_start` alongside `serial`, `ts_end`, and `fetched_at_unix` on `Session`, and expose `CipherSuite::as_str`.
- `builder.rs` / `session.rs`: add `ClientBuilder::require_relay(bool)` (default `false`) to fail closed instead of falling back to a direct connection when relays are empty or share the resolver's IP.
- `client.rs` / `lib.rs`: expose `ClientStatus`, `Client::status()`, `Client::refresh_cert(force)`, and proactive `< 900s` pre-expiry certificate renewal in `Client::sessions` while keeping a still-valid session on refresh failure.

The `loopback-test` feature exposes the crate's own in-process encrypted resolver only for dev builds. Revisit this vendored dependency when upstream exposes a raw exchange and status/refresh API.
