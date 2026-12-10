//! Unix-socket control API: newline-delimited JSON-RPC 2.0.
//!
//! Methods: `ping`, `stats`, `reload {reason?}`, `config.apply {files, dir?, source?}`, `explain {name, qtype?, client?}`,
//! `cache.flush`, `cache.save`, `lists.refresh`, `blocklist.stats`, `rewrites.lookup {name}`,
//! `temp.add {domain, action, group?, ttl_secs, reason?}`, `temp.list`, `temp.remove {id}`,
//! `snapshots.list`, `snapshots.rollback {id?}`, `top {limit?}`, `diff {config, limit?}`,
//! `triage {client, since?, limit?}`, `plugins.list`, `plugins.info {name}`,
//! `zones.list`, `zones.show {name}`, `zones.export {name}`, `zones.transfer {name}`,
//! `zones.notify {name}`, `zones.dnssec.status {name}`, `zones.dnssec.sign {name}`,
//! `zones.dnssec.rollover {name, kind}`.

use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use hickory_proto::rr::RecordType;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

use warren_blocking as blocking;
use warren_dns_data::temp_rules::TempAction;
use warren_server::server::Server;

/// Max JSON-RPC request line length accepted on the control socket (4 MiB).
const MAX_LINE_BYTES: usize = 4 << 20;
/// Max concurrent client connections accepted on the Unix control socket.
const MAX_CONTROL_CONNS: usize = 32;
/// Per-line read and response write timeout on the Unix control socket.
const CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Serialize, Deserialize)]
pub struct Request {
    #[serde(default = "v2")]
    pub jsonrpc: String,
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

fn v2() -> String {
    "2.0".into()
}

pub fn bind(path: &Path) -> Result<UnixListener> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    if path.exists() {
        // Refuse to steal a live socket from another instance.
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            anyhow::bail!(
                "control socket {} is in use by a running server",
                path.display()
            );
        }
        std::fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)
        .with_context(|| format!("binding control socket {}", path.display()))?;
    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
        let _ = std::fs::remove_file(path);
        return Err(e).with_context(|| format!("setting permissions on {}", path.display()));
    }
    Ok(listener)
}

pub async fn serve(l: UnixListener, server: Arc<Server>, mut stop: watch::Receiver<bool>) {
    let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONTROL_CONNS));
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            r = l.accept() => {
                let Ok((s, _)) = r else { continue };
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    tracing::warn!(
                        max_conns = MAX_CONTROL_CONNS,
                        "control socket connection limit reached; rejecting client"
                    );
                    drop(s);
                    continue;
                };
                let server = server.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_conn(s, server).await;
                });
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ReadLine {
    Line(String),
    TooLong,
    Eof,
}

async fn read_capped_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<ReadLine> {
    let mut buf = Vec::new();
    loop {
        let avail = reader.fill_buf().await?;
        if avail.is_empty() {
            if buf.is_empty() {
                return Ok(ReadLine::Eof);
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return String::from_utf8(buf)
                .map(ReadLine::Line)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e));
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            if buf.len() + pos > max_bytes {
                reader.consume(pos + 1);
                return Ok(ReadLine::TooLong);
            }
            buf.extend_from_slice(&avail[..pos]);
            reader.consume(pos + 1);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return String::from_utf8(buf)
                .map(ReadLine::Line)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e));
        }
        let len = avail.len();
        if buf.len() + len > max_bytes {
            reader.consume(len);
            return Ok(ReadLine::TooLong);
        }
        buf.extend_from_slice(avail);
        reader.consume(len);
    }
}

async fn handle_conn(s: UnixStream, server: Arc<Server>) {
    handle_conn_with_timeout(s, server, CONTROL_IO_TIMEOUT).await;
}

async fn handle_conn_with_timeout(s: UnixStream, server: Arc<Server>, io_timeout: Duration) {
    let (r, mut w) = s.into_split();
    let mut reader = BufReader::new(r);
    loop {
        let line =
            match tokio::time::timeout(io_timeout, read_capped_line(&mut reader, MAX_LINE_BYTES))
                .await
            {
                Ok(Ok(ReadLine::Line(l))) => l,
                Ok(Ok(ReadLine::TooLong)) => {
                    let mut out = json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": {
                            "code": -32600,
                            "message": format!("request line exceeds {MAX_LINE_BYTES} byte limit")
                        }
                    })
                    .to_string();
                    out.push('\n');
                    let _ = tokio::time::timeout(io_timeout, w.write_all(out.as_bytes())).await;
                    return;
                }
                Ok(Ok(ReadLine::Eof)) | Ok(Err(_)) | Err(_) => return,
            };
        let resp = match serde_json::from_str::<Request>(&line) {
            Ok(req) => match dispatch(&server, &req.method, req.params).await {
                Ok(result) => json!({"jsonrpc": "2.0", "id": req.id, "result": result}),
                Err(e) => {
                    json!({"jsonrpc": "2.0", "id": req.id, "error": {"code": -32000, "message": format!("{e:#}")}})
                }
            },
            Err(e) => {
                json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": e.to_string()}})
            }
        };
        let mut out = resp.to_string();
        out.push('\n');
        if !matches!(
            tokio::time::timeout(io_timeout, w.write_all(out.as_bytes())).await,
            Ok(Ok(()))
        ) {
            return;
        }
    }
}

fn param<'a>(p: &'a Value, k: &str) -> Option<&'a str> {
    p.get(k).and_then(|v| v.as_str())
}

async fn dispatch(server: &Server, method: &str, p: Value) -> Result<Value> {
    let r = &server.resolver;
    Ok(match method {
        "ping" => json!("pong"),
        "stats" => json!({
            "uptime_secs": server.started.elapsed().as_secs(),
            "dns_listen": server.dns_addrs,
            "http_listen": server.http_addr,
            "cache": r.cache().stats(),
            "rewrites": r.rewrites().len(),
            "rewrites_suppressed_redundant": r.rewrites().suppressed_count(),
            "rewrites_suppressed_by_provider": r.rewrites().suppressed_by_provider(),
            "lists": r.blocker().list_status(),
            "temp_rules": r.temp_rules().list().len(),
        }),
        "reload" => {
            server
                .reload_with_reason(param(&p, "reason").unwrap_or("reload"))
                .await?;
            json!({"reloaded": true})
        }
        "config.apply" => {
            let files: std::collections::BTreeMap<String, String> = serde_json::from_value(
                p.get("files")
                    .cloned()
                    .context("missing files {name: text}")?,
            )
            .context("files must map names to text")?;
            anyhow::ensure!(!files.is_empty(), "files is empty");
            for n in files.keys() {
                anyhow::ensure!(
                    !n.contains(['/', '\\'])
                        && !n.starts_with('.')
                        && warren_config::CONFIG_EXTENSIONS
                            .iter()
                            .any(|e| n.ends_with(&format!(".{e}"))),
                    "bad config file name {n:?}"
                );
            }
            let path = server
                .config_path
                .as_ref()
                .context("server started without a config path")?;
            // Default: match the config path's shape.
            let dir = p
                .get("dir")
                .and_then(Value::as_bool)
                .unwrap_or_else(|| path.is_dir());
            let source = param(&p, "source").unwrap_or("apply");
            json!({"applied": true, "config_hash": server.apply_config(dir, files, source).await?})
        }
        "explain" => {
            let name = param(&p, "name").context("missing name")?;
            let qtype: RecordType = param(&p, "qtype")
                .unwrap_or("A")
                .to_uppercase()
                .parse()
                .map_err(|e| anyhow!("bad qtype: {e}"))?;
            let client: IpAddr = param(&p, "client")
                .unwrap_or("127.0.0.1")
                .parse()
                .context("bad client ip")?;
            serde_json::to_value(r.explain(name, qtype, client).await?)?
        }
        "cache.flush" => {
            r.cache().clear();
            json!({"flushed": true})
        }
        "upstreams" => {
            let cfg = r.config();
            let labels: Vec<String> = cfg
                .upstream
                .servers
                .iter()
                .chain(&cfg.upstream.fallback_servers)
                .filter_map(|s| warren_upstream::Upstream::parse(s).ok())
                .map(|u| u.label())
                .collect();
            json!({
                "strategy": r.config().upstream.strategy,
                "divergence_total": warren_upstream::score::board().divergence_total(),
                "upstreams": warren_upstream::score::board().rows(&labels),
            })
        }
        "cache.save" => json!({"saved": server.save_cache_async().await?}),
        "blocklist.stats" => serde_json::to_value(&*r.blocker().stats())?,
        "lists.refresh" => {
            let cfg = r.config();
            let res =
                blocking::refresh_all(r.blocker(), &cfg.blocking, &cfg.server.state_dir).await;
            json!(
                res.into_iter()
                    .map(|(n, x)| match x {
                        Ok(c) => json!({"name": n, "entries": c}),
                        Err(e) => json!({"name": n, "error": format!("{e:#}")}),
                    })
                    .collect::<Vec<_>>()
            )
        }
        "rewrites.lookup" => {
            let name =
                warren_dns_data::rewrite::normalize(param(&p, "name").context("missing name")?);
            serde_json::to_value(r.rewrites().lookup(&name))?
        }
        "temp.add" => {
            let domain = param(&p, "domain").context("missing domain")?;
            let action: TempAction =
                serde_json::from_value(p.get("action").cloned().context("missing action")?)?;
            let ttl = p
                .get("ttl_secs")
                .and_then(|v| v.as_u64())
                .context("missing ttl_secs")?;
            let group = param(&p, "group").map(String::from);
            if let Some(g) = &group {
                anyhow::ensure!(
                    r.config().blocking.groups.iter().any(|x| &x.name == g),
                    "unknown group {g}"
                );
            }
            let reason = param(&p, "reason").map(String::from);
            let rule = r.temp_rules().add_with_reason(
                domain,
                action,
                group,
                Duration::from_secs(ttl),
                reason,
            );
            server.sync.push_temp_rules(r.temp_rules().list());
            serde_json::to_value(rule)?
        }
        "temp.list" => serde_json::to_value(r.temp_rules().list())?,
        "temp.remove" => {
            let id = p.get("id").and_then(|v| v.as_u64()).context("missing id")?;
            let removed = r.temp_rules().remove(id);
            if removed {
                server.sync.push_temp_rules(r.temp_rules().list());
            }
            json!({"removed": removed})
        }
        "triage" => {
            let client: IpAddr = param(&p, "client")
                .context("missing client")?
                .parse()
                .context("bad client ip")?;
            let since_secs = match p.get("since") {
                None | Some(Value::Null) => 300,
                Some(Value::Number(n)) => n
                    .as_u64()
                    .filter(|&v| v > 0)
                    .context("since must be a positive integer")?,
                Some(Value::String(s)) => warren_dns_data::temp_rules::parse_duration(s)?.as_secs(),
                Some(_) => anyhow::bail!("bad since parameter"),
            };
            let limit = p
                .get("limit")
                .and_then(Value::as_u64)
                .map(|n| (n as usize).clamp(1, 100))
                .unwrap_or(10);
            crate::run_triage(server, client, since_secs, limit).await?
        }
        "vrrp.state" => {
            let state = param(&p, "state").context("missing state")?.to_uppercase();
            warren_observability::metrics::global().vrrp_state_persist(
                &state,
                &warren_server::server::Server::vrrp_file(&r.config()),
            );
            warren_observability::events::emit(
                warren_observability::events::EventKind::VrrpState,
                state.clone(),
                "",
            );
            json!({"state": state})
        }
        "snapshots.list" => serde_json::to_value(server.snapshots().list()?)?,
        "snapshots.rollback" => {
            let _guard = server.sync.write_lock.lock().await;
            let path = server
                .config_path
                .as_ref()
                .context("server started without a config path")?;
            let current = warren_server::cluster::config_hash(&r.config());
            let snap = server.snapshots().target(param(&p, "id"), &current)?;
            let backup = warren_server::snapshot::DiskBackup::capture(path, snap.dir)?;
            if let Err(write_err) = snap.restore(path) {
                return Err(match backup.restore(path) {
                    Ok(()) => write_err,
                    Err(rb_err) => anyhow!(
                        "{write_err:#}; additionally failed to restore previous config on disk: {rb_err:#}"
                    ),
                });
            }
            if let Err(reload_err) = server
                .reload_with_reason(&format!("rollback to {}", snap.meta.id))
                .await
            {
                return Err(match backup.restore(path) {
                    Ok(()) => reload_err
                        .context("rollback reload failed; restored previous config on disk"),
                    Err(rb_err) => anyhow!(
                        "rollback reload failed: {reload_err:#}; additionally failed to restore previous config on disk: {rb_err:#}"
                    ),
                });
            }
            json!({"rolled_back_to": snap.meta, "config_hash": warren_server::cluster::config_hash(&r.config())})
        }
        "plugins.list" => {
            let mut v = server.plugins.info().await;
            for p in &mut v {
                p.config_schema = None;
            }
            serde_json::to_value(v)?
        }
        "plugins.info" => {
            let name = param(&p, "name").context("missing name")?;
            let info = server
                .plugins
                .info()
                .await
                .into_iter()
                .find(|i| i.name == name)
                .with_context(|| format!("no plugin named {name}"))?;
            serde_json::to_value(info)?
        }
        "plugins.call" => {
            let name = param(&p, "name").context("missing name")?;
            let m = param(&p, "method").context("missing method")?;
            let params = match p.get("params") {
                None | Some(serde_json::Value::Null) => "null".to_string(),
                Some(v) => v.to_string(),
            };
            let out = server.plugins.call(name, m, &params).await?;
            serde_json::from_str(&out)
                .with_context(|| format!("plugin {name} returned invalid JSON: {out}"))?
        }
        "top" => serde_json::to_value(
            r.top_names()
                .top(p.get("limit").and_then(|v| v.as_u64()).unwrap_or(100) as usize),
        )?,
        "diff" => {
            let text = param(&p, "config").context("missing config (JSONC text)")?;
            let cand = warren_config::Config::from_jsonc(text, "candidate")
                .context("candidate config invalid")?;
            let limit = p.get("limit").and_then(|v| v.as_u64()).unwrap_or(1000) as usize;
            serde_json::to_value(warren_server::snapshot::diff(r, &cand, limit).await?)?
        }
        "zones.list" => serde_json::to_value(crate::zones::zone_summaries(server))?,
        "zones.show" => {
            let name = param(&p, "name").context("missing name")?;
            let detail = crate::zones::zone_detail_for_server(server, name)
                .map_err(|e| anyhow!("{}", e.message))?;
            serde_json::to_value(detail)?
        }
        "zones.export" => {
            let name = param(&p, "name").context("missing name")?;
            let exported = crate::zones::export_for_server(server, name)
                .map_err(|e| anyhow!("{}", e.message))?;
            serde_json::to_value(exported)?
        }
        "zones.transfer" => {
            let name = param(&p, "name").context("missing name")?;
            let res = crate::zones::transfer_for_server(server, name)
                .await
                .map_err(|e| anyhow!("{}", e.message))?;
            serde_json::to_value(res)?
        }
        "zones.notify" => {
            let name = param(&p, "name").context("missing name")?;
            let res = crate::zones::notify_for_server(server, name)
                .await
                .map_err(|e| anyhow!("{}", e.message))?;
            serde_json::to_value(res)?
        }
        "zones.dnssec.status" => {
            let name = param(&p, "name").context("missing name")?;
            let status = crate::zones::dnssec_status_for_server(server, name)
                .map_err(|e| anyhow!("{}", e.message))?;
            serde_json::to_value(status)?
        }
        "zones.dnssec.sign" => {
            let name = param(&p, "name").context("missing name")?;
            let status = crate::zones::dnssec_sign_for_server(server, name)
                .map_err(|e| anyhow!("{}", e.message))?;
            serde_json::to_value(status)?
        }
        "zones.dnssec.rollover" => {
            let name = param(&p, "name").context("missing name")?;
            let kind = param(&p, "kind").context("missing kind (zsk or ksk)")?;
            let status = crate::zones::dnssec_rollover_for_server(server, name, kind)
                .map_err(|e| anyhow!("{}", e.message))?;
            serde_json::to_value(status)?
        }
        _ => anyhow::bail!("unknown method {method}"),
    })
}

/// Client side: one request, one response.
pub async fn call(socket: &Path, method: &str, params: Value) -> Result<Value> {
    let s = UnixStream::connect(socket)
        .await
        .with_context(|| format!("connecting to {}", socket.display()))?;
    let (r, mut w) = s.into_split();
    let req = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    w.write_all(format!("{req}\n").as_bytes()).await?;
    let line = BufReader::new(r)
        .lines()
        .next_line()
        .await?
        .context("control socket closed")?;
    let v: Value = serde_json::from_str(&line)?;
    if let Some(e) = v.get("error") {
        anyhow::bail!(
            "{}",
            e.get("message").and_then(|m| m.as_str()).unwrap_or("error")
        );
    }
    Ok(v.get("result").cloned().unwrap_or(Value::Null))
}

/// Add `verdict` and, for blocks, a `suggestion` command to an explain result.
pub fn with_suggestion(mut v: Value) -> Value {
    let decided = v
        .get("decided_by")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let step = v
        .get("steps")
        .and_then(|s| s.as_array())
        .and_then(|s| {
            s.iter()
                .rev()
                .find(|st| st.get("stage").and_then(|x| x.as_str()) == Some(&decided))
        })
        .cloned();
    let decision = step
        .as_ref()
        .and_then(|s| s.get("decision"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let rule = step
        .as_ref()
        .and_then(|s| s.get("rule"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let name = v
        .get("name")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let group = v.get("group").and_then(|x| x.as_str()).map(String::from);
    let blocked = decided == "blocking" || (decided == "temp_rules" && decision == "nxdomain");
    let verdict = match (decided.as_str(), decision.as_str()) {
        ("blocking", "cname") => format!("BLOCKED via CNAME chain by {rule}"),
        ("blocking", "ip") => format!("BLOCKED: answer IP in {rule}"),
        ("blocking", _) => format!("BLOCKED by {rule}"),
        ("temp_rules", "nxdomain") => format!("BLOCKED by temporary rule {rule}"),
        ("acl", _) => "DROPPED by the ACL (client not allowed or query refused)".to_string(),
        ("", _) => "no decision".to_string(),
        (st, d) => format!(
            "{d} via {st}{}",
            if rule.is_empty() {
                String::new()
            } else {
                format!(" ({rule})")
            }
        ),
    };
    if let Some(o) = v.as_object_mut() {
        o.insert("verdict".into(), json!(verdict));
        if blocked {
            let g = group.map(|g| format!(" --group {g}")).unwrap_or_default();
            o.insert(
                "suggestion".into(),
                json!(format!("warren allow {name} --for 1h{g}")),
            );
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bind_sets_socket_mode_0600() {
        let dir = std::env::temp_dir().join(format!(
            "warren-ctrl-mode-{}-{}",
            std::process::id(),
            warren_observability::events::now_ms()
        ));
        let path = dir.join("control.sock");
        let _listener = bind(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "control socket must be 0600, got {mode:#o}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn read_capped_line_enforces_limit() {
        let data = b"hello\nworld\r\ntail";
        let mut r = BufReader::new(&data[..]);
        assert_eq!(
            read_capped_line(&mut r, 16).await.unwrap(),
            ReadLine::Line("hello".into())
        );
        assert_eq!(
            read_capped_line(&mut r, 16).await.unwrap(),
            ReadLine::Line("world".into())
        );
        assert_eq!(
            read_capped_line(&mut r, 16).await.unwrap(),
            ReadLine::Line("tail".into())
        );
        assert_eq!(read_capped_line(&mut r, 16).await.unwrap(), ReadLine::Eof);

        // Oversized line (with and without newline) returns TooLong.
        let big = [b'a'; 64];
        let mut r = BufReader::new(&big[..]);
        assert_eq!(
            read_capped_line(&mut r, 16).await.unwrap(),
            ReadLine::TooLong
        );
        let mut big_nl = vec![b'b'; 32];
        big_nl.push(b'\n');
        let mut r = BufReader::new(&big_nl[..]);
        assert_eq!(
            read_capped_line(&mut r, 16).await.unwrap(),
            ReadLine::TooLong
        );
    }

    #[tokio::test]
    async fn handle_conn_closes_idle_client_after_timeout() {
        let dir = std::env::temp_dir().join(format!(
            "warren-ctrl-timeout-{}-{}",
            std::process::id(),
            warren_observability::events::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = warren_config::Config::default();
        cfg.server.listen = vec!["127.0.0.1:0".parse().unwrap()];
        cfg.server.http_listen = None;
        cfg.server.control_socket = dir.join("control.sock");
        cfg.server.state_dir = dir.clone();
        cfg.upstream.servers = vec!["udp://127.0.0.1:9".into()];
        cfg.upstream.dnssec_check.enabled = false;
        let server = crate::start_server(cfg, None, None).await.unwrap();

        let (server_side, mut client_side) = UnixStream::pair().unwrap();
        let task = tokio::spawn(handle_conn_with_timeout(
            server_side,
            server.clone(),
            Duration::from_millis(50),
        ));
        // Client stays silent: handler should time out and close cleanly.
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("idle connection handler must exit on timeout")
            .unwrap();
        let mut buf = [0u8; 16];
        let n = tokio::io::AsyncReadExt::read(&mut client_side, &mut buf)
            .await
            .unwrap();
        assert_eq!(n, 0, "expected EOF after idle timeout");

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
