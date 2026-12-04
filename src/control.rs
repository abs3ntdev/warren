//! Unix-socket control API: newline-delimited JSON-RPC 2.0.
//!
//! Methods: `ping`, `stats`, `reload {reason?}`, `config.apply {files, dir?, source?}`, `explain {name, qtype?, client?}`,
//! `cache.flush`, `cache.save`, `lists.refresh`, `blocklist.stats`, `rewrites.lookup {name}`,
//! `temp.add {domain, action, group?, ttl_secs, reason?}`, `temp.list`, `temp.remove {id}`,
//! `snapshots.list`, `snapshots.rollback {id?}`, `top {limit?}`, `diff {config, limit?}`,
//! `plugins.list`, `plugins.info {name}`.

use std::net::IpAddr;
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

use crate::blocking;
use crate::server::Server;
use crate::temp_rules::TempAction;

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
    UnixListener::bind(path).with_context(|| format!("binding control socket {}", path.display()))
}

pub async fn serve(l: UnixListener, server: Arc<Server>, mut stop: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            r = l.accept() => {
                let Ok((s, _)) = r else { continue };
                tokio::spawn(handle_conn(s, server.clone()));
            }
        }
    }
}

async fn handle_conn(s: UnixStream, server: Arc<Server>) {
    let (r, mut w) = s.into_split();
    let mut lines = BufReader::new(r).lines();
    while let Ok(Some(line)) = lines.next_line().await {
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
        if w.write_all(out.as_bytes()).await.is_err() {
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
                        && crate::config::CONFIG_EXTENSIONS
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
                .filter_map(|s| crate::upstream::Upstream::parse(s).ok())
                .map(|u| u.label())
                .collect();
            json!({
                "strategy": r.config().upstream.strategy,
                "divergence_total": crate::upstream::score::board().divergence_total(),
                "upstreams": crate::upstream::score::board().rows(&labels),
            })
        }
        "cache.save" => json!({"saved": server.save_cache()?}),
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
            let name = crate::rewrite::normalize(param(&p, "name").context("missing name")?);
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
            serde_json::to_value(r.temp_rules().add_with_reason(
                domain,
                action,
                group,
                Duration::from_secs(ttl),
                reason,
            ))?
        }
        "temp.list" => serde_json::to_value(r.temp_rules().list())?,
        "temp.remove" => {
            let id = p.get("id").and_then(|v| v.as_u64()).context("missing id")?;
            json!({"removed": r.temp_rules().remove(id)})
        }
        "vrrp.state" => {
            let state = param(&p, "state").context("missing state")?.to_uppercase();
            crate::metrics::global()
                .vrrp_state_persist(&state, &crate::server::Server::vrrp_file(&r.config()));
            crate::plugins::bg::emit(
                crate::plugins::hot::ex::events::EventKind::VrrpState,
                state.clone(),
                "",
            );
            json!({"state": state})
        }
        "snapshots.list" => serde_json::to_value(server.snapshots().list()?)?,
        "snapshots.rollback" => {
            let path = server
                .config_path
                .as_ref()
                .context("server started without a config path")?;
            let current = crate::cluster::config_hash(&r.config());
            let snap = server.snapshots().target(param(&p, "id"), &current)?;
            snap.restore(path)?;
            server
                .reload_with_reason(&format!("rollback to {}", snap.meta.id))
                .await?;
            json!({"rolled_back_to": snap.meta, "config_hash": crate::cluster::config_hash(&r.config())})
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
            let cand = crate::config::Config::from_jsonc(text, "candidate")
                .context("candidate config invalid")?;
            let limit = p.get("limit").and_then(|v| v.as_u64()).unwrap_or(1000) as usize;
            serde_json::to_value(crate::snapshot::diff(r, &cand, limit).await?)?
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
