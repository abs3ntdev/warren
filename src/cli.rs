//! Command-line interface.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};

use crate::config::{self, Config};
use crate::control;
use crate::server::Server;

#[derive(Parser, Debug)]
#[command(name = "warren", version = concat!(env!("CARGO_PKG_VERSION"), " (", env!("WARREN_GIT_SHA"), ")"), about = "Split-horizon DNS server")]
pub struct Cli {
    /// Config file or directory of *.jsonc / *.json files.
    #[arg(
        short,
        long,
        global = true,
        env = "WARREN_CONFIG",
        default_value = "/etc/warren"
    )]
    pub config: PathBuf,
    /// Control socket (defaults to `server.control_socket` from config).
    #[arg(long, global = true, env = "WARREN_SOCKET")]
    pub socket: Option<PathBuf>,
    /// Machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Subcommand, Debug)]
pub enum Cmd {
    /// Run the DNS server.
    Serve,
    /// Validate the config and exit (path defaults to `-c`).
    Validate { path: Option<PathBuf> },
    /// Explain how a name resolves for a client (stage-by-stage trace).
    Explain {
        name: String,
        /// Client IP to evaluate as (selects ACL + blocking group).
        #[arg(long, default_value = "127.0.0.1")]
        client: String,
        /// Query type.
        #[arg(long = "type", short = 't', default_value = "A")]
        qtype: String,
    },
    /// Why is a name blocked / answered this way for a client? Explain plus a fix suggestion.
    Why {
        name: String,
        /// Client IP to evaluate as.
        #[arg(long, default_value = "127.0.0.1")]
        client: String,
        #[arg(long = "type", short = 't', default_value = "A")]
        qtype: String,
    },
    /// Busiest clients and their top domains (needs the `insights` plugin).
    Top {
        /// Only this client.
        #[arg(long)]
        client: Option<String>,
        /// Rank by blocked queries and show top blocked domains.
        #[arg(long)]
        blocked: bool,
        /// Window: `15m`, `1h` (default), up to `24h`.
        #[arg(long, default_value = "1h")]
        since: String,
        #[arg(long, default_value_t = 10)]
        limit: usize,
        /// Insights plugin name in the config.
        #[arg(long, default_value = "insights")]
        plugin: String,
    },
    /// Ask the running server to reload its config.
    Reload,
    /// Show server statistics.
    Stats,
    /// Upstream scoreboard: score, breaker state, EWMA latency/error/timeout/divergence.
    Upstreams,
    /// Print (or write with `-o`) the config JSON Schema (draft 2020-12).
    Schema {
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Convert a local AdGuard upstream rule file into a validated configuration snippet.
    ImportAdguardUpstreams {
        file: PathBuf,
        /// Literal bootstrap resolver for hostname targets (repeatable).
        #[arg(long = "bootstrap-server")]
        bootstrap: Vec<String>,
    },
    /// Convert a Technitium appdata directory (apps/*/dnsApp.config, zones/*.zone) to warren JSONC.
    ImportTechnitium {
        dir: PathBuf,
        /// Output file (default: stdout).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Temporarily allow a domain (suffix match), bypassing blocking.
    Allow(TempArgs),
    /// Temporarily block a domain (suffix match) with NXDOMAIN.
    Block(TempArgs),
    /// List or remove temporary rules.
    Temp {
        #[command(subcommand)]
        cmd: TempCmd,
    },
    /// Blocklist engine: compiled table stats.
    Blocklist {
        #[command(subcommand)]
        cmd: BlocklistCmd,
    },
    /// List stored config snapshots (newest first).
    Snapshots,
    /// Restore a snapshot into the config path and reload. Default: newest snapshot that differs from the running config.
    /// With the `config-history` plugin loaded, `id` may be a history revision (`HEAD~1`, `7`, id prefix).
    Rollback { id: Option<String> },
    /// Compare answers for the most-queried names between the running config and a candidate (file or directory).
    /// If `candidate` is not a path, it is a `config-history` revision: semantic diff `<rev>` -> `<rev2>` (default HEAD).
    Diff {
        candidate: String,
        rev2: Option<String>,
        /// Number of top queried names to check.
        #[arg(long, default_value_t = 1000)]
        top: usize,
    },
    /// Inspect WASM plugins on the running server.
    Plugin {
        #[command(subcommand)]
        cmd: PluginCmd,
    },
    /// Config versions recorded by the `config-history` plugin, newest first.
    History {
        #[arg(short = 'n', default_value_t = 20)]
        n: usize,
    },
    /// Generic config changes on the running server.
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    /// Local management API users (`api.users`, argon2id). Edits the config file in place
    /// (comments kept); a running server picks it up on `warren reload` / file sync.
    User {
        #[command(subcommand)]
        cmd: UserCmd,
    },
    /// Report a keepalived VRRP transition (call from keepalived `notify`).
    /// Sends an ntfy alert directly and records the state on the running server.
    NotifyState {
        #[arg(value_parser = ["MASTER", "BACKUP", "FAULT", "STOP"], ignore_case = true)]
        state: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum UserCmd {
    /// Add a user. The password is read from the terminal (asked twice, not echoed) or, with
    /// `--password-stdin`, from the first line of stdin.
    Add {
        name: String,
        #[arg(long, value_parser = ["admin", "read"], default_value = "read")]
        role: String,
        #[arg(long)]
        password_stdin: bool,
    },
    /// Change a user's password (and optionally role). Existing sessions of the user end.
    Passwd {
        name: String,
        #[arg(long, value_parser = ["admin", "read"])]
        role: Option<String>,
        #[arg(long)]
        password_stdin: bool,
    },
    /// Remove a user.
    Remove { name: String },
    /// List users (name, role).
    List,
}

#[derive(clap::Args, Debug)]
pub struct TempArgs {
    domain: String,
    /// Lifetime, e.g. `30m`, `1h`, `1h30m`, `2d`.
    #[arg(long = "for", default_value = "1h")]
    duration: String,
    /// Restrict to one blocking group (default: all groups).
    #[arg(long)]
    group: Option<String>,
    /// Free-text note stored with the rule.
    #[arg(long)]
    reason: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum PluginCmd {
    /// List configured plugins with state, rule count and module hash.
    List,
    /// Full detail for one plugin (limits, capabilities, config schema, last error).
    Info { name: String },
    /// Load a component file offline: check it links against the host, run `init` with
    /// `--config`, and print its API version, hooks, filters and config schema.
    Verify {
        path: PathBuf,
        /// Plugin config JSON passed to `init` (default `{}`).
        #[arg(long)]
        plugin_config: Option<String>,
        /// Fail unless the file has this SHA-256.
        #[arg(long)]
        sha256: Option<String>,
    },
    /// Pull a plugin from an OCI registry (anonymous) into `state_dir/plugins/store/` and
    /// print the `source` + `sha256` pin for the config.
    Pull {
        reference: String,
        /// Expected SHA-256 of the wasm layer (recommended).
        #[arg(long)]
        sha256: Option<String>,
        /// State directory (default: `server.state_dir` from config).
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Call a running plugin's `control.call` hook. `params` is JSON (default `null`).
    Call {
        name: String,
        method: String,
        params: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum BlocklistCmd {
    /// Raw / unique / pruned counts, per-list unique contribution, skipped lines by reason,
    /// table / arena / mask bytes and build time of the current table.
    Stats,
}

#[derive(Subcommand, Debug)]
pub enum ConfigCmd {
    /// Validate a config file (`-` = stdin) and, if valid, write it to the config path and reload.
    /// The change is tagged with `--source` (e.g. for history).
    Apply {
        file: PathBuf,
        #[arg(long, default_value = "apply")]
        source: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum TempCmd {
    /// List live temporary rules.
    List,
    /// Remove a temporary rule by id.
    Remove { id: u64 },
}

fn human_temp(v: &Value) -> String {
    let rules: Vec<&Value> = match v.as_array() {
        Some(a) => a.iter().collect(),
        None => vec![v],
    };
    if rules.is_empty() {
        return "no temporary rules".into();
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    rules
        .iter()
        .map(|r| {
            let left = r
                .get("expires_at")
                .and_then(|x| x.as_u64())
                .unwrap_or(0)
                .saturating_sub(now);
            format!(
                "#{:<4} {:<5} {:<30} group={:<12} expires in {}m{}",
                r.get("id").and_then(|x| x.as_u64()).unwrap_or(0),
                r.get("action").and_then(|x| x.as_str()).unwrap_or(""),
                r.get("domain").and_then(|x| x.as_str()).unwrap_or(""),
                r.get("group").and_then(|x| x.as_str()).unwrap_or("*"),
                left.div_ceil(60),
                r.get("reason")
                    .and_then(|x| x.as_str())
                    .map(|s| format!("  ({s})"))
                    .unwrap_or_default(),
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn socket_path(cli: &Cli) -> PathBuf {
    if let Some(s) = &cli.socket {
        return s.clone();
    }
    Config::load(&cli.config)
        .map(|c| c.server.control_socket)
        .unwrap_or_else(|_| config::ServerConfig::default().control_socket)
}

fn blocklist_stats_text(v: &Value) -> String {
    let n = |k: &str| v[k].as_f64().unwrap_or(0.0);
    let mib = |k: &str| n(k) / 1048576.0;
    let mut o = format!(
        "raw {} unique {} pruned {} stored {}\ntable {:.1} MiB  arena {:.1} MiB  masks {} B ({} masks)  build {:.0} ms\n",
        v["raw_total"],
        v["unique"],
        v["pruned"],
        v["stored"],
        mib("table_bytes"),
        mib("arena_bytes"),
        v["mask_bytes"],
        v["masks"],
        n("build_ms")
    );
    o += &format!(
        "{:<28} {:>10} {:>10} {:>10} {:>8}  {:<10} skipped\n",
        "list", "raw", "entries", "unique", "regexes", "format"
    );
    for l in v["lists"].as_array().into_iter().flatten() {
        let skipped = l["skipped"]
            .as_object()
            .map(|m| {
                m.iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        o += &format!(
            "{:<28} {:>10} {:>10} {:>10} {:>8}  {:<10} {}\n",
            l["name"].as_str().unwrap_or(""),
            l["raw"],
            l["entries"],
            l["unique"],
            l["regexes"],
            l["format"].as_str().unwrap_or(""),
            skipped
        );
    }
    o.trim_end().to_string()
}

fn print(json_out: bool, v: &Value, human: impl FnOnce(&Value) -> String) {
    if json_out {
        println!("{}", serde_json::to_string_pretty(v).unwrap());
    } else {
        println!("{}", human(v));
    }
}

fn human_upstreams(v: &Value) -> String {
    let mut out = format!(
        "strategy: {}   divergences: {}\n{:<40} {:<9} {:>8} {:>9} {:>6} {:>6} {:>6} {:>8} {:>5}\n",
        v["strategy"].as_str().unwrap_or("-"),
        v["divergence_total"],
        "UPSTREAM",
        "STATE",
        "SCORE",
        "LAT_MS",
        "ERR%",
        "TMO%",
        "DIV%",
        "QUERIES",
        "EJECT"
    );
    for r in v["upstreams"].as_array().into_iter().flatten() {
        let f = |k: &str| r[k].as_f64().unwrap_or(0.0);
        let lat = r["latency_ms"]
            .as_f64()
            .map_or("-".to_string(), |l| format!("{l:.1}"));
        out.push_str(&format!(
            "{:<40} {:<9} {:>8.1} {:>9} {:>6.1} {:>6.1} {:>6.1} {:>8} {:>5}\n",
            r["upstream"].as_str().unwrap_or("-"),
            r["state"].as_str().unwrap_or("-"),
            f("score"),
            lat,
            f("error_rate") * 100.0,
            f("timeout_rate") * 100.0,
            f("divergence_rate") * 100.0,
            r["queries"],
            r["ejections"],
        ));
    }
    out.trim_end().to_string()
}

fn human_explain(v: &Value) -> String {
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("-").to_string();
    let mut out = format!(
        "{} {} from {} (group: {})\n",
        s("name"),
        s("qtype"),
        s("client"),
        v.get("group").and_then(|g| g.as_str()).unwrap_or("none")
    );
    for step in v
        .get("steps")
        .and_then(|x| x.as_array())
        .into_iter()
        .flatten()
    {
        let f = |k: &str| step.get(k).and_then(|x| x.as_str()).unwrap_or("");
        out += &format!(
            "  {:<11} {:<13} {} {}\n",
            f("stage"),
            f("decision"),
            f("rule"),
            f("detail")
        );
    }
    out += &format!("decided by: {}  rcode: {}\n", s("decided_by"), s("rcode"));
    for a in v
        .get("answers")
        .and_then(|x| x.as_array())
        .into_iter()
        .flatten()
    {
        out += &format!("  {}\n", a.as_str().unwrap_or(""));
    }
    out.trim_end().to_string()
}

/// Add `verdict` and, for blocks, a `suggestion` command to an explain result.
fn with_suggestion(mut v: Value) -> Value {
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

fn human_why(v: &Value) -> String {
    let mut out = format!(
        "{}\n",
        v.get("verdict").and_then(|x| x.as_str()).unwrap_or("")
    );
    out += &human_explain(v);
    if let Some(s) = v.get("suggestion").and_then(|x| x.as_str()) {
        out += &format!("\n\nto unblock for an hour:\n  {s}");
    }
    out
}

fn human_top(v: &Value, blocked: bool) -> String {
    let since = v
        .get("since_minutes")
        .and_then(|x| x.as_u64())
        .unwrap_or(60);
    let mut out = format!(
        "last {since} min{}\n",
        if blocked { ", by blocked queries" } else { "" }
    );
    let rows = v
        .get("clients")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default();
    if rows.is_empty() {
        return out + "  (no queries recorded yet)";
    }
    for r in rows {
        let s = |k: &str| r.get(k).and_then(|x| x.as_str()).unwrap_or("");
        let n = |k: &str| r.get(k).and_then(|x| x.as_f64()).unwrap_or(0.0);
        let who = if s("name").is_empty() {
            s("client").to_string()
        } else {
            format!("{} ({})", s("name"), s("client"))
        };
        out += &format!(
            "{who}: {} queries, {} blocked, {} new | {}/min, {} new/min\n",
            n("queries"),
            n("blocked"),
            n("new_domains"),
            n("qpm"),
            n("new_per_min")
        );
        let list = if blocked {
            "top_blocked"
        } else {
            "top_domains"
        };
        for d in r.get(list).and_then(|x| x.as_array()).into_iter().flatten() {
            out += &format!(
                "  {:>7}  {}\n",
                d.get(1).and_then(|x| x.as_u64()).unwrap_or(0),
                d.get(0).and_then(|x| x.as_str()).unwrap_or("")
            );
        }
    }
    out.trim_end().to_string()
}

async fn serve(cli: &Cli) -> Result<()> {
    let cfg = Config::load(&cli.config)?;
    let server = Server::start(cfg, Some(cli.config.clone())).await?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = term.recv() => break,
            _ = hup.recv() => if let Err(e) = server.reload().await { tracing::error!("reload failed: {e:#}") },
        }
    }
    tracing::info!("shutting down");
    server.shutdown().await;
    Ok(())
}

async fn run(cli: Cli) -> Result<()> {
    match &cli.cmd {
        Cmd::Serve => serve(&cli).await?,
        Cmd::Validate { path } => {
            let p = path.as_ref().unwrap_or(&cli.config);
            let cfg = Config::load(p)?;
            let v = json!({
                "valid": true,
                "rewrites": cfg.rewrites.len(),
                "forwarders": cfg.forwarders.len(),
                "groups": cfg.blocking.groups.len(),
                "lists": cfg.blocking.lists.len(),
                "warnings": cfg.warnings,
            });
            print(cli.json, &v, |_| {
                let mut s = format!("{}: ok", p.display());
                for w in &cfg.warnings {
                    s.push_str(&format!("\nwarning: {w}"));
                }
                s
            });
        }
        Cmd::Schema { output: None } => print!("{}", config::schema_json()),
        Cmd::Schema { output: Some(o) } => {
            std::fs::write(o, config::schema_json())
                .with_context(|| format!("writing {}", o.display()))?;
            print(cli.json, &json!({"output": o}), |_| {
                format!("wrote {}", o.display())
            });
        }
        Cmd::Explain {
            name,
            client,
            qtype,
        } => {
            let v = control::call(
                &socket_path(&cli),
                "explain",
                json!({"name": name, "client": client, "qtype": qtype}),
            )
            .await?;
            print(cli.json, &v, human_explain);
        }
        Cmd::Why {
            name,
            client,
            qtype,
        } => {
            let v = control::call(
                &socket_path(&cli),
                "explain",
                json!({"name": name, "client": client, "qtype": qtype}),
            )
            .await?;
            print(cli.json, &with_suggestion(v), human_why);
        }
        Cmd::Top {
            client,
            blocked,
            since,
            limit,
            plugin,
        } => {
            let params =
                json!({"client": client, "blocked": blocked, "since": since, "limit": limit});
            let v = control::call(
                &socket_path(&cli),
                "plugins.call",
                json!({"name": plugin, "method": "top", "params": params}),
            )
            .await
            .with_context(|| {
                format!("`warren top` needs the `{plugin}` plugin (plugins/insights) configured")
            })?;
            print(cli.json, &v, |v| human_top(v, *blocked));
        }
        Cmd::Reload => {
            let v = control::call(&socket_path(&cli), "reload", Value::Null).await?;
            print(cli.json, &v, |_| "reloaded".into());
        }
        Cmd::NotifyState { state } => {
            let state = state.to_uppercase();
            let cfg = Config::load(&cli.config).ok();
            let recorded = control::call(&socket_path(&cli), "vrrp.state", json!({"state": state}))
                .await
                .is_ok();
            let mut alerted = false;
            if let Some(n) = cfg.as_ref().and_then(|c| c.alerts.ntfy.clone()) {
                let prio = if state == "MASTER" {
                    crate::alerts::Priority::High
                } else {
                    crate::alerts::Priority::Urgent
                };
                let msg = format!(
                    "keepalived: this node is now {state}{}",
                    if recorded {
                        ""
                    } else {
                        " (warren server not reachable)"
                    }
                );
                crate::alerts::Alerter::new(n)
                    .send(&format!("VRRP {state}"), &msg, prio, &["rotating_light"])
                    .await?;
                alerted = true;
            }
            let v = json!({"state": state, "recorded": recorded, "alerted": alerted});
            print(cli.json, &v, |_| {
                format!("{state}: recorded={recorded} alerted={alerted}")
            });
        }
        Cmd::ImportAdguardUpstreams { file, bootstrap } => {
            let text = std::fs::read_to_string(file)
                .with_context(|| format!("reading {}", file.display()))?;
            let snippet = crate::import::adguard::snippet(&text, bootstrap)?;
            Config::from_jsonc(&snippet, "generated")?;
            println!("{snippet}");
        }
        Cmd::ImportTechnitium { dir, output } => {
            let imp = crate::import::import(dir)?;
            let text = imp.to_jsonc()?;
            Config::from_jsonc(&text, "generated").context("generated config does not validate")?;
            match output {
                Some(o) => {
                    std::fs::write(o, &text).with_context(|| format!("writing {}", o.display()))?;
                    let v = json!({"output": o, "todos": imp.todos});
                    print(cli.json, &v, |_| {
                        format!("wrote {} ({} TODOs)", o.display(), imp.todos.len())
                    });
                }
                None => print!("{text}"),
            }
        }
        Cmd::Allow(a) | Cmd::Block(a) => {
            let action = if matches!(cli.cmd, Cmd::Allow(_)) {
                "allow"
            } else {
                "block"
            };
            let ttl = crate::temp_rules::parse_duration(&a.duration)?;
            let v = control::call(
                &socket_path(&cli),
                "temp.add",
                json!({"domain": a.domain, "action": action, "group": a.group, "ttl_secs": ttl.as_secs(), "reason": a.reason}),
            )
            .await?;
            print(cli.json, &v, human_temp);
        }
        Cmd::Temp { cmd: TempCmd::List } => {
            let v = control::call(&socket_path(&cli), "temp.list", Value::Null).await?;
            print(cli.json, &v, human_temp);
        }
        Cmd::Temp {
            cmd: TempCmd::Remove { id },
        } => {
            let v = control::call(&socket_path(&cli), "temp.remove", json!({"id": id})).await?;
            anyhow::ensure!(
                v.get("removed").and_then(|x| x.as_bool()) == Some(true),
                "no temporary rule #{id}"
            );
            print(cli.json, &v, |_| format!("removed #{id}"));
        }
        Cmd::Blocklist {
            cmd: BlocklistCmd::Stats,
        } => {
            let v = control::call(&socket_path(&cli), "blocklist.stats", Value::Null).await?;
            print(cli.json, &v, blocklist_stats_text);
        }
        Cmd::Snapshots => {
            let v = control::call(&socket_path(&cli), "snapshots.list", Value::Null).await?;
            print(cli.json, &v, |v| {
                v.as_array()
                    .into_iter()
                    .flatten()
                    .map(|s| {
                        format!(
                            "{}  {}",
                            s["id"].as_str().unwrap_or(""),
                            s["reason"].as_str().unwrap_or("")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        Cmd::Rollback { id: Some(id) } if !looks_like_snapshot_id(id) => {
            let v = history_call(&cli, "show", json!({"rev": id})).await?;
            let reason = format!(
                "rollback to {} ({})",
                v["rev"],
                v["id"].as_str().unwrap_or("?")
            );
            let r = control::call(
                &socket_path(&cli),
                "config.apply",
                json!({"files": v["files"], "dir": v["dir"], "source": reason}),
            )
            .await?;
            let out =
                json!({"rolled_back_to": v["rev"], "id": v["id"], "config_hash": r["config_hash"]});
            print(cli.json, &out, |_| reason.clone());
        }
        Cmd::Rollback { id } => {
            let v =
                control::call(&socket_path(&cli), "snapshots.rollback", json!({"id": id})).await?;
            print(cli.json, &v, |v| {
                format!(
                    "rolled back to {}",
                    v["rolled_back_to"]["id"].as_str().unwrap_or("?")
                )
            });
        }
        Cmd::Diff {
            candidate, rev2, ..
        } if rev2.is_some() || !Path::new(candidate).exists() => {
            let v = history_call(
                &cli,
                "diff",
                json!({"from": candidate, "to": rev2.as_deref().unwrap_or("HEAD")}),
            )
            .await?;
            print(cli.json, &v, history_diff_text);
        }
        Cmd::History { n } => {
            let v = history_call(&cli, "history", json!({"n": n})).await?;
            print(cli.json, &v, |v| {
                v.as_array()
                    .into_iter()
                    .flatten()
                    .map(|e| {
                        format!(
                            "{:>4}  {}  {}  {}",
                            e["rev"],
                            e["id"].as_str().unwrap_or(""),
                            humantime::format_rfc3339_seconds(
                                std::time::UNIX_EPOCH
                                    + std::time::Duration::from_millis(
                                        e["time_ms"].as_u64().unwrap_or(0)
                                    )
                            ),
                            e["source"].as_str().unwrap_or(""),
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        Cmd::User { cmd } => user_cmd(&cli, cmd)?,
        Cmd::Config {
            cmd: ConfigCmd::Apply { file, source },
        } => {
            let text = if file.as_os_str() == "-" {
                std::io::read_to_string(std::io::stdin())?
            } else {
                std::fs::read_to_string(file)
                    .with_context(|| format!("reading {}", file.display()))?
            };
            Config::from_jsonc(&text, &file.display().to_string())
                .context("config does not validate")?;
            // Single-file target: keep the config file's own name; directory target: use the input's name.
            let name = if cli.config.is_dir() {
                file.file_name()
                    .filter(|_| file.as_os_str() != "-")
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "warren.jsonc".into())
            } else {
                cli.config
                    .file_name()
                    .context("config path has no file name")?
                    .to_string_lossy()
                    .into_owned()
            };
            let v = control::call(
                &socket_path(&cli),
                "config.apply",
                json!({"files": {name: text}, "source": source}),
            )
            .await?;
            print(cli.json, &v, |v| {
                format!(
                    "applied ({source}), config_hash {}",
                    v["config_hash"].as_str().unwrap_or("?")
                )
            });
        }
        Cmd::Diff { candidate, top, .. } => {
            let candidate = Path::new(candidate);
            let cand = Config::load(candidate).context("candidate config invalid")?;
            let text = serde_json::to_string(&cand)?;
            let v = control::call(
                &socket_path(&cli),
                "diff",
                json!({"config": text, "limit": top}),
            )
            .await?;
            print(true, &v, |_| String::new());
        }
        Cmd::Plugin {
            cmd: PluginCmd::List,
        } => {
            let v = control::call(&socket_path(&cli), "plugins.list", Value::Null).await?;
            print(cli.json, &v, |v| {
                v.as_array()
                    .into_iter()
                    .flatten()
                    .map(|p| {
                        let st = &p["status"];
                        format!(
                            "{:<20} {:<8} rules={:<5} sha256={}{}",
                            p["name"].as_str().unwrap_or(""),
                            if p["enabled"] == true {
                                st["state"].as_str().unwrap_or("-")
                            } else {
                                "disabled"
                            },
                            st["rules"].as_u64().unwrap_or(0),
                            p["sha256"]
                                .as_str()
                                .map(|s| &s[..12.min(s.len())])
                                .unwrap_or("-"),
                            p["load_error"]
                                .as_str()
                                .map(|e| format!("  load_error: {e}"))
                                .unwrap_or_default(),
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        Cmd::Plugin {
            cmd: PluginCmd::Info { name },
        } => {
            let v =
                control::call(&socket_path(&cli), "plugins.info", json!({"name": name})).await?;
            print(true, &v, |_| String::new());
        }
        Cmd::Plugin {
            cmd:
                PluginCmd::Verify {
                    path,
                    plugin_config,
                    sha256,
                },
        } => {
            let v =
                crate::plugins::verify(path, plugin_config.as_deref(), sha256.as_deref()).await?;
            print(cli.json, &v, |v| {
                format!(
                    "ok: {}\napi:     {}\nsha256:  {}\nhooks:   {}\nfilters: {}",
                    path.display(),
                    v["api"].as_str().unwrap_or(""),
                    v["sha256"].as_str().unwrap_or(""),
                    v["exports"]
                        .as_array()
                        .map(|a| a
                            .iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", "))
                        .unwrap_or_default(),
                    v["filters"],
                )
            });
        }
        Cmd::Plugin {
            cmd:
                PluginCmd::Pull {
                    reference,
                    sha256,
                    state_dir,
                },
        } => {
            let state_dir = match state_dir {
                Some(s) => s.clone(),
                None => Config::load(&cli.config)
                    .map(|c| c.server.state_dir)
                    .unwrap_or_else(|_| config::ServerConfig::default().state_dir),
            };
            let (sha, path) =
                crate::plugins::oci::pull(reference, sha256.as_deref(), &state_dir).await?;
            let v = json!({"source": reference, "sha256": sha, "path": path});
            print(cli.json, &v, |_| {
                format!(
                    "stored {}\nconfig: \"source\": \"{reference}\", \"sha256\": \"{sha}\"",
                    path.display()
                )
            });
        }
        Cmd::Plugin {
            cmd:
                PluginCmd::Call {
                    name,
                    method,
                    params,
                },
        } => {
            let params: Value = match params {
                Some(p) => serde_json::from_str(p).context("params must be JSON")?,
                None => Value::Null,
            };
            let v = control::call(
                &socket_path(&cli),
                "plugins.call",
                json!({"name": name, "method": method, "params": params}),
            )
            .await?;
            print(true, &v, |_| String::new());
        }
        Cmd::Upstreams => {
            let v = control::call(&socket_path(&cli), "upstreams", Value::Null).await?;
            print(cli.json, &v, human_upstreams);
        }
        Cmd::Stats => {
            let v = control::call(&socket_path(&cli), "stats", Value::Null).await?;
            print(true, &v, |_| String::new());
        }
    }
    Ok(())
}

pub async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let json_out = cli.json;
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if json_out {
                println!("{}", json!({"error": format!("{e:#}")}));
            } else {
                eprintln!("error: {e:#}");
            }
            ExitCode::FAILURE
        }
    }
}

/// Plugin name serving history (`WARREN_HISTORY_PLUGIN`, default `config-history`).
async fn history_call(cli: &Cli, method: &str, params: Value) -> Result<Value> {
    let name = std::env::var("WARREN_HISTORY_PLUGIN").unwrap_or_else(|_| "config-history".into());
    control::call(
        &socket_path(cli),
        "plugins.call",
        json!({"name": name, "method": method, "params": params}),
    )
    .await
    .with_context(|| format!("config history (is the `{name}` plugin loaded?)"))
}

/// Built-in snapshot ids are `<unix_millis>-<hash>`.
fn looks_like_snapshot_id(id: &str) -> bool {
    id.split_once('-')
        .is_some_and(|(ms, _)| ms.len() >= 12 && ms.bytes().all(|b| b.is_ascii_digit()))
}

fn history_diff_text(v: &Value) -> String {
    let rev = |e: &Value| format!("rev {} ({})", e["rev"], e["id"].as_str().unwrap_or("?"));
    let changes = v["changes"].as_array().cloned().unwrap_or_default();
    let mut o = format!(
        "{} -> {}: {} change(s)",
        rev(&v["from"]),
        rev(&v["to"]),
        changes.len()
    );
    for c in &changes {
        let f = |x: &Value| {
            if x.is_null() {
                "-".to_string()
            } else {
                x.to_string()
            }
        };
        o += &format!(
            "\n  {}: {} -> {}",
            c["path"].as_str().unwrap_or(""),
            f(&c["old"]),
            f(&c["new"])
        );
    }
    if let Some(t) = v["text"].as_str().filter(|t| !t.is_empty()) {
        o += "\n\n";
        o += t.trim_end();
    }
    o
}

/// Used by `validate` callers in tests.
pub fn validate_path(p: &Path) -> Result<Config> {
    Config::load(p).context("validation failed")
}

/// Read a new password: from stdin (first line) or the tty (twice, no echo).
fn read_new_password(from_stdin: bool) -> Result<String> {
    let pw = if from_stdin {
        let mut l = String::new();
        std::io::stdin().read_line(&mut l)?;
        l.trim_end_matches(['\r', '\n']).to_string()
    } else {
        let a = rpassword::prompt_password("New password: ")?;
        let b = rpassword::prompt_password("Repeat password: ")?;
        anyhow::ensure!(a == b, "passwords do not match");
        a
    };
    anyhow::ensure!(
        pw.chars().count() >= 8,
        "password must be at least 8 characters"
    );
    anyhow::ensure!(pw.len() <= 1024, "password too long");
    Ok(pw)
}

fn user_cmd(cli: &Cli, cmd: &UserCmd) -> Result<()> {
    use crate::api::edit::{self, Sel};
    let path = &cli.config;
    let (dir, files) = edit::read_sources(path)?;
    let cfg = edit::validate(&files).context("current config does not validate")?;
    let exists = |n: &str| cfg.api.users.iter().any(|u| u.name == n);
    let users = [Sel::Key("api"), Sel::Key("users")];
    let (out, msg) = match cmd {
        UserCmd::List => {
            let v: Vec<Value> = cfg
                .api
                .users
                .iter()
                .map(|u| json!({"name": u.name, "role": u.role}))
                .collect();
            print(cli.json, &Value::Array(v), |v| {
                v.as_array()
                    .into_iter()
                    .flatten()
                    .map(|u| {
                        format!(
                            "{}\t{}",
                            u["name"].as_str().unwrap_or(""),
                            u["role"].as_str().unwrap_or("")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
            return Ok(());
        }
        UserCmd::Add {
            name,
            role,
            password_stdin,
        } => {
            anyhow::ensure!(
                !name.is_empty() && name.len() <= 64 && !name.chars().any(char::is_whitespace),
                "bad user name {name:?}"
            );
            anyhow::ensure!(
                !exists(name),
                "user {name} already exists (use `warren user passwd`)"
            );
            anyhow::ensure!(
                !cfg.api.tokens.iter().any(|t| &t.name == name),
                "{name} is already an api token name"
            );
            let hash = crate::api::auth::hash_password(&read_new_password(*password_stdin)?)?;
            (
                edit::append_element(
                    &files,
                    &["api"],
                    "users",
                    &json!({"name": name, "role": role, "password_hash": hash}),
                )?,
                format!("added user {name} ({role})"),
            )
        }
        UserCmd::Passwd {
            name,
            role,
            password_stdin,
        } => {
            anyhow::ensure!(exists(name), "no user {name}");
            let hash = crate::api::auth::hash_password(&read_new_password(*password_stdin)?)?;
            let p = [users[0], users[1], Sel::Named("name", name)];
            let (mut out, _) = edit::set_element_field(&files, &p, "password_hash", &json!(hash))?;
            if let Some(r) = role {
                out = edit::set_element_field(&out, &p, "role", &json!(r))?.0;
            }
            (out, format!("updated user {name}"))
        }
        UserCmd::Remove { name } => {
            anyhow::ensure!(exists(name), "no user {name}");
            (
                edit::remove_element(&files, &[users[0], users[1], Sel::Named("name", name)])?.0,
                format!("removed user {name}"),
            )
        }
    };
    edit::validate(&out).context("edited config does not validate (nothing written)")?;
    edit::write_sources(path, dir, &out)?;
    print(cli.json, &json!({"ok": true, "message": msg}), |_| {
        format!("{msg}; run `warren reload` to apply")
    });
    Ok(())
}
