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
    /// Check that the running server responds on the control socket (exits 0 on pong, 1 otherwise).
    Ping,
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
    /// Convert a Pi-hole v5/v6 config directory (pihole.toml, custom.list, adlists.list) to warren JSONC.
    ImportPihole {
        dir: PathBuf,
        /// Output file (default: stdout).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Convert an AdGuardHome.yaml file (or directory containing it) to warren JSONC.
    ImportAdguard {
        path: PathBuf,
        /// Output file (default: stdout).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Run declarative JSONC DNS contract tests offline against the config.
    Test {
        /// Path to the JSONC test specification file.
        spec: PathBuf,
    },
    /// Diagnose recent DNS blocks for a client and rank likely breakage culprits.
    Triage {
        /// Client IP address to investigate.
        #[arg(long)]
        client: String,
        /// Lookback window (e.g. `5m`, `15m`, `1h`).
        #[arg(long, default_value = "5m")]
        since: String,
        /// Maximum number of candidate domains to show.
        #[arg(long, default_value_t = 10)]
        limit: usize,
    },
    /// Run a native Model Context Protocol (MCP) server over stdio (newline-delimited JSON-RPC 2.0).
    Mcp {
        /// Expose mutating tools (`warren_temp_allow`, `warren_temp_block`, `warren_temp_remove`, `warren_rollback`).
        #[arg(long)]
        allow_writes: bool,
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
        /// Output format: `json` (default) or `markdown` (GitHub PR comment summary).
        #[arg(long, value_enum, default_value_t = DiffFormat::Json)]
        format: DiffFormat,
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
    /// Manage authoritative DNS zones (list, inspect, check, export, transfer, notify, DNSSEC).
    Zone {
        #[command(subcommand)]
        cmd: ZoneCmd,
    },
}

#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiffFormat {
    #[default]
    Json,
    Markdown,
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

#[derive(Subcommand, Debug)]
pub enum ZoneCmd {
    /// List configured authoritative zones on the running server.
    List,
    /// Show details and live records for one authoritative zone.
    Show { name: String },
    /// Validate a BIND master zone file offline.
    Check {
        /// Path to the BIND master zone file.
        file: PathBuf,
        /// Zone origin domain name (e.g. `example.com.`).
        #[arg(long)]
        origin: String,
        /// Default TTL in seconds when `$TTL` is omitted in the zone file.
        #[arg(long, default_value_t = 3600)]
        default_ttl: u32,
    },
    /// Export an authoritative zone in BIND master format.
    Export { name: String },
    /// Trigger an immediate AXFR/IXFR transfer for a secondary zone.
    Transfer { name: String },
    /// Send RFC 1996 DNS NOTIFY messages to all `also_notify` targets of a zone.
    Notify { name: String },
    /// Inspect and manage online DNSSEC signing for a primary zone.
    Dnssec {
        #[command(subcommand)]
        cmd: ZoneDnssecCmd,
    },
}

#[derive(Subcommand, Debug)]
pub enum ZoneDnssecCmd {
    /// Show registrar DS records and key status for a DNSSEC zone.
    Ds { name: String },
    /// Force an immediate DNSSEC re-sign of a primary zone.
    Sign { name: String },
    /// Advance a DNSSEC key rollover (`zsk` or `ksk`) and re-sign the zone.
    Rollover {
        name: String,
        /// Key role to roll over (`zsk` or `ksk`).
        #[arg(long, value_parser = ["zsk", "ksk"], ignore_case = true)]
        kind: String,
    },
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
pub(crate) fn with_suggestion(mut v: Value) -> Value {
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

const MAX_DIFF_MARKDOWN_ROWS: usize = 50;

fn md_escape(s: &str) -> String {
    s.replace('|', "\\|").replace(['\r', '\n'], " ")
}

fn is_blocked_answer(ans: &Value) -> bool {
    matches!(
        ans.get("decided_by").and_then(Value::as_str),
        Some("blocking")
    )
}

fn format_diff_side(ans: &Value) -> String {
    let stage = ans.get("decided_by").and_then(Value::as_str).unwrap_or("-");
    let rcode = ans.get("rcode").and_then(Value::as_str).unwrap_or("-");
    let answers: Vec<&str> = ans
        .get("answers")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if answers.is_empty() {
        format!("`{stage}` (`{rcode}`)")
    } else {
        format!("`{stage}` (`{rcode}`: {})", md_escape(&answers.join(", ")))
    }
}

/// Render a `warren diff` JSON report as a GitHub PR-comment Markdown summary.
pub fn format_diff_markdown(v: &Value) -> String {
    let checked = v.get("checked").and_then(Value::as_u64).unwrap_or(0) as usize;
    let diffs = v
        .get("differences")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let changed = v
        .get("changed")
        .and_then(Value::as_u64)
        .map(|n| n as usize)
        .unwrap_or(diffs.len());
    let unchanged = checked.saturating_sub(changed);

    let mut newly_blocked = 0usize;
    let mut newly_allowed = 0usize;
    let mut changed_answers = 0usize;
    for d in &diffs {
        let was_blocked = is_blocked_answer(&d["current"]);
        let now_blocked = is_blocked_answer(&d["candidate"]);
        match (was_blocked, now_blocked) {
            (false, true) => newly_blocked += 1,
            (true, false) => newly_allowed += 1,
            _ => changed_answers += 1,
        }
    }

    let mut out = format!(
        "## Warren DNS Diff Summary\n\n\
         | Metric | Count |\n\
         | --- | ---: |\n\
         | Checked | {checked} |\n\
         | Unchanged | {unchanged} |\n\
         | Newly blocked | {newly_blocked} |\n\
         | Newly allowed | {newly_allowed} |\n\
         | Changed answers | {changed_answers} |\n"
    );

    if diffs.is_empty() {
        out.push_str("\nNo answer differences detected.");
        return out;
    }

    out.push_str(&format!(
        "\n### Changed Domains ({changed})\n\n\
         | Domain | Type | Queries | Before | After |\n\
         | --- | --- | ---: | --- | --- |\n"
    ));
    for d in diffs.iter().take(MAX_DIFF_MARKDOWN_ROWS) {
        let name = md_escape(d.get("name").and_then(Value::as_str).unwrap_or("-"));
        let qtype = md_escape(d.get("qtype").and_then(Value::as_str).unwrap_or("-"));
        let count = d.get("count").and_then(Value::as_u64).unwrap_or(0);
        let before = format_diff_side(&d["current"]);
        let after = format_diff_side(&d["candidate"]);
        out.push_str(&format!(
            "| `{name}` | {qtype} | {count} | {before} | {after} |\n"
        ));
    }
    if diffs.len() > MAX_DIFF_MARKDOWN_ROWS {
        let rem = diffs.len() - MAX_DIFF_MARKDOWN_ROWS;
        out.push_str(&format!("\n_...and {rem} more changed domain(s)._"));
    }
    out.trim_end().to_string()
}

fn history_diff_markdown(v: &Value) -> String {
    let rev = |e: &Value| format!("rev {} (`{}`)", e["rev"], e["id"].as_str().unwrap_or("?"));
    let changes = v["changes"].as_array().cloned().unwrap_or_default();
    let mut out = format!(
        "## Warren Config History Diff\n\n{} -> {}: **{} change(s)**\n",
        rev(&v["from"]),
        rev(&v["to"]),
        changes.len()
    );
    if !changes.is_empty() {
        out.push_str("\n| Path | Old | New |\n| --- | --- | --- |\n");
        for c in &changes {
            let fmt = |x: &Value| {
                if x.is_null() {
                    "-".to_string()
                } else {
                    md_escape(&x.to_string())
                }
            };
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` |\n",
                md_escape(c["path"].as_str().unwrap_or("")),
                fmt(&c["old"]),
                fmt(&c["new"]),
            ));
        }
    }
    out.trim_end().to_string()
}

/// Format a `triage` control-RPC result as a ranked human-readable table with fix suggestions.
pub fn human_triage(v: &Value) -> String {
    let client = v.get("client").and_then(Value::as_str).unwrap_or("-");
    let since_secs = v.get("since_secs").and_then(Value::as_u64).unwrap_or(0);
    let candidates = v
        .get("candidates")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut out = format!(
        "triage for {client} (last {since_secs}s): {} candidate(s)\n",
        candidates.len()
    );
    if candidates.is_empty() {
        out.push_str("  (no blocked queries found in window)");
        return out;
    }
    out.push_str(&format!(
        "{:<3} {:>6} {:>6}  {:<36} {:<12} {}\n",
        "#", "SCORE", "COUNT", "DOMAIN", "GROUP", "RULE"
    ));
    let mut suggestions = Vec::new();
    for (idx, c) in candidates.iter().enumerate() {
        let domain = c.get("domain").and_then(Value::as_str).unwrap_or("-");
        let count = c.get("count").and_then(Value::as_u64).unwrap_or(0);
        let score = c.get("score").and_then(Value::as_f64).unwrap_or(0.0);
        let group = c.get("group").and_then(Value::as_str).unwrap_or("-");
        let rule = c.get("rule").and_then(Value::as_str).unwrap_or("-");
        out.push_str(&format!(
            "{:<3} {:>6.1} {:>6}  {:<36} {:<12} {}\n",
            idx + 1,
            score,
            count,
            domain,
            group,
            rule,
        ));
        if let Some(chain) = c.get("cname_chain").and_then(Value::as_array) {
            let hops: Vec<&str> = chain.iter().filter_map(Value::as_str).collect();
            if !hops.is_empty() {
                out.push_str(&format!("                  cname: {}\n", hops.join(" -> ")));
            }
        }
        if let Some(s) = c
            .get("suggestion")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            suggestions.push(s.to_string());
        }
    }
    if !suggestions.is_empty() {
        out.push_str("\nSuggested fixes:\n");
        for s in suggestions {
            out.push_str(&format!("  {s}\n"));
        }
    }
    out.trim_end().to_string()
}

fn write_imported_config(
    imp: &crate::import::Import,
    source_cmd: &str,
    output: Option<&Path>,
    json_out: bool,
) -> Result<()> {
    let text = imp.to_jsonc_with_source(source_cmd)?;
    Config::from_jsonc(&text, "generated").context("generated config does not validate")?;
    match output {
        Some(o) => {
            std::fs::write(o, &text).with_context(|| format!("writing {}", o.display()))?;
            let v = json!({"output": o, "todos": imp.todos});
            print(json_out, &v, |_| {
                format!("wrote {} ({} TODOs)", o.display(), imp.todos.len())
            });
        }
        None => print!("{text}"),
    }
    Ok(())
}

async fn run(cli: Cli) -> Result<ExitCode> {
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
        Cmd::Ping => {
            let v = control::call(&socket_path(&cli), "ping", Value::Null).await?;
            print(cli.json, &json!({"ok": true, "reply": v}), |_| {
                v.as_str().unwrap_or("pong").to_string()
            });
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
            write_imported_config(
                &imp,
                "warren import-technitium",
                output.as_deref(),
                cli.json,
            )?;
        }
        Cmd::ImportPihole { dir, output } => {
            let imp = crate::import::import_pihole(dir)?;
            write_imported_config(&imp, "warren import-pihole", output.as_deref(), cli.json)?;
        }
        Cmd::ImportAdguard { path, output } => {
            let imp = crate::import::import_adguard_yaml(path)?;
            write_imported_config(&imp, "warren import-adguard", output.as_deref(), cli.json)?;
        }
        Cmd::Test { spec } => {
            let ok = crate::contract_test::run_cli(&cli.config, spec, cli.json).await?;
            if !ok {
                return Ok(ExitCode::FAILURE);
            }
        }
        Cmd::Triage {
            client,
            since,
            limit,
        } => {
            let v = control::call(
                &socket_path(&cli),
                "triage",
                json!({"client": client, "since": since, "limit": limit}),
            )
            .await?;
            print(cli.json, &v, human_triage);
        }
        Cmd::Mcp { allow_writes } => {
            crate::mcp::run_stdio(socket_path(&cli), cli.config.clone(), *allow_writes).await?;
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
            candidate,
            rev2,
            format,
            ..
        } if rev2.is_some() || !Path::new(candidate).exists() => {
            let v = history_call(
                &cli,
                "diff",
                json!({"from": candidate, "to": rev2.as_deref().unwrap_or("HEAD")}),
            )
            .await?;
            match format {
                DiffFormat::Markdown if !cli.json => println!("{}", history_diff_markdown(&v)),
                _ => print(cli.json, &v, history_diff_text),
            }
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
        Cmd::Diff {
            candidate,
            top,
            format,
            ..
        } => {
            let candidate = Path::new(candidate);
            let cand = Config::load(candidate).context("candidate config invalid")?;
            let text = serde_json::to_string(&cand)?;
            let v = control::call(
                &socket_path(&cli),
                "diff",
                json!({"config": text, "limit": top}),
            )
            .await?;
            match format {
                DiffFormat::Markdown if !cli.json => println!("{}", format_diff_markdown(&v)),
                _ => print(true, &v, |_| String::new()),
            }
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
            if let Some(s) = sha256 {
                validate_sha256(s)?;
            }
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
        Cmd::Zone { cmd } => zone_cmd(&cli, cmd).await?,
    }
    Ok(ExitCode::SUCCESS)
}

async fn zone_cmd(cli: &Cli, cmd: &ZoneCmd) -> Result<()> {
    match cmd {
        ZoneCmd::List => {
            let v = control::call(&socket_path(cli), "zones.list", Value::Null).await?;
            print(cli.json, &v, human_zones_list);
        }
        ZoneCmd::Show { name } => {
            let v = control::call(&socket_path(cli), "zones.show", json!({"name": name})).await?;
            print(cli.json, &v, human_zone_show);
        }
        ZoneCmd::Check {
            file,
            origin,
            default_ttl,
        } => {
            let apex = crate::zones::parse_fqdn(origin)
                .with_context(|| format!("invalid origin {origin:?}"))?;
            let records = crate::zones::bind::parse_bind_zone_file(file, &apex, *default_ttl)?;
            let dummy_cfg = config::ZoneConfig {
                name: apex.to_string(),
                kind: config::ZoneKind::Primary,
                enabled: true,
                default_ttl: *default_ttl,
                file: None,
                soa: None,
                records: Vec::new(),
                primaries: Vec::new(),
                primary_tsig: None,
                allow_transfer: Vec::new(),
                also_notify: Vec::new(),
                allow_update: Vec::new(),
                dnssec: config::ZoneDnssecConfig::default(),
                views: Vec::new(),
                clients: Vec::new(),
            };
            let zone = crate::zones::ZoneData::from_records(
                apex.clone(),
                config::ZoneKind::Primary,
                dummy_cfg,
                Vec::new(),
                records,
                None,
            )?;
            let count = zone.record_count();
            let serial = zone.serial;
            let v = json!({
                "ok": true,
                "origin": apex.to_string(),
                "file": file,
                "records": count,
                "serial": serial,
            });
            print(cli.json, &v, |_| {
                format!("ok: {} ({count} records, serial {serial})", apex)
            });
        }
        ZoneCmd::Export { name } => {
            let v = control::call(&socket_path(cli), "zones.export", json!({"name": name})).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
            } else {
                print!("{}", v["bind"].as_str().unwrap_or(""));
            }
        }
        ZoneCmd::Transfer { name } => {
            let v =
                control::call(&socket_path(cli), "zones.transfer", json!({"name": name})).await?;
            print(cli.json, &v, |v| {
                format!(
                    "transferred {name} (serial {})",
                    v["serial"].as_u64().unwrap_or(0)
                )
            });
        }
        ZoneCmd::Notify { name } => {
            let v = control::call(&socket_path(cli), "zones.notify", json!({"name": name})).await?;
            print(cli.json, &v, |v| {
                let sent = v["sent"].as_array().cloned().unwrap_or_default();
                if sent.is_empty() {
                    return format!("no also_notify targets configured for {name}");
                }
                sent.iter()
                    .map(|t| {
                        let addr = t["addr"].as_str().unwrap_or("-");
                        if t["ok"].as_bool().unwrap_or(false) {
                            format!("{addr}: ok")
                        } else {
                            format!(
                                "{addr}: error: {}",
                                t["error"].as_str().unwrap_or("unknown")
                            )
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        ZoneCmd::Dnssec { cmd } => match cmd {
            ZoneDnssecCmd::Ds { name } => {
                let v = control::call(
                    &socket_path(cli),
                    "zones.dnssec.status",
                    json!({"name": name}),
                )
                .await?;
                print(cli.json, &v, |v| human_zone_dnssec_ds(name, v));
            }
            ZoneDnssecCmd::Sign { name } => {
                let v = control::call(
                    &socket_path(cli),
                    "zones.dnssec.sign",
                    json!({"name": name}),
                )
                .await?;
                print(cli.json, &v, |v| {
                    human_zone_dnssec_summary("signed", name, v)
                });
            }
            ZoneDnssecCmd::Rollover { name, kind } => {
                let k = kind.to_ascii_lowercase();
                let v = control::call(
                    &socket_path(cli),
                    "zones.dnssec.rollover",
                    json!({"name": name, "kind": k}),
                )
                .await?;
                print(cli.json, &v, |v| {
                    human_zone_dnssec_summary(&format!("rolled over {k} for"), name, v)
                });
            }
        },
    }
    Ok(())
}

fn human_zones_list(v: &Value) -> String {
    let rows = v.as_array().cloned().unwrap_or_default();
    if rows.is_empty() {
        return "no zones configured".into();
    }
    let mut out = format!(
        "{:<30} {:<10} {:<8} {:>12} {:>8} {:<8} {}\n",
        "ZONE", "KIND", "ENABLED", "SERIAL", "RECORDS", "DNSSEC", "STATUS"
    );
    for z in rows {
        let dnssec = if z["dnssec_signed"].as_bool().unwrap_or(false) {
            "signed"
        } else if z["dnssec_enabled"].as_bool().unwrap_or(false) {
            "enabled"
        } else {
            "off"
        };
        let status = z["last_error"]
            .as_str()
            .map(|e| format!("error: {e}"))
            .unwrap_or_else(|| "ok".into());
        out.push_str(&format!(
            "{:<30} {:<10} {:<8} {:>12} {:>8} {:<8} {}\n",
            z["name"].as_str().unwrap_or("-"),
            z["kind"].as_str().unwrap_or("-"),
            if z["enabled"].as_bool().unwrap_or(false) {
                "yes"
            } else {
                "no"
            },
            z["serial"].as_u64().unwrap_or(0),
            z["record_count"].as_u64().unwrap_or(0),
            dnssec,
            status,
        ));
    }
    out.trim_end().to_string()
}

fn human_zone_show(v: &Value) -> String {
    let cfg = &v["config"];
    let mut out = format!(
        "zone: {} ({})  enabled={}  serial={}  records={}\n",
        cfg["name"].as_str().unwrap_or("-"),
        cfg["kind"].as_str().unwrap_or("-"),
        cfg["enabled"].as_bool().unwrap_or(false),
        v["serial"].as_u64().unwrap_or(0),
        v["record_count"].as_u64().unwrap_or(0),
    );
    if let Some(d) = v.get("dnssec").filter(|x| !x.is_null()) {
        out.push_str(&format!(
            "dnssec: enabled={} algorithm={} nsec3={} keys={} ds={}\n",
            d["enabled"].as_bool().unwrap_or(false),
            d["algorithm"].as_str().unwrap_or("-"),
            d["nsec3"].as_bool().unwrap_or(false),
            d["keys"].as_array().map_or(0, Vec::len),
            d["ds_records"].as_array().map_or(0, Vec::len),
        ));
    }
    if let Some(recs) = v["live_records"].as_array()
        && !recs.is_empty()
    {
        out.push('\n');
        for r in recs {
            out.push_str(&format!(
                "{:<32} {:>6} IN {:<8} {}\n",
                r["name"].as_str().unwrap_or("-"),
                r["ttl"].as_u64().unwrap_or(0),
                r["rtype"].as_str().unwrap_or("-"),
                r["value"].as_str().unwrap_or(""),
            ));
        }
    }
    out.trim_end().to_string()
}

fn human_zone_dnssec_ds(name: &str, v: &Value) -> String {
    let ds = v["ds_records"].as_array().cloned().unwrap_or_default();
    if ds.is_empty() {
        return format!("no DS records for {name} (DNSSEC enabled={})", v["enabled"]);
    }
    ds.iter()
        .filter_map(|r| r["bind_record"].as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

fn human_zone_dnssec_summary(verb: &str, name: &str, v: &Value) -> String {
    let mut out = format!(
        "{verb} {name}: algorithm={} keys={} ds={} expires={}",
        v["algorithm"].as_str().unwrap_or("-"),
        v["keys"].as_array().map_or(0, Vec::len),
        v["ds_records"].as_array().map_or(0, Vec::len),
        v["sig_expiration"]
            .as_u64()
            .map_or("-".to_string(), |e| e.to_string()),
    );
    for k in v["keys"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "\n  key_tag={} role={} state={}",
            k["key_tag"].as_u64().unwrap_or(0),
            k["role"].as_str().unwrap_or("-"),
            k["state"].as_str().unwrap_or("-"),
        ));
    }
    out
}

pub async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,hickory_resolver::recursor::handle=error".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let json_out = cli.json;
    match run(cli).await {
        Ok(code) => code,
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

fn validate_sha256(s: &str) -> Result<()> {
    anyhow::ensure!(
        s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "--sha256 must be 64 ASCII hex characters"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_validation_requires_64_ascii_hex_chars() {
        assert!(validate_sha256(&"a".repeat(64)).is_ok());
        assert!(validate_sha256(&"0123456789abcdefABCDEF0123456789".repeat(2)).is_ok());
        assert!(validate_sha256("short").is_err());
        assert!(validate_sha256(&"g".repeat(64)).is_err());
        assert!(validate_sha256(&"a".repeat(63)).is_err());
        assert!(validate_sha256(&"a".repeat(65)).is_err());
    }

    #[test]
    fn ping_subcommand_parses() {
        let cli = Cli::try_parse_from(["warren", "ping"]).unwrap();
        assert!(matches!(cli.cmd, Cmd::Ping));
    }

    #[test]
    fn wave5_subcommands_parse() {
        let cli = Cli::try_parse_from(["warren", "test", "contracts.jsonc", "--json"]).unwrap();
        assert!(cli.json);
        assert!(matches!(cli.cmd, Cmd::Test { ref spec } if spec == Path::new("contracts.jsonc")));

        let cli = Cli::try_parse_from([
            "warren",
            "diff",
            "candidate.jsonc",
            "--format",
            "markdown",
            "--top",
            "250",
        ])
        .unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::Diff {
                ref candidate,
                rev2: None,
                top: 250,
                format: DiffFormat::Markdown,
            } if candidate == "candidate.jsonc"
        ));

        let cli = Cli::try_parse_from(["warren", "diff", "candidate.jsonc"]).unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::Diff {
                format: DiffFormat::Json,
                ..
            }
        ));

        let cli = Cli::try_parse_from([
            "warren",
            "triage",
            "--client",
            "192.168.0.5",
            "--since",
            "15m",
            "--limit",
            "5",
            "--json",
        ])
        .unwrap();
        assert!(cli.json);
        assert!(matches!(
            cli.cmd,
            Cmd::Triage {
                ref client,
                ref since,
                limit: 5,
            } if client == "192.168.0.5" && since == "15m"
        ));

        let cli = Cli::try_parse_from(["warren", "triage", "--client", "10.0.0.2"]).unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::Triage {
                ref since,
                limit: 10,
                ..
            } if since == "5m"
        ));

        let cli = Cli::try_parse_from(["warren", "mcp"]).unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::Mcp {
                allow_writes: false
            }
        ));

        let cli = Cli::try_parse_from(["warren", "mcp", "--allow-writes"]).unwrap();
        assert!(matches!(cli.cmd, Cmd::Mcp { allow_writes: true }));

        let cli =
            Cli::try_parse_from(["warren", "import-pihole", "/tmp/pihole", "-o", "out.jsonc"])
                .unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::ImportPihole { ref dir, ref output }
                if dir == Path::new("/tmp/pihole") && output.as_deref() == Some(Path::new("out.jsonc"))
        ));

        let cli = Cli::try_parse_from([
            "warren",
            "import-adguard",
            "/tmp/AdGuardHome.yaml",
            "-o",
            "ag.jsonc",
        ])
        .unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::ImportAdguard { ref path, ref output }
                if path == Path::new("/tmp/AdGuardHome.yaml") && output.as_deref() == Some(Path::new("ag.jsonc"))
        ));

        let cli = Cli::try_parse_from(["warren", "import-adguard-upstreams", "/tmp/upstreams.txt"])
            .unwrap();
        assert!(matches!(cli.cmd, Cmd::ImportAdguardUpstreams { .. }));
    }

    #[test]
    fn diff_markdown_summarizes_counts_and_caps_table() {
        let report = json!({
            "checked": 100,
            "changed": 3,
            "differences": [
                {
                    "name": "ads.example",
                    "qtype": "A",
                    "client": "192.168.0.5",
                    "count": 42,
                    "current": { "rcode": "No Error", "answers": ["A 93.184.216.34"], "decided_by": "upstream" },
                    "candidate": { "rcode": "Non-Existent Domain", "answers": [], "decided_by": "blocking" }
                },
                {
                    "name": "good.example",
                    "qtype": "A",
                    "client": "192.168.0.5",
                    "count": 20,
                    "current": { "rcode": "Non-Existent Domain", "answers": [], "decided_by": "blocking" },
                    "candidate": { "rcode": "No Error", "answers": ["A 1.2.3.4"], "decided_by": "upstream" }
                },
                {
                    "name": "app.lan",
                    "qtype": "A",
                    "client": "192.168.0.5",
                    "count": 10,
                    "current": { "rcode": "No Error", "answers": ["A 192.168.0.10"], "decided_by": "rewrite" },
                    "candidate": { "rcode": "No Error", "answers": ["A 192.168.0.20"], "decided_by": "rewrite" }
                }
            ]
        });
        let md = format_diff_markdown(&report);
        assert!(md.contains("## Warren DNS Diff Summary"), "{md}");
        assert!(md.contains("| Checked | 100 |"), "{md}");
        assert!(md.contains("| Unchanged | 97 |"), "{md}");
        assert!(md.contains("| Newly blocked | 1 |"), "{md}");
        assert!(md.contains("| Newly allowed | 1 |"), "{md}");
        assert!(md.contains("| Changed answers | 1 |"), "{md}");
        assert!(md.contains("| `ads.example` | A | 42 |"), "{md}");
        assert!(
            md.contains("`upstream` (`No Error`: A 93.184.216.34)"),
            "{md}"
        );
        assert!(md.contains("`blocking` (`Non-Existent Domain`)"), "{md}");

        // Empty diff report.
        let empty = json!({ "checked": 50, "changed": 0, "differences": [] });
        let md_empty = format_diff_markdown(&empty);
        assert!(
            md_empty.contains("No answer differences detected."),
            "{md_empty}"
        );

        // Large diff report is capped cleanly.
        let many: Vec<Value> = (0..55)
            .map(|i| {
                json!({
                    "name": format!("d{i}.example"),
                    "qtype": "A",
                    "client": "127.0.0.1",
                    "count": 1,
                    "current": { "rcode": "No Error", "answers": ["A 1.1.1.1"], "decided_by": "upstream" },
                    "candidate": { "rcode": "Non-Existent Domain", "answers": [], "decided_by": "blocking" }
                })
            })
            .collect();
        let md_many = format_diff_markdown(&json!({
            "checked": 55,
            "changed": 55,
            "differences": many,
        }));
        assert!(
            md_many.contains("_...and 5 more changed domain(s)._"),
            "{md_many}"
        );
    }

    #[test]
    fn human_triage_formats_candidates_and_suggestions() {
        let empty = json!({ "client": "192.168.0.5", "since_secs": 300, "candidates": [] });
        let empty_out = human_triage(&empty);
        assert!(empty_out.contains("no blocked queries"), "{empty_out}");

        let populated = json!({
            "client": "192.168.0.5",
            "since_secs": 300,
            "candidates": [
                {
                    "domain": "api.app.example",
                    "count": 12,
                    "last_seen": 1700000000,
                    "rule": "list:oisd",
                    "group": "lan",
                    "cname_chain": ["edge.cdn.example", "track.ads.example"],
                    "score": 87.5,
                    "suggestion": "warren allow api.app.example --for 1h --group lan"
                }
            ]
        });
        let out = human_triage(&populated);
        assert!(
            out.contains("triage for 192.168.0.5 (last 300s): 1 candidate(s)"),
            "{out}"
        );
        assert!(out.contains("api.app.example"), "{out}");
        assert!(out.contains("87.5"), "{out}");
        assert!(
            out.contains("cname: edge.cdn.example -> track.ads.example"),
            "{out}"
        );
        assert!(
            out.contains("warren allow api.app.example --for 1h --group lan"),
            "{out}"
        );
    }

    #[test]
    fn zone_subcommands_parse() {
        let cli = Cli::try_parse_from(["warren", "zone", "list", "--json"]).unwrap();
        assert!(cli.json);
        assert!(matches!(cli.cmd, Cmd::Zone { cmd: ZoneCmd::List }));

        let cli = Cli::try_parse_from(["warren", "zone", "show", "example.com", "--json"]).unwrap();
        assert!(cli.json);
        assert!(
            matches!(cli.cmd, Cmd::Zone { cmd: ZoneCmd::Show { ref name } } if name == "example.com")
        );

        let cli = Cli::try_parse_from([
            "warren",
            "zone",
            "check",
            "/tmp/example.zone",
            "--origin",
            "example.com.",
        ])
        .unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::Zone {
                cmd: ZoneCmd::Check {
                    ref file,
                    ref origin,
                    default_ttl: 3600,
                }
            } if file == Path::new("/tmp/example.zone") && origin == "example.com."
        ));

        let cli = Cli::try_parse_from(["warren", "zone", "export", "example.com"]).unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::Zone {
                cmd: ZoneCmd::Export { .. }
            }
        ));

        let cli = Cli::try_parse_from(["warren", "zone", "transfer", "example.com"]).unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::Zone {
                cmd: ZoneCmd::Transfer { .. }
            }
        ));

        let cli = Cli::try_parse_from(["warren", "zone", "notify", "example.com"]).unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::Zone {
                cmd: ZoneCmd::Notify { .. }
            }
        ));

        let cli = Cli::try_parse_from(["warren", "zone", "dnssec", "ds", "example.com", "--json"])
            .unwrap();
        assert!(cli.json);
        assert!(matches!(
            cli.cmd,
            Cmd::Zone {
                cmd: ZoneCmd::Dnssec {
                    cmd: ZoneDnssecCmd::Ds { ref name }
                }
            } if name == "example.com"
        ));

        let cli = Cli::try_parse_from(["warren", "zone", "dnssec", "sign", "example.com"]).unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::Zone {
                cmd: ZoneCmd::Dnssec {
                    cmd: ZoneDnssecCmd::Sign { .. }
                }
            }
        ));

        let cli = Cli::try_parse_from([
            "warren",
            "zone",
            "dnssec",
            "rollover",
            "example.com",
            "--kind",
            "ksk",
        ])
        .unwrap();
        assert!(matches!(
            cli.cmd,
            Cmd::Zone {
                cmd: ZoneCmd::Dnssec {
                    cmd: ZoneDnssecCmd::Rollover { ref name, ref kind }
                }
            } if name == "example.com" && kind == "ksk"
        ));
    }
}
