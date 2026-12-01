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
#[command(name = "splitdns", version, about = "Split-horizon DNS server")]
pub struct Cli {
    /// Config file or directory of *.toml files.
    #[arg(short, long, global = true, env = "SPLITDNS_CONFIG", default_value = "/etc/splitdns")]
    pub config: PathBuf,
    /// Control socket (defaults to `server.control_socket` from config).
    #[arg(long, global = true, env = "SPLITDNS_SOCKET")]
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
    /// Validate the config and exit.
    Validate,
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
    /// Ask the running server to reload its config.
    Reload,
    /// Show server statistics.
    Stats,
    /// Print the config JSON Schema.
    Schema,
    /// Report a keepalived VRRP transition (call from keepalived `notify`).
    /// Sends an ntfy alert directly and records the state on the running server.
    NotifyState {
        #[arg(value_parser = ["MASTER", "BACKUP", "FAULT", "STOP"], ignore_case = true)]
        state: String,
    },
}

fn socket_path(cli: &Cli) -> PathBuf {
    if let Some(s) = &cli.socket {
        return s.clone();
    }
    Config::load(&cli.config).map(|c| c.server.control_socket).unwrap_or_else(|_| config::ServerConfig::default().control_socket)
}

fn print(json_out: bool, v: &Value, human: impl FnOnce(&Value) -> String) {
    if json_out {
        println!("{}", serde_json::to_string_pretty(v).unwrap());
    } else {
        println!("{}", human(v));
    }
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
    for step in v.get("steps").and_then(|x| x.as_array()).into_iter().flatten() {
        let f = |k: &str| step.get(k).and_then(|x| x.as_str()).unwrap_or("");
        out += &format!("  {:<11} {:<13} {} {}\n", f("stage"), f("decision"), f("rule"), f("detail"));
    }
    out += &format!("decided by: {}  rcode: {}\n", s("decided_by"), s("rcode"));
    for a in v.get("answers").and_then(|x| x.as_array()).into_iter().flatten() {
        out += &format!("  {}\n", a.as_str().unwrap_or(""));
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
            _ = hup.recv() => if let Err(e) = server.reload() { tracing::error!("reload failed: {e:#}") },
        }
    }
    tracing::info!("shutting down");
    server.shutdown().await;
    Ok(())
}

async fn run(cli: Cli) -> Result<()> {
    match &cli.cmd {
        Cmd::Serve => serve(&cli).await?,
        Cmd::Validate => {
            let cfg = Config::load(&cli.config)?;
            let v = json!({
                "valid": true,
                "rewrites": cfg.rewrites.len(),
                "forwarders": cfg.forwarders.len(),
                "groups": cfg.blocking.groups.len(),
                "lists": cfg.blocking.lists.len(),
            });
            print(cli.json, &v, |_| format!("{}: ok", cli.config.display()));
        }
        Cmd::Schema => println!("{}", config::schema_json()),
        Cmd::Explain { name, client, qtype } => {
            let v = control::call(&socket_path(&cli), "explain", json!({"name": name, "client": client, "qtype": qtype})).await?;
            print(cli.json, &v, human_explain);
        }
        Cmd::Reload => {
            let v = control::call(&socket_path(&cli), "reload", Value::Null).await?;
            print(cli.json, &v, |_| "reloaded".into());
        }
        Cmd::NotifyState { state } => {
            let state = state.to_uppercase();
            let cfg = Config::load(&cli.config).ok();
            let recorded = control::call(&socket_path(&cli), "vrrp.state", json!({"state": state})).await.is_ok();
            let mut alerted = false;
            if let Some(n) = cfg.as_ref().and_then(|c| c.alerts.ntfy.clone()) {
                let prio = if state == "MASTER" { crate::alerts::Priority::High } else { crate::alerts::Priority::Urgent };
                let msg = format!("keepalived: this node is now {state}{}", if recorded { "" } else { " (splitdns server not reachable)" });
                crate::alerts::Alerter::new(n).send(&format!("VRRP {state}"), &msg, prio, &["rotating_light"]).await?;
                alerted = true;
            }
            let v = json!({"state": state, "recorded": recorded, "alerted": alerted});
            print(cli.json, &v, |_| format!("{state}: recorded={recorded} alerted={alerted}"));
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
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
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

/// Used by `validate` callers in tests.
pub fn validate_path(p: &Path) -> Result<Config> {
    Config::load(p).context("validation failed")
}
