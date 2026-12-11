//! Native Model Context Protocol (MCP) stdio server (`warren mcp`).
//!
//! Speaks newline-delimited JSON-RPC 2.0 over stdin/stdout without external MCP
//! dependencies, exposing read-only warren inspection tools by default and
//! mutating tools only when started with `--allow-writes`.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::config::Config;
use crate::control;

const PROTOCOL_2024_11_05: &str = "2024-11-05";
const PROTOCOL_2025_03_26: &str = "2025-03-26";

const WRITE_TOOLS: &[&str] = &[
    "warren_temp_allow",
    "warren_temp_block",
    "warren_temp_remove",
    "warren_rollback",
];

/// Execution context for an MCP session.
#[derive(Debug, Clone)]
pub struct McpContext {
    pub socket: PathBuf,
    pub config_path: PathBuf,
    pub allow_writes: bool,
}

/// Run the MCP server on stdin/stdout until EOF.
pub async fn run_stdio(socket: PathBuf, config_path: PathBuf, allow_writes: bool) -> Result<()> {
    let ctx = McpContext {
        socket,
        config_path,
        allow_writes,
    };
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => handle_rpc(req, &ctx).await,
            Err(e) => Some(rpc_error(Value::Null, -32700, format!("parse error: {e}"))),
        };
        if let Some(reply) = resp {
            let mut out = serde_json::to_string(&reply)?;
            out.push('\n');
            stdout.write_all(out.as_bytes()).await?;
            stdout.flush().await?;
        }
    }
    Ok(())
}

/// Handle a single JSON-RPC 2.0 MCP message. Returns `None` for notifications.
pub async fn handle_rpc(req: Value, ctx: &McpContext) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = match req.get("method").and_then(Value::as_str) {
        Some(m) => m,
        None => {
            return id.map(|id| rpc_error(id, -32600, "invalid request: missing method"));
        }
    };
    let params = req.get("params").cloned().unwrap_or(Value::Null);

    // Notifications (no `id` or explicit `notifications/*`) never receive a response.
    if method == "notifications/initialized" || method.starts_with("notifications/") || id.is_none()
    {
        return None;
    }
    let id = id.expect("checked is_some");

    let reply = match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(PROTOCOL_2025_03_26);
            let version = match requested {
                PROTOCOL_2024_11_05 => PROTOCOL_2024_11_05,
                _ => PROTOCOL_2025_03_26,
            };
            rpc_ok(
                id,
                json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "warren",
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                }),
            )
        }
        "ping" => rpc_ok(id, json!({})),
        "tools/list" => rpc_ok(id, json!({ "tools": tool_definitions(ctx.allow_writes) })),
        "tools/call" => handle_tool_call(id, &params, ctx).await,
        _ => rpc_error(id, -32601, format!("method not found: {method}")),
    };
    Some(reply)
}

async fn handle_tool_call(id: Value, params: &Value, ctx: &McpContext) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return rpc_error(id, -32602, "missing tool name");
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !args.is_object() {
        return rpc_error(id, -32602, "tool arguments must be a JSON object");
    }

    if WRITE_TOOLS.contains(&name) && !ctx.allow_writes {
        return rpc_error(
            id,
            -32602,
            format!("write tool `{name}` is disabled (start `warren mcp` with `--allow-writes`)"),
        );
    }

    match dispatch_tool(name, &args, ctx).await {
        ToolOutcome::Ok(val) => {
            let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
            rpc_ok(
                id,
                json!({
                    "content": [{ "type": "text", "text": text }],
                    "isError": false,
                }),
            )
        }
        ToolOutcome::ToolError(msg) => rpc_ok(
            id,
            json!({
                "content": [{ "type": "text", "text": msg }],
                "isError": true,
            }),
        ),
        ToolOutcome::InvalidParams(msg) => rpc_error(id, -32602, msg),
    }
}

enum ToolOutcome {
    Ok(Value),
    ToolError(String),
    InvalidParams(String),
}

impl From<Result<Value>> for ToolOutcome {
    fn from(r: Result<Value>) -> Self {
        match r {
            Ok(v) => Self::Ok(v),
            Err(e) => Self::ToolError(format!("{e:#}")),
        }
    }
}

fn req_str<'a>(args: &'a Value, key: &str) -> std::result::Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing required string argument `{key}`"))
}

fn opt_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str)
}

fn opt_u64(args: &Value, key: &str) -> Option<u64> {
    args.get(key).and_then(Value::as_u64)
}

async fn dispatch_tool(name: &str, args: &Value, ctx: &McpContext) -> ToolOutcome {
    match name {
        "warren_explain" => {
            let qname = match req_str(args, "name") {
                Ok(s) => s,
                Err(e) => return ToolOutcome::InvalidParams(e),
            };
            let client = opt_str(args, "client").unwrap_or("127.0.0.1");
            let qtype = opt_str(args, "qtype").unwrap_or("A");
            control::call(
                &ctx.socket,
                "explain",
                json!({ "name": qname, "client": client, "qtype": qtype }),
            )
            .await
            .into()
        }
        "warren_why" => {
            let qname = match req_str(args, "name") {
                Ok(s) => s,
                Err(e) => return ToolOutcome::InvalidParams(e),
            };
            let client = opt_str(args, "client").unwrap_or("127.0.0.1");
            let qtype = opt_str(args, "qtype").unwrap_or("A");
            control::call(
                &ctx.socket,
                "explain",
                json!({ "name": qname, "client": client, "qtype": qtype }),
            )
            .await
            .map(crate::control::with_suggestion)
            .into()
        }
        "warren_stats" => control::call(&ctx.socket, "stats", Value::Null)
            .await
            .into(),
        "warren_blocklist_stats" => control::call(&ctx.socket, "blocklist.stats", Value::Null)
            .await
            .into(),
        "warren_top" => {
            let limit = opt_u64(args, "limit").unwrap_or(100);
            control::call(&ctx.socket, "top", json!({ "limit": limit }))
                .await
                .into()
        }
        "warren_triage" => {
            let client = match req_str(args, "client") {
                Ok(s) => s,
                Err(e) => return ToolOutcome::InvalidParams(e),
            };
            let since = opt_str(args, "since").unwrap_or("5m");
            let limit = opt_u64(args, "limit").unwrap_or(10);
            control::call(
                &ctx.socket,
                "triage",
                json!({ "client": client, "since": since, "limit": limit }),
            )
            .await
            .into()
        }
        "warren_snapshots" => control::call(&ctx.socket, "snapshots.list", Value::Null)
            .await
            .into(),
        "warren_validate" => {
            let target = opt_str(args, "path")
                .map(PathBuf::from)
                .unwrap_or_else(|| ctx.config_path.clone());
            validate_config(&target).into()
        }
        "warren_diff" => {
            let cand_path = match req_str(args, "candidate_path") {
                Ok(s) => s,
                Err(e) => return ToolOutcome::InvalidParams(e),
            };
            let top = opt_u64(args, "top").unwrap_or(1000);
            let res: Result<Value> = async {
                let cand =
                    Config::load(Path::new(cand_path)).context("candidate config invalid")?;
                let text = serde_json::to_string(&cand)?;
                control::call(&ctx.socket, "diff", json!({ "config": text, "limit": top })).await
            }
            .await;
            res.into()
        }
        "warren_temp_allow" | "warren_temp_block" => {
            let domain = match req_str(args, "domain") {
                Ok(s) => s,
                Err(e) => return ToolOutcome::InvalidParams(e),
            };
            let action = if name == "warren_temp_allow" {
                "allow"
            } else {
                "block"
            };
            let ttl_secs = opt_u64(args, "ttl_secs").unwrap_or(3600);
            let group = opt_str(args, "group");
            let reason = opt_str(args, "reason").unwrap_or("mcp");
            control::call(
                &ctx.socket,
                "temp.add",
                json!({
                    "domain": domain,
                    "action": action,
                    "ttl_secs": ttl_secs,
                    "group": group,
                    "reason": reason,
                }),
            )
            .await
            .into()
        }
        "warren_temp_remove" => {
            let Some(rule_id) = opt_u64(args, "id") else {
                return ToolOutcome::InvalidParams("missing required integer argument `id`".into());
            };
            control::call(&ctx.socket, "temp.remove", json!({ "id": rule_id }))
                .await
                .into()
        }
        "warren_rollback" => {
            // Only an omitted id requests the previous snapshot. Never coerce
            // an invalid argument (including explicit null) to that default.
            let valid = match args.get("id") {
                None => args.as_object().is_some_and(|a| a.is_empty()),
                Some(Value::String(id)) => {
                    !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                }
                _ => false,
            };
            if !valid {
                return ToolOutcome::InvalidParams(
                    "expected a non-empty snapshot `id` or no arguments".into(),
                );
            }
            control::call(&ctx.socket, "snapshots.rollback", args.clone())
                .await
                .into()
        }
        _ => ToolOutcome::InvalidParams(format!("unknown tool `{name}`")),
    }
}

fn validate_config(path: &Path) -> Result<Value> {
    let cfg = Config::load(path).with_context(|| format!("validating {}", path.display()))?;
    Ok(json!({
        "valid": true,
        "path": path.display().to_string(),
        "rewrites": cfg.rewrites.len(),
        "forwarders": cfg.forwarders.len(),
        "groups": cfg.blocking.groups.len(),
        "lists": cfg.blocking.lists.len(),
        "warnings": cfg.warnings,
    }))
}

fn tool_definitions(allow_writes: bool) -> Vec<Value> {
    let mut tools = vec![
        json!({
            "name": "warren_explain",
            "description": "Trace how warren resolves a domain name for a client IP stage-by-stage.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Domain name to resolve." },
                    "client": { "type": "string", "description": "Client IP address (default: 127.0.0.1)." },
                    "qtype": { "type": "string", "description": "DNS query type (default: A)." }
                },
                "required": ["name"]
            }
        }),
        json!({
            "name": "warren_why",
            "description": "Explain why a domain was blocked or answered a certain way, with a verdict and fix suggestion.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Domain name to investigate." },
                    "client": { "type": "string", "description": "Client IP address (default: 127.0.0.1)." },
                    "qtype": { "type": "string", "description": "DNS query type (default: A)." }
                },
                "required": ["name"]
            }
        }),
        json!({
            "name": "warren_stats",
            "description": "Return live server statistics (uptime, cache, rewrites, blocklists, temporary rules).",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        json!({
            "name": "warren_blocklist_stats",
            "description": "Return compiled blocklist table statistics (raw/unique/pruned/stored entries, memory, per-list counts).",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        json!({
            "name": "warren_top",
            "description": "Return the most frequently queried domains recorded by the server.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1, "description": "Maximum number of entries (default: 100)." }
                }
            }
        }),
        json!({
            "name": "warren_triage",
            "description": "Diagnose recent blocked DNS queries for a client IP and rank likely breakage culprits with allow suggestions.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "client": { "type": "string", "description": "Client IP address to triage." },
                    "since": { "type": "string", "description": "Lookback window such as 5m, 15m, 1h (default: 5m)." },
                    "limit": { "type": "integer", "minimum": 1, "description": "Maximum number of candidates (default: 10)." }
                },
                "required": ["client"]
            }
        }),
        json!({
            "name": "warren_snapshots",
            "description": "List stored configuration snapshots (newest first).",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        json!({
            "name": "warren_validate",
            "description": "Parse and validate a warren JSONC config file or directory offline.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Config file or directory path (defaults to server config path)." }
                }
            }
        }),
        json!({
            "name": "warren_diff",
            "description": "Compare DNS answers for top queried domains between the running config and a candidate config file or directory.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "candidate_path": { "type": "string", "description": "Path to candidate config file or directory." },
                    "top": { "type": "integer", "minimum": 1, "description": "Number of top queried names to compare (default: 1000)." }
                },
                "required": ["candidate_path"]
            }
        }),
    ];

    if allow_writes {
        tools.extend([
            json!({
                "name": "warren_temp_allow",
                "description": "Temporarily allow a domain (suffix match), bypassing blocking.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "domain": { "type": "string", "description": "Domain name (or * to pause blocking)." },
                        "ttl_secs": { "type": "integer", "minimum": 1, "description": "Lifetime in seconds (default: 3600)." },
                        "group": { "type": "string", "description": "Optional blocking group name." },
                        "reason": { "type": "string", "description": "Reason stored with the rule (default: mcp)." }
                    },
                    "required": ["domain"]
                }
            }),
            json!({
                "name": "warren_temp_block",
                "description": "Temporarily block a domain (suffix match).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "domain": { "type": "string", "description": "Domain name to block." },
                        "ttl_secs": { "type": "integer", "minimum": 1, "description": "Lifetime in seconds (default: 3600)." },
                        "group": { "type": "string", "description": "Optional blocking group name." },
                        "reason": { "type": "string", "description": "Reason stored with the rule (default: mcp)." }
                    },
                    "required": ["domain"]
                }
            }),
            json!({
                "name": "warren_temp_remove",
                "description": "Remove a live temporary allow/block rule by numeric ID.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "integer", "minimum": 1, "description": "Temporary rule ID." }
                    },
                    "required": ["id"]
                }
            }),
            json!({
                "name": "warren_rollback",
                "description": "Restore a stored configuration snapshot and reload the running server.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string", "description": "Optional snapshot ID (defaults to newest snapshot differing from running config)." }
                    }
                }
            }),
        ]);
    }
    tools
}

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn rpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(allow_writes: bool, config_path: PathBuf) -> McpContext {
        McpContext {
            socket: PathBuf::from("/nonexistent/warren-mcp-test.sock"),
            config_path,
            allow_writes,
        }
    }

    #[tokio::test]
    async fn initialize_ping_and_notifications() {
        let c = ctx(false, PathBuf::from("/etc/warren"));

        let resp = handle_rpc(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2024-11-05" }
            }),
            &c,
        )
        .await
        .unwrap();
        assert_eq!(resp["id"], 1);
        assert_eq!(resp["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(resp["result"]["serverInfo"]["name"], "warren");
        assert_eq!(
            resp["result"]["serverInfo"]["version"],
            env!("CARGO_PKG_VERSION")
        );
        assert!(resp["result"]["capabilities"]["tools"].is_object());

        let resp2 = handle_rpc(
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "initialize",
                "params": { "protocolVersion": "2025-03-26" }
            }),
            &c,
        )
        .await
        .unwrap();
        assert_eq!(resp2["result"]["protocolVersion"], "2025-03-26");

        // Notifications must not emit a response.
        assert!(
            handle_rpc(
                json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
                &c,
            )
            .await
            .is_none()
        );

        let ping = handle_rpc(json!({ "jsonrpc": "2.0", "id": 3, "method": "ping" }), &c)
            .await
            .unwrap();
        assert_eq!(ping["result"], json!({}));
    }

    #[tokio::test]
    async fn tools_list_respects_allow_writes_flag() {
        let ro = ctx(false, PathBuf::from("/etc/warren"));
        let rw = ctx(true, PathBuf::from("/etc/warren"));

        let ro_resp = handle_rpc(
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
            &ro,
        )
        .await
        .unwrap();
        let ro_names: Vec<&str> = ro_resp["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(ro_names.len(), 9, "{ro_names:?}");
        for w in WRITE_TOOLS {
            assert!(!ro_names.contains(w), "write tool {w} leaked in read-only");
        }
        assert!(ro_names.contains(&"warren_explain"));
        assert!(ro_names.contains(&"warren_why"));
        assert!(ro_names.contains(&"warren_triage"));
        assert!(ro_names.contains(&"warren_validate"));
        assert!(ro_names.contains(&"warren_diff"));

        let rw_resp = handle_rpc(
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
            &rw,
        )
        .await
        .unwrap();
        let rw_names: Vec<&str> = rw_resp["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(rw_names.len(), 13, "{rw_names:?}");
        for w in WRITE_TOOLS {
            assert!(
                rw_names.contains(w),
                "write tool {w} missing with allow_writes"
            );
        }
    }

    #[tokio::test]
    async fn rollback_rejects_invalid_ids_before_contacting_control() {
        let c = ctx(true, PathBuf::new());
        for value in [
            json!(null),
            json!(false),
            json!(7),
            json!([]),
            json!({}),
            json!(""),
            json!("  "),
            json!("../bad"),
        ] {
            let response = handle_rpc(
                json!({"jsonrpc":"2.0", "id":1, "method":"tools/call",
                "params":{"name":"warren_rollback", "arguments":{"id":value}}}),
                &c,
            )
            .await
            .unwrap();
            assert_eq!(response["error"]["code"], -32602, "{value}: {response}");
        }
    }

    #[tokio::test]
    async fn write_tools_rejected_when_allow_writes_false() {
        let ro = ctx(false, PathBuf::from("/etc/warren"));
        let cases = [
            ("warren_temp_allow", json!({ "domain": "ads.example" })),
            ("warren_temp_block", json!({ "domain": "bad.example" })),
            ("warren_temp_remove", json!({ "id": 1 })),
            ("warren_rollback", json!({})),
        ];
        for (tool, args) in cases {
            let resp = handle_rpc(
                json!({
                    "jsonrpc": "2.0",
                    "id": tool,
                    "method": "tools/call",
                    "params": { "name": tool, "arguments": args }
                }),
                &ro,
            )
            .await
            .unwrap();
            assert_eq!(resp["error"]["code"], -32602, "for {tool}: {resp}");
            assert!(
                resp["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("--allow-writes"),
                "for {tool}: {resp}"
            );
        }
    }

    #[tokio::test]
    async fn validate_tool_checks_valid_and_invalid_configs_offline() {
        let dir = std::env::temp_dir().join(format!(
            "warren-mcp-val-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("good.jsonc");
        std::fs::write(
            &good,
            r#"{
              // Valid config
              "rewrites": [{ "name": "app.lan", "answer": "192.168.0.10" }],
            }"#,
        )
        .unwrap();
        let bad = dir.join("bad.jsonc");
        std::fs::write(&bad, r#"{ "no_such_key": true }"#).unwrap();

        let c = ctx(false, good.clone());

        // Uses default config_path when `path` is omitted.
        let ok_resp = handle_rpc(
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": { "name": "warren_validate", "arguments": {} }
            }),
            &c,
        )
        .await
        .unwrap();
        assert_eq!(ok_resp["result"]["isError"], false, "{ok_resp}");
        let body: Value =
            serde_json::from_str(ok_resp["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(body["valid"], true);
        assert_eq!(body["rewrites"], 1);

        // Explicit invalid path returns isError: true.
        let err_resp = handle_rpc(
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "warren_validate",
                    "arguments": { "path": bad.display().to_string() }
                }
            }),
            &c,
        )
        .await
        .unwrap();
        assert_eq!(err_resp["result"]["isError"], true, "{err_resp}");
        assert!(
            err_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("no_such_key"),
            "{err_resp}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unknown_method_and_unknown_tool_return_rpc_errors() {
        let c = ctx(true, PathBuf::from("/etc/warren"));
        let bad_method = handle_rpc(
            json!({ "jsonrpc": "2.0", "id": 1, "method": "nope/foo" }),
            &c,
        )
        .await
        .unwrap();
        assert_eq!(bad_method["error"]["code"], -32601);

        let bad_tool = handle_rpc(
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "warren_nonexistent", "arguments": {} }
            }),
            &c,
        )
        .await
        .unwrap();
        assert_eq!(bad_tool["error"]["code"], -32602);
    }
}
