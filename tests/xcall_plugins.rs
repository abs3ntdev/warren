//! `host.call-plugin`: plugin-to-plugin calls through `control.call`, gated by
//! `capabilities.call_plugins`, background hooks only, depth 1, 1 MiB caps, timeouts
//! attributed to the target, `warren_plugin_xcalls_total` metric, and the devices plugin
//! as a real target (`devices.name`).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use warren::config::Config;
use warren::server::Server;

mod common;
use common::wasm::build_plugin;
use common::*;

fn write_cfg(d: &Path, body: &Value) -> PathBuf {
    let p = d.join("config.json");
    std::fs::write(&p, serde_json::to_string_pretty(body).unwrap()).unwrap();
    p
}

fn base(d: &Path, upstream: std::net::SocketAddr, plugins: Value) -> Value {
    json!({
        "server": { "listen": ["127.0.0.1:0"], "http_listen": "127.0.0.1:0",
                    "control_socket": d.join("control.sock"), "state_dir": d },
        "upstream": { "servers": [format!("udp://{upstream}")], "timeout_ms": 300 },
        "cache": { "enabled": false },
        "rebinding": { "enabled": false },
        "plugins": plugins,
    })
}

fn probe(name: &str, calls: Value, config: Value, extra: Value) -> Value {
    let mut p = json!({
        "name": name,
        "path": build_plugin("hotprobe"),
        "limits": { "memory_mb": 64, "hot_timeout_us": 50000, "instances": 1, "bg_timeout_ms": 5000 },
        "capabilities": { "call_plugins": calls, "kv": true },
        "config": config,
    });
    for (k, v) in extra.as_object().cloned().unwrap_or_default() {
        p[k] = v;
    }
    p
}

async fn start(d: &Path, cfg: &Value) -> Arc<Server> {
    let path = write_cfg(d, cfg);
    warren::server::start(Config::load(&path).unwrap(), Some(path))
        .await
        .unwrap()
}

async fn ctl(d: &Path, name: &str, method: &str, params: Value) -> Value {
    let v = warren::control::call(
        &d.join("control.sock"),
        "plugins.call",
        json!({"name": name, "method": method, "params": params}),
    )
    .await
    .unwrap();
    match v {
        Value::String(s) => serde_json::from_str(&s).unwrap_or(Value::String(s)),
        v => v,
    }
}

/// `a.call {target, method, params}` -> `{ok}` / `{err}`.
async fn xcall(d: &Path, target: &str, method: &str, params: Value) -> Value {
    ctl(
        d,
        "a",
        "call",
        json!({ "target": target, "method": method, "params": params }),
    )
    .await
}

fn err(v: &Value) -> String {
    v["err"]
        .as_str()
        .unwrap_or_else(|| panic!("expected err, got {v}"))
        .to_string()
}

fn metric(m: &str, needle: &str) -> f64 {
    m.lines()
        .find_map(|l| {
            l.strip_prefix(needle)
                .map(|v| v.trim().parse::<f64>().unwrap())
        })
        .unwrap_or(0.0)
}

#[tokio::test(flavor = "multi_thread")]
async fn call_plugin_allowlist_depth_size_and_metrics() {
    let d = tmpdir("xcall");
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    let plugins = json!([
        probe(
            "a",
            json!({ "b": ["echo", "call", "big", "spin_ms"], "ghost": ["*"] }),
            json!({}),
            json!({})
        ),
        // b may call a back, so a nested refusal is the depth rule, not the allowlist.
        probe(
            "b",
            json!({ "a": ["*"] }),
            json!({}),
            json!({ "limits": { "memory_mb": 64, "instances": 1, "bg_timeout_ms": 400 } })
        ),
        probe("c", json!({}), json!({}), json!({})),
    ]);
    let server = start(&d, &base(&d, up, plugins)).await;

    // Allowed: control (bg hook) -> b.echo.
    let v = xcall(&d, "b", "echo", json!({"hello": 1})).await;
    assert_eq!(
        serde_json::from_str::<Value>(v["ok"].as_str().unwrap()).unwrap(),
        json!({"hello": 1}),
        "{v}"
    );

    // Method not in the list / target not in the list.
    assert!(err(&xcall(&d, "b", "log", json!({})).await).contains("not allowed"));
    assert!(
        err(&xcall(&d, "c", "echo", json!({})).await)
            .contains("not allowed (capabilities.call_plugins)")
    );
    // Allowed but not running.
    assert!(err(&xcall(&d, "ghost", "echo", json!({})).await).contains("ghost is not running"));

    // Depth 1: a -> b.call -> (b tries a.echo) is refused inside b; the outer call succeeds.
    let v = xcall(
        &d,
        "b",
        "call",
        json!({"target": "a", "method": "echo", "params": {}}),
    )
    .await;
    let inner: Value =
        serde_json::from_str(v["ok"].as_str().unwrap_or_else(|| panic!("{v}"))).unwrap();
    assert!(err(&inner).contains("depth 1"), "{inner}");
    // The control socket (not a plugin) can still use b's call normally: not nested.
    let v = ctl(
        &d,
        "b",
        "call",
        json!({"target": "a", "method": "echo", "params": {"x": 2}}),
    )
    .await;
    assert_eq!(
        serde_json::from_str::<Value>(v["ok"].as_str().unwrap()).unwrap(),
        json!({"x": 2}),
        "{v}"
    );

    // 1 MiB caps: params and result.
    let big = "y".repeat((1 << 20) + 1);
    assert!(
        err(&xcall(&d, "b", "echo", Value::String(big)).await).contains("params exceed 1048576")
    );
    assert!(
        err(&xcall(&d, "b", "big", json!({"bytes": 1 << 20})).await).contains("exceeds 1048576")
    );
    let ok = xcall(&d, "b", "big", json!({"bytes": 1000})).await;
    assert_eq!(
        ok["ok"].as_str().unwrap().len(),
        1002,
        "JSON string of 1000 x"
    );

    // Timeout in the target is the target's (b: bg_timeout_ms 400), attributed to b.
    let e = err(&xcall(&d, "b", "spin_ms", json!({"ms": 3000})).await);
    assert!(e.starts_with("b: ") && e.contains("timed out"), "{e}");
    // b's bg instance was replaced after the trap and works again.
    assert!(xcall(&d, "b", "echo", json!(1)).await["ok"].is_string());

    let m = server.render_metrics();
    for (labels, at_least) in [
        (r#"from="a",to="b",result="ok""#, 4.0),
        (r#"from="a",to="b",result="denied""#, 1.0),
        (r#"from="a",to="c",result="denied""#, 1.0),
        (r#"from="a",to="ghost",result="not_running""#, 1.0),
        (r#"from="b",to="a",result="nested""#, 1.0),
        (r#"from="a",to="b",result="too_large""#, 1.0),
        (r#"from="a",to="b",result="error""#, 2.0),
    ] {
        let n = metric(&m, &format!("warren_plugin_xcalls_total{{{labels}}}"));
        assert!(
            n >= at_least,
            "{labels}: {n}\n{}",
            m.lines()
                .filter(|l| l.contains("xcalls"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    assert!(
        m.contains(r#"warren_plugin_calls_total{plugin="b",hook="control.call",result="timeout"}"#),
        "{m}"
    );
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn call_plugin_from_rules_ok_and_from_hot_hook_rejected() {
    let d = tmpdir("xcall-hooks");
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    let plugins = json!([
        probe(
            "a",
            json!({ "b": ["echo"] }),
            json!({ "xcall_resolve": { "hot.test": ["b", "echo"] }, "xcall_refresh": ["b", "echo", "\"from-rules\""] }),
            json!({ "hooks": { "rules": { "interval_secs": 1 } } }),
        ),
        probe("b", json!({}), json!({}), json!({})),
    ]);
    let server = start(&d, &base(&d, up, plugins)).await;

    // Hot hook (request.resolve): refused, the query still gets an answer.
    let m = query(
        server.dns_addrs[0],
        "hot.test",
        hickory_proto::rr::RecordType::A,
    )
    .await
    .unwrap();
    let txt = m
        .answers
        .iter()
        .map(|r| r.data.to_string())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(txt.contains("only available in background hooks"), "{txt}");

    // rules.refresh: allowed.
    let mut v = Value::Null;
    for _ in 0..100 {
        v = ctl(&d, "a", "refresh_xcall", Value::Null).await;
        if v.get("ok").is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(v["ok"], "\"from-rules\"", "{v}");
    let m = server.render_metrics();
    assert!(
        metric(
            &m,
            r#"warren_plugin_xcalls_total{from="a",to="b",result="hot"}"#
        ) >= 1.0,
        "{m}"
    );
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn call_plugin_devices_name_for_insights() {
    let d = tmpdir("xcall-devices");
    let up = fake_upstream_ips(&["203.0.113.7"]).await;
    let plugins = json!([
        { "name": "devices", "path": build_plugin("devices"),
          "capabilities": { "kv": true }, "hooks": { "rules": { "interval_secs": 3600 } },
          "config": { "ptr": false, "alert": false } },
        probe("a", json!({ "devices": ["name", "list"] }), json!({}), json!({})),
    ]);
    let server = start(&d, &base(&d, up, plugins)).await;
    ctl(
        &d,
        "devices",
        "label",
        json!({"ip": "192.168.0.50", "name": "nas"}),
    )
    .await;
    let v = xcall(&d, "devices", "name", json!({"ip": "192.168.0.50"})).await;
    let n: Value = serde_json::from_str(v["ok"].as_str().unwrap_or_else(|| panic!("{v}"))).unwrap();
    assert_eq!(
        (n["name"].as_str(), n["source"].as_str()),
        (Some("nas"), Some("label")),
        "{n}"
    );
    assert!(
        err(&xcall(&d, "devices", "forget", json!({"ip": "192.168.0.50"})).await)
            .contains("not allowed")
    );
    server.shutdown().await;
    std::fs::remove_dir_all(&d).ok();
}

#[test]
fn call_plugins_config_validation() {
    let bad = |caps: Value| {
        let cfg: warren::plugins::config::PluginConfig =
            serde_json::from_value(json!({ "name": "a", "path": "/x.wasm", "capabilities": caps }))
                .unwrap();
        format!("{:#}", cfg.validate().unwrap_err())
    };
    assert!(
        bad(json!({ "call_plugins": { "a": ["*"] } })).contains("must not name the plugin itself")
    );
    assert!(bad(json!({ "call_plugins": { "b": [] } })).contains("must list methods"));
    let ok: warren::plugins::config::PluginConfig =
        serde_json::from_value(json!({ "name": "a", "path": "/x.wasm", "capabilities": { "call_plugins": { "b": ["name"], "c": ["*"] } } })).unwrap();
    ok.validate().unwrap();
    assert!(
        ok.capabilities.may_call("b", "name")
            && !ok.capabilities.may_call("b", "list")
            && ok.capabilities.may_call("c", "x")
            && !ok.capabilities.may_call("d", "x")
    );
}
