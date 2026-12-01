//! Test plugin. `config.mode`:
//! - `ok`: one rule `ok.test -> 10.9.9.9`, counter + kv write of a refresh counter.
//! - `spin`: infinite loop in refresh (fuel / timeout test).
//! - `alloc`: grows memory without bound (memory limit test).
//! - `http`: GET `config.url` and return a rule if it succeeded (allowlist test).
//! - `bad-init`: init fails.
use std::cell::RefCell;

wit_bindgen::generate!({ world: "rule-provider", path: "../../../wit" });

use warren::plugin::types::{Answer, Target};
use warren::plugin::{host, kv};

thread_local! {
    static CFG: RefCell<serde_json::Value> = const { RefCell::new(serde_json::Value::Null) };
}

struct P;

fn rule(name: &str) -> Rule {
    Rule { pattern: name.into(), target: Target::Answer(Answer { ips: vec!["10.9.9.9".into()], ttl: 30 }) }
}

impl Guest for P {
    fn config_schema() -> String {
        r#"{"type":"object","required":["mode"],"properties":{"mode":{"enum":["ok","spin","alloc","http","bad-init"]},"url":{"type":"string"}},"additionalProperties":false}"#.into()
    }
    fn init(config: String) -> Result<(), String> {
        let v: serde_json::Value = serde_json::from_str(&config).map_err(|e| e.to_string())?;
        if v["mode"] == "bad-init" {
            return Err("bad-init requested".into());
        }
        CFG.with(|c| *c.borrow_mut() = v);
        Ok(())
    }
    fn refresh() -> Result<Vec<Rule>, String> {
        let cfg = CFG.with(|c| c.borrow().clone());
        match cfg["mode"].as_str().unwrap_or("") {
            "ok" => {
                let n: u64 = kv::get("refreshes").and_then(|s| s.parse().ok()).unwrap_or(0) + 1;
                let _ = kv::set("refreshes", &n.to_string());
                host::counter("refreshes", &[("kind".into(), "ok".into())], 1);
                Ok(vec![rule("ok.test")])
            }
            "spin" => {
                let mut x: u64 = 0;
                loop {
                    x = std::hint::black_box(x.wrapping_add(1));
                }
            }
            "alloc" => {
                let mut v: Vec<Vec<u8>> = vec![];
                loop {
                    v.push(vec![1u8; 1 << 20]);
                    std::hint::black_box(&v);
                }
            }
            "http" => {
                let url = cfg["url"].as_str().unwrap_or("").to_string();
                wstd::runtime::block_on(async move {
                    use wstd::http::{Body, Client, Request};
                    let req = Request::get(&url).body(Body::empty()).map_err(|e| e.to_string())?;
                    let resp = Client::new().send(req).await.map_err(|e| format!("http: {e:?}"))?;
                    Ok(vec![rule(&format!("http-{}.test", resp.status().as_u16()))])
                })
            }
            m => Err(format!("unknown mode {m}")),
        }
    }
}

export!(P);
