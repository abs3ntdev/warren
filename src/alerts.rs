//! ntfy alerts with per-key dedupe / rate limiting.
//!
//! Configure with `[alerts.ntfy] url, topic, token_file`. Code anywhere calls
//! [`fire`] with a stable `key` (e.g. `list:hagezi`); the same key is sent at
//! most once per `dedupe_secs`, and at most `max_per_hour` alerts go out in total.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct AlertsConfig {
    pub ntfy: Option<NtfyConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NtfyConfig {
    /// ntfy server base URL, e.g. `https://ntfy.sh`.
    pub url: String,
    pub topic: String,
    /// File containing a bearer token (access token). Optional.
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    /// Suppress repeats of the same alert key within this window.
    #[serde(default = "default_dedupe")]
    pub dedupe_secs: u64,
    /// Global cap on alerts per rolling hour.
    #[serde(default = "default_max")]
    pub max_per_hour: u32,
    /// Prefix for titles (defaults to the hostname).
    #[serde(default)]
    pub node: Option<String>,
}

fn default_dedupe() -> u64 {
    3600
}
fn default_max() -> u32 {
    30
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Priority {
    Low,
    Default,
    High,
    Urgent,
}

impl Priority {
    fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Default => "default",
            Self::High => "high",
            Self::Urgent => "urgent",
        }
    }
}

pub struct Alerter {
    cfg: NtfyConfig,
    client: reqwest::Client,
    last: Mutex<HashMap<String, Instant>>,
    window: Mutex<Vec<Instant>>,
}

pub fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "warren".into())
}

impl Alerter {
    pub fn new(cfg: NtfyConfig) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_default();
        Self {
            cfg,
            client,
            last: Mutex::new(HashMap::new()),
            window: Mutex::new(Vec::new()),
        }
    }

    /// Rate-limit gate. Returns true if the alert may be sent (and records it).
    pub fn admit(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut last = self.last.lock().unwrap();
        if let Some(t) = last.get(key)
            && now.duration_since(*t) < Duration::from_secs(self.cfg.dedupe_secs)
        {
            return false;
        }
        let mut w = self.window.lock().unwrap();
        w.retain(|t| now.duration_since(*t) < Duration::from_secs(3600));
        if w.len() >= self.cfg.max_per_hour as usize {
            return false;
        }
        w.push(now);
        last.insert(key.to_string(), now);
        true
    }

    /// Forget a key so the next occurrence alerts immediately (e.g. after recovery).
    pub fn clear(&self, key: &str) {
        self.last.lock().unwrap().remove(key);
    }

    /// Send unconditionally (no rate limiting).
    pub async fn send(
        &self,
        title: &str,
        message: &str,
        prio: Priority,
        tags: &[&str],
    ) -> Result<()> {
        let url = format!("{}/{}", self.cfg.url.trim_end_matches('/'), self.cfg.topic);
        let node = self.cfg.node.clone().unwrap_or_else(hostname);
        let mut req = self
            .client
            .post(&url)
            .header("Title", format!("[{node}] {title}"))
            .header("Priority", prio.as_str())
            .body(message.to_string());
        if !tags.is_empty() {
            req = req.header("Tags", tags.join(","));
        }
        if let Some(f) = &self.cfg.token_file {
            let tok =
                std::fs::read_to_string(f).with_context(|| format!("reading {}", f.display()))?;
            req = req.bearer_auth(tok.trim());
        }
        req.send()
            .await?
            .error_for_status()
            .context("ntfy rejected alert")?;
        Ok(())
    }

    /// Rate-limited send. Returns whether it was sent.
    pub async fn notify(
        &self,
        key: &str,
        title: &str,
        message: &str,
        prio: Priority,
        tags: &[&str],
    ) -> bool {
        if !self.admit(key) {
            crate::metrics::global().alert(false);
            tracing::debug!(key, "alert suppressed");
            return false;
        }
        match self.send(title, message, prio, tags).await {
            Ok(()) => {
                crate::metrics::global().alert(true);
                true
            }
            Err(e) => {
                tracing::warn!(key, "ntfy send failed: {e:#}");
                false
            }
        }
    }
}

type Slot = RwLock<Option<(NtfyConfig, std::sync::Arc<Alerter>)>>;

fn slot() -> &'static Slot {
    static S: OnceLock<Slot> = OnceLock::new();
    S.get_or_init(|| RwLock::new(None))
}

/// Install/replace the global alerter from config (keeps dedupe state if unchanged).
pub fn configure(cfg: &AlertsConfig) {
    let mut s = slot().write().unwrap();
    match &cfg.ntfy {
        None => *s = None,
        Some(n) if s.as_ref().is_some_and(|(old, _)| old == n) => {}
        Some(n) => *s = Some((n.clone(), std::sync::Arc::new(Alerter::new(n.clone())))),
    }
}

pub fn current() -> Option<std::sync::Arc<Alerter>> {
    slot().read().unwrap().as_ref().map(|(_, a)| a.clone())
}

/// Fire-and-forget rate-limited alert via the global alerter (no-op if unconfigured).
pub fn fire(
    key: impl Into<String>,
    title: impl Into<String>,
    message: impl Into<String>,
    prio: Priority,
) {
    let Some(a) = current() else { return };
    let (key, title, message) = (key.into(), title.into(), message.into());
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(async move {
            a.notify(&key, &title, &message, prio, &[]).await;
        });
    }
}

/// Reset dedupe for a key (call on recovery).
pub fn resolved(key: &str) {
    if let Some(a) = current() {
        a.clear(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Minimal HTTP server capturing raw requests.
    async fn mock_ntfy() -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let n = s.read(&mut chunk).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        let text = String::from_utf8_lossy(&buf).to_string();
                        if let Some(i) = text.find("\r\n\r\n") {
                            let len = text
                                .lines()
                                .find_map(|l| {
                                    l.to_ascii_lowercase()
                                        .strip_prefix("content-length:")
                                        .map(|v| v.trim().parse::<usize>().unwrap())
                                })
                                .unwrap_or(0);
                            if buf.len() >= i + 4 + len {
                                break;
                            }
                        }
                    }
                    tx.send(String::from_utf8_lossy(&buf).to_string()).unwrap();
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                        )
                        .await;
                });
            }
        });
        (format!("http://{addr}"), rx)
    }

    #[tokio::test]
    async fn sends_to_ntfy_with_dedupe() {
        let (url, mut rx) = mock_ntfy().await;
        let dir = std::env::temp_dir().join(format!("warren-ntfy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let tok = dir.join("token");
        std::fs::write(&tok, "tk_secret\n").unwrap();
        let a = Alerter::new(NtfyConfig {
            url,
            topic: "dns".into(),
            token_file: Some(tok),
            dedupe_secs: 3600,
            max_per_hour: 2,
            node: Some("tower".into()),
        });
        assert!(
            a.notify(
                "list:x",
                "Blocklist update failed",
                "list x: 404",
                Priority::High,
                &["warning"]
            )
            .await
        );
        let req = rx.recv().await.unwrap();
        let lower = req.to_ascii_lowercase();
        assert!(req.starts_with("POST /dns "), "{req}");
        assert!(lower.contains("title: [tower] blocklist update failed"));
        assert!(lower.contains("authorization: bearer tk_secret"));
        assert!(lower.contains("priority: high"));
        assert!(req.ends_with("list x: 404"));

        // Same key deduped; different key allowed; then global cap hit.
        assert!(!a.notify("list:x", "t", "m", Priority::High, &[]).await);
        assert!(a.notify("list:y", "t", "m", Priority::High, &[]).await);
        assert!(!a.notify("list:z", "t", "m", Priority::High, &[]).await);
        a.clear("list:x");
        assert!(
            !a.notify("list:x", "t", "m", Priority::High, &[]).await,
            "still capped"
        );
        rx.recv().await.unwrap();
        assert!(rx.try_recv().is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
