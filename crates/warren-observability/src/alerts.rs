//! Multi-channel alerting (ntfy + Generic/Discord/Slack/Gotify/Apprise webhooks)
//! with shared per-key dedupe and hourly rate limiting.
//!
//! Configure with `alerts.ntfy` and/or `alerts.webhooks`. Code anywhere calls
//! [`fire`] with a stable `key` (e.g. `list:hagezi`); the same key is sent at
//! most once per `dedupe_secs`, and at most `max_per_hour` alerts go out in total.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

pub use warren_config::alerts::{default_dedupe, default_max};
pub use warren_config::{AlertsConfig, NtfyConfig, WebhookConfig, WebhookFormat};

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

    fn discord_color(self) -> u32 {
        match self {
            Self::Low => 0x95a5a6,
            Self::Default => 0x3498db,
            Self::High => 0xf39c12,
            Self::Urgent => 0xe74c3c,
        }
    }

    fn gotify_priority(self) -> u8 {
        match self {
            Self::Low => 2,
            Self::Default => 5,
            Self::High => 8,
            Self::Urgent => 10,
        }
    }

    fn apprise_type(self) -> &'static str {
        match self {
            Self::Low | Self::Default => "info",
            Self::High => "warning",
            Self::Urgent => "failure",
        }
    }
}

pub struct Alerter {
    cfg: AlertsConfig,
    client: reqwest::Client,
    last: Mutex<HashMap<String, Instant>>,
    window: Mutex<Vec<Instant>>,
    track_global: bool,
}

pub fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "warren".into())
}

/// Format a webhook JSON payload for the given [`WebhookFormat`].
pub fn build_webhook_payload(
    format: WebhookFormat,
    key: &str,
    title: &str,
    body: &str,
    prio: Priority,
    node: &str,
    timestamp_unix: u64,
) -> Value {
    let full_title = format!("[{node}] {title}");
    match format {
        WebhookFormat::Generic => json!({
            "key": key,
            "title": full_title,
            "body": body,
            "severity": prio.as_str(),
            "node": node,
            "timestamp_unix": timestamp_unix,
        }),
        WebhookFormat::Discord => json!({
            "content": Value::Null,
            "embeds": [{
                "title": full_title,
                "description": body,
                "color": prio.discord_color(),
            }],
        }),
        WebhookFormat::Slack => json!({
            "text": format!("*{full_title}*\n{body}"),
        }),
        WebhookFormat::Gotify => json!({
            "title": full_title,
            "message": body,
            "priority": prio.gotify_priority(),
        }),
        WebhookFormat::Apprise => json!({
            "title": full_title,
            "body": body,
            "type": prio.apprise_type(),
        }),
    }
}

fn resolve_webhook_token(wh: &WebhookConfig) -> Result<Option<String>> {
    if let Some(f) = &wh.token_file {
        let tok = std::fs::read_to_string(f)
            .with_context(|| format!("reading webhook token {}", f.display()))?;
        let trimmed = tok.trim();
        return Ok((!trimmed.is_empty()).then(|| trimmed.to_string()));
    }
    if let Some(var) = &wh.token_env {
        let tok = std::env::var(var).with_context(|| format!("reading webhook token env {var}"))?;
        let trimmed = tok.trim();
        return Ok((!trimmed.is_empty()).then(|| trimmed.to_string()));
    }
    Ok(None)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct WebhookMessage<'a> {
    key: &'a str,
    node: &'a str,
    title: &'a str,
    body: &'a str,
    prio: Priority,
    timestamp_unix: u64,
}

impl Alerter {
    /// Construct an alerter configured solely for ntfy (backwards-compatible helper).
    pub fn new(cfg: NtfyConfig) -> Self {
        Self::from_config(AlertsConfig {
            ntfy: Some(cfg),
            webhooks: Vec::new(),
        })
    }

    /// Construct an alerter from the full [`AlertsConfig`] (ntfy + all webhooks).
    pub fn from_config(cfg: AlertsConfig) -> Self {
        Self::from_config_inner(cfg, false)
    }

    fn from_config_global(cfg: AlertsConfig) -> Self {
        Self::from_config_inner(cfg, true)
    }

    fn from_config_inner(cfg: AlertsConfig, track_global: bool) -> Self {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_default();
        Self {
            cfg,
            client,
            last: Mutex::new(HashMap::new()),
            window: Mutex::new(Vec::new()),
            track_global,
        }
    }

    fn dedupe_secs(&self) -> u64 {
        self.cfg
            .ntfy
            .as_ref()
            .map(|n| n.dedupe_secs)
            .unwrap_or_else(default_dedupe)
    }

    fn max_per_hour(&self) -> u32 {
        self.cfg
            .ntfy
            .as_ref()
            .map(|n| n.max_per_hour)
            .unwrap_or_else(default_max)
    }

    fn node_name(&self) -> String {
        self.cfg
            .ntfy
            .as_ref()
            .and_then(|n| n.node.clone())
            .unwrap_or_else(hostname)
    }

    /// Rate-limit gate. Returns true if the alert may be sent (and records it).
    pub fn admit(&self, key: &str) -> bool {
        let now = Instant::now();
        let dedupe = Duration::from_secs(self.dedupe_secs());
        let mut last = self.last.lock().unwrap();
        if let Some(t) = last.get(key)
            && now.duration_since(*t) < dedupe
        {
            return false;
        }
        let mut w = self.window.lock().unwrap();
        w.retain(|t| now.duration_since(*t) < Duration::from_secs(3600));
        if w.len() >= self.max_per_hour() as usize {
            return false;
        }
        w.push(now);
        last.retain(|_, t| now.duration_since(*t) < dedupe);
        last.insert(key.to_string(), now);
        if self.track_global {
            ANY_ACTIVE.store(true, Ordering::Release);
        }
        true
    }

    /// Forget a key so the next occurrence alerts immediately (e.g. after recovery).
    pub fn clear(&self, key: &str) {
        let mut last = self.last.lock().unwrap();
        last.remove(key);
        if self.track_global && last.is_empty() {
            ANY_ACTIVE.store(false, Ordering::Release);
        }
    }

    async fn send_ntfy(
        &self,
        ntfy: &NtfyConfig,
        node: &str,
        title: &str,
        message: &str,
        prio: Priority,
        tags: &[&str],
    ) -> Result<()> {
        let url = format!("{}/{}", ntfy.url.trim_end_matches('/'), ntfy.topic);
        let mut req = self
            .client
            .post(&url)
            .header("Title", format!("[{node}] {title}"))
            .header("Priority", prio.as_str())
            .body(message.to_string());
        if !tags.is_empty() {
            req = req.header("Tags", tags.join(","));
        }
        if let Some(f) = &ntfy.token_file {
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

    async fn send_webhook(&self, wh: &WebhookConfig, msg: &WebhookMessage<'_>) -> Result<()> {
        let payload = build_webhook_payload(
            wh.format,
            msg.key,
            msg.title,
            msg.body,
            msg.prio,
            msg.node,
            msg.timestamp_unix,
        );
        let body = serde_json::to_string(&payload)?;
        let mut req = self
            .client
            .post(&wh.url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body);
        for (k, v) in &wh.headers {
            req = req.header(k.as_str(), v.as_str());
        }
        if let Some(tok) = resolve_webhook_token(wh)? {
            if let Some(hdr) = wh
                .token_header
                .as_deref()
                .map(str::trim)
                .filter(|h| !h.is_empty())
            {
                req = req.header(hdr, tok);
            } else if wh.format == WebhookFormat::Gotify {
                req = req.header("X-Gotify-Key", tok);
            } else {
                req = req.bearer_auth(tok);
            }
        }
        req.send()
            .await?
            .error_for_status()
            .with_context(|| format!("webhook {} rejected alert", wh.url))?;
        Ok(())
    }

    /// Send unconditionally to all configured channels (no rate limiting).
    pub async fn send(
        &self,
        title: &str,
        message: &str,
        prio: Priority,
        tags: &[&str],
    ) -> Result<()> {
        self.send_with_key("", title, message, prio, tags).await
    }

    /// Send unconditionally to all configured channels with an explicit alert `key`.
    pub async fn send_with_key(
        &self,
        key: &str,
        title: &str,
        message: &str,
        prio: Priority,
        tags: &[&str],
    ) -> Result<()> {
        let (ok_count, errs) = self.dispatch_all(key, title, message, prio, tags).await;
        if errs.is_empty() {
            Ok(())
        } else {
            let joined = errs
                .iter()
                .map(|(ch, e)| format!("{ch}: {e:#}"))
                .collect::<Vec<_>>()
                .join("; ");
            if ok_count > 0 {
                bail!("partial alert delivery ({ok_count} succeeded): {joined}");
            }
            bail!("{joined}");
        }
    }

    async fn dispatch_all(
        &self,
        key: &str,
        title: &str,
        message: &str,
        prio: Priority,
        tags: &[&str],
    ) -> (usize, Vec<(String, anyhow::Error)>) {
        let node = self.node_name();
        let ts = unix_now();
        let mut ok_count = 0usize;
        let mut errs: Vec<(String, anyhow::Error)> = Vec::new();

        if let Some(ntfy) = &self.cfg.ntfy {
            match self
                .send_ntfy(ntfy, &node, title, message, prio, tags)
                .await
            {
                Ok(()) => ok_count += 1,
                Err(e) => errs.push(("ntfy".into(), e)),
            }
        }
        let wh_msg = WebhookMessage {
            key,
            node: &node,
            title,
            body: message,
            prio,
            timestamp_unix: ts,
        };
        for (idx, wh) in self.cfg.webhooks.iter().enumerate() {
            match self.send_webhook(wh, &wh_msg).await {
                Ok(()) => ok_count += 1,
                Err(e) => errs.push((format!("webhook[{idx}] ({})", wh.url), e)),
            }
        }
        (ok_count, errs)
    }

    /// Rate-limited send across all configured channels. Returns true if admitted and at least
    /// one channel succeeded.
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
        let (ok_count, errs) = self.dispatch_all(key, title, message, prio, tags).await;
        for (ch, e) in &errs {
            tracing::warn!(key, channel = %ch, "alert send failed: {e:#}");
        }
        if ok_count > 0 {
            crate::metrics::global().alert(true);
            true
        } else {
            false
        }
    }
}

static ANY_ACTIVE: AtomicBool = AtomicBool::new(false);

type Slot = RwLock<Option<(AlertsConfig, std::sync::Arc<Alerter>)>>;

fn slot() -> &'static Slot {
    static S: OnceLock<Slot> = OnceLock::new();
    S.get_or_init(|| RwLock::new(None))
}

/// Fast lock-free check for whether any global alert dedupe key is currently active.
#[inline]
pub fn any_active() -> bool {
    ANY_ACTIVE.load(Ordering::Relaxed)
}

/// Install/replace the global alerter from config (keeps dedupe state if unchanged).
pub fn configure(cfg: &AlertsConfig) {
    let mut s = slot().write().unwrap();
    if cfg.is_empty() {
        *s = None;
        ANY_ACTIVE.store(false, Ordering::Release);
    } else if s.as_ref().is_some_and(|(old, _)| old == cfg) {
        // unchanged: keep existing dedupe state
    } else {
        *s = Some((
            cfg.clone(),
            std::sync::Arc::new(Alerter::from_config_global(cfg.clone())),
        ));
        ANY_ACTIVE.store(false, Ordering::Release);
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
    if !ANY_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    match current() {
        Some(a) => a.clear(key),
        None => ANY_ACTIVE.store(false, Ordering::Release),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Minimal HTTP server capturing raw requests.
    async fn mock_http() -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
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

    fn http_body_json(raw: &str) -> Value {
        let (_, body) = raw.split_once("\r\n\r\n").unwrap();
        serde_json::from_str(body).unwrap()
    }

    #[tokio::test]
    async fn sends_to_ntfy_with_dedupe() {
        let (url, mut rx) = mock_http().await;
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

    #[tokio::test]
    async fn dispatches_to_discord_slack_gotify_apprise_and_generic_webhooks() {
        let (base, mut rx) = mock_http().await;
        let dir = std::env::temp_dir().join(format!("warren-wh-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let tok_file = dir.join("gotify.tok");
        std::fs::write(&tok_file, "gotify_secret\n").unwrap();
        let gen_tok = dir.join("generic.tok");
        std::fs::write(&gen_tok, "gen_secret\n").unwrap();

        let mut custom_hdrs = BTreeMap::new();
        custom_hdrs.insert("X-Custom-Source".into(), "warren-test".into());

        let cfg = AlertsConfig {
            ntfy: None,
            webhooks: vec![
                WebhookConfig {
                    url: format!("{base}/generic"),
                    format: WebhookFormat::Generic,
                    token_header: None,
                    token_file: Some(gen_tok),
                    token_env: None,
                    headers: custom_hdrs,
                },
                WebhookConfig {
                    url: format!("{base}/discord"),
                    format: WebhookFormat::Discord,
                    token_header: None,
                    token_file: None,
                    token_env: None,
                    headers: BTreeMap::new(),
                },
                WebhookConfig {
                    url: format!("{base}/slack"),
                    format: WebhookFormat::Slack,
                    token_header: None,
                    token_file: None,
                    token_env: None,
                    headers: BTreeMap::new(),
                },
                WebhookConfig {
                    url: format!("{base}/gotify"),
                    format: WebhookFormat::Gotify,
                    token_header: None,
                    token_file: Some(tok_file),
                    token_env: None,
                    headers: BTreeMap::new(),
                },
                WebhookConfig {
                    url: format!("{base}/apprise"),
                    format: WebhookFormat::Apprise,
                    token_header: Some("X-Api-Key".into()),
                    token_file: Some(dir.join("generic.tok")),
                    token_env: None,
                    headers: BTreeMap::new(),
                },
            ],
        };
        let a = Alerter::from_config(cfg);
        assert!(
            a.notify(
                "upstreams:default",
                "All upstreams failed",
                "1.1.1.1 and 9.9.9.9 unreachable",
                Priority::Urgent,
                &[],
            )
            .await
        );
        // Same key is deduped across all webhooks.
        assert!(
            !a.notify("upstreams:default", "dup", "dup", Priority::Urgent, &[])
                .await
        );

        let mut captured = HashMap::new();
        for _ in 0..5 {
            let raw = rx.recv().await.unwrap();
            let first_line = raw.lines().next().unwrap();
            let path = first_line.split_whitespace().nth(1).unwrap().to_string();
            captured.insert(path, raw);
        }
        assert!(rx.try_recv().is_err());

        // Generic
        let g_raw = &captured["/generic"];
        assert!(
            g_raw
                .to_ascii_lowercase()
                .contains("authorization: bearer gen_secret")
        );
        assert!(
            g_raw
                .to_ascii_lowercase()
                .contains("x-custom-source: warren-test")
        );
        let g = http_body_json(g_raw);
        assert_eq!(g["key"], "upstreams:default");
        assert_eq!(g["severity"], "urgent");
        assert_eq!(g["body"], "1.1.1.1 and 9.9.9.9 unreachable");
        assert!(g["timestamp_unix"].as_u64().unwrap() > 0);

        // Discord
        let d = http_body_json(&captured["/discord"]);
        assert!(d["content"].is_null());
        assert_eq!(d["embeds"][0]["color"], 0xe74c3c);
        assert_eq!(
            d["embeds"][0]["description"],
            "1.1.1.1 and 9.9.9.9 unreachable"
        );

        // Slack
        let s = http_body_json(&captured["/slack"]);
        let text = s["text"].as_str().unwrap();
        assert!(text.contains("All upstreams failed"));
        assert!(text.contains("1.1.1.1 and 9.9.9.9 unreachable"));

        // Gotify (default X-Gotify-Key header)
        let go_raw = &captured["/gotify"];
        assert!(
            go_raw
                .to_ascii_lowercase()
                .contains("x-gotify-key: gotify_secret")
        );
        let go = http_body_json(go_raw);
        assert_eq!(go["priority"], 10);
        assert_eq!(go["message"], "1.1.1.1 and 9.9.9.9 unreachable");

        // Apprise (custom token_header)
        let ap_raw = &captured["/apprise"];
        assert!(
            ap_raw
                .to_ascii_lowercase()
                .contains("x-api-key: gen_secret")
        );
        let ap = http_body_json(ap_raw);
        assert_eq!(ap["type"], "failure");
        assert_eq!(ap["body"], "1.1.1.1 and 9.9.9.9 unreachable");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn admit_prunes_expired_keys_from_last_map() {
        let a = Alerter::new(NtfyConfig {
            url: "http://127.0.0.1:9".into(),
            topic: "dns".into(),
            token_file: None,
            dedupe_secs: 60,
            max_per_hour: 10,
            node: None,
        });
        let expired = Instant::now() - Duration::from_secs(120);
        {
            let mut last = a.last.lock().unwrap();
            last.insert("old:1".into(), expired);
            last.insert("old:2".into(), expired);
        }
        assert!(a.admit("fresh:1"));
        let last = a.last.lock().unwrap();
        assert!(last.contains_key("fresh:1"));
        assert!(!last.contains_key("old:1"));
        assert!(!last.contains_key("old:2"));
    }

    #[test]
    fn global_any_active_tracks_admit_and_resolved() {
        configure(&AlertsConfig::default());
        assert!(!any_active());
        // Short-circuit path with no alert active.
        resolved("upstreams:default");
        assert!(!any_active());

        let cfg = AlertsConfig {
            ntfy: Some(NtfyConfig {
                url: "http://127.0.0.1:9".into(),
                topic: "dns".into(),
                token_file: None,
                dedupe_secs: 60,
                max_per_hour: 10,
                node: None,
            }),
            webhooks: Vec::new(),
        };
        configure(&cfg);
        assert!(!any_active());

        let alerter = current().unwrap();
        assert!(alerter.admit("upstreams:default"));
        assert!(any_active());

        // Resolving an unrelated key leaves the active alert tracked.
        resolved("upstreams:other");
        assert!(any_active());

        // Resolving the last active key clears the flag.
        resolved("upstreams:default");
        assert!(!any_active());

        // Re-admit then clearing config resets the flag.
        assert!(alerter.admit("upstreams:default"));
        assert!(any_active());
        configure(&AlertsConfig::default());
        assert!(!any_active());
    }
}
