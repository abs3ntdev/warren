//! SDK for [warren](https://github.com/abs3ntdev/warren) plugins (`warren:plugin@0.2.0`).
//!
//! ```ignore
//! use warren_plugin_sdk::prelude::*;
//!
//! struct MyPlugin;
//!
//! impl Plugin for MyPlugin {
//!     const HOOKS: &'static [Hook] = &[Hook::RequestBlock];
//!     fn init(_config: String) -> Result<Filters, String> {
//!         Ok(Filters::default())
//!     }
//!     fn block(q: Query) -> BlockAction {
//!         if q.name.ends_with(".bad") { BlockAction::Block } else { BlockAction::Pass }
//!     }
//! }
//!
//! warren_plugin_sdk::export!(MyPlugin);
//! ```
//!
//! Build with `cargo build --release --target wasm32-wasip2` and point a plugin's `path` at
//! `target/wasm32-wasip2/release/<crate>.wasm`. The component exports every hook interface;
//! the `manifest` export tells the host which ones are real (`Plugin::HOOKS`), so unlisted
//! hooks are never called and cost nothing.

extern crate self as warren_plugin_sdk;

#[doc(hidden)]
pub mod bindings {
    wit_bindgen::generate!({
        world: "full-ext",
        path: "wit",
        pub_export_macro: true,
        export_macro_name: "__export_full",
        default_bindings_module: "warren_plugin_sdk::bindings",
        generate_all,
    });
}

#[doc(hidden)]
pub use wit_bindgen;

pub use bindings::exports::warren::plugin::blocklist_source::{Entry as ListEntry, EntryKind, ListData, MatchKind, RawList};
pub use bindings::exports::warren::plugin::events::{Event, EventKind};
pub use bindings::exports::warren::plugin::query_log::QueryEvent;
pub use bindings::exports::warren::plugin::query_log_ext::TaggedEvent;

/// `TaggedEvent.tags` bit: client or name matches the server's `stats.system`.
pub const TAG_SYSTEM: u32 = 1;
/// `TaggedEvent.tags` bit: `<public fqdn>.<local search suffix>` (search-domain leak).
pub const TAG_SEARCH_LEAK: u32 = 2;
pub use bindings::exports::warren::plugin::request_block::BlockAction;
pub use bindings::exports::warren::plugin::request_filter::FilterAction;
pub use bindings::exports::warren::plugin::request_resolve::ResolveAction;
pub use bindings::warren::plugin::types::{Answer, DnsRecord, Filters, Query, Response, Rule, Target};
/// Host imports: `host::log`, `host::secret`, `host::alert`, `host::node`, `host::counter`, `net::resolve`, `tls::connect`, ...
pub use bindings::warren::plugin::{dns, host, kv, net};

/// Optional host TLS TCP client sockets for background hooks (e.g. PostgreSQL `SSLRequest`).
/// Governed by `capabilities.allow_net` and `capabilities.tls_pins` / `insecure_tls`.
pub mod tls {
    #[cfg(target_arch = "wasm32")]
    pub use crate::bindings::warren::plugin::tls::{close, connect, read, write};

    #[cfg(not(target_arch = "wasm32"))]
    pub fn connect(_host: &str, _port: u16, _sni: Option<&str>, _verify: &str, _pg_ssl_request: bool) -> Result<u32, String> {
        Err("warren:plugin/tls is only available on wasm32".into())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn write(_handle: u32, _data: &[u8]) -> Result<(), String> {
        Err("warren:plugin/tls is only available on wasm32".into())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn read(_handle: u32, _max_bytes: u32) -> Result<Vec<u8>, String> {
        Err("warren:plugin/tls is only available on wasm32".into())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn close(_handle: u32) {}
}

#[allow(clippy::derivable_impls)]
impl Default for ListData {
    fn default() -> Self {
        ListData { entries: vec![], raw: vec![] }
    }
}

impl ListEntry {
    /// Block `domain` and everything below it.
    pub fn block(domain: impl Into<String>) -> Self {
        ListEntry { domain: domain.into(), kind: EntryKind::Block, match_: MatchKind::Suffix }
    }
    /// Allow `domain` and everything below it (overrides blocks in the same group).
    pub fn allow(domain: impl Into<String>) -> Self {
        ListEntry { domain: domain.into(), kind: EntryKind::Allow, match_: MatchKind::Suffix }
    }
}

impl RawList {
    /// List text for the host parser (`format`: `hosts`, `adblock`, `domains`, or auto-detect).
    pub fn new(text: impl Into<String>, format: Option<&str>) -> Self {
        RawList { text: text.into(), format: format.map(String::from) }
    }
}

#[allow(clippy::derivable_impls)]
impl Default for Filters {
    fn default() -> Self {
        Filters { zones: vec![], qtypes: vec![], clients: vec![], groups: vec![] }
    }
}

/// Hooks a plugin implements (`Plugin::HOOKS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hook {
    /// `rules.refresh` (background timer).
    Rules,
    RequestFilter,
    RequestResolve,
    RequestBlock,
    ResponsePost,
    /// `query-log.batch`.
    QueryLog,
    /// `query-log-ext.batch`: like `QueryLog` with host-computed tags (`log_batch_tagged`).
    /// List it instead of `QueryLog`; hosts that predate it call nothing (list both to fall
    /// back to `log_batch` there).
    QueryLogExt,
    /// `events.on`.
    Events,
    /// `control.call`.
    Control,
    /// `blocklist-source.fetch` (named blocklist on `hooks.blocklist.interval_secs`).
    BlocklistSource,
}

impl Hook {
    pub fn interface(self) -> &'static str {
        match self {
            Hook::Rules => "rules",
            Hook::RequestFilter => "request-filter",
            Hook::RequestResolve => "request-resolve",
            Hook::RequestBlock => "request-block",
            Hook::ResponsePost => "response-post",
            Hook::QueryLog => "query-log",
            Hook::QueryLogExt => "query-log-ext",
            Hook::Events => "events",
            Hook::Control => "control",
            Hook::BlocklistSource => "blocklist-source",
        }
    }
}

/// A warren plugin. Implement the hooks listed in `HOOKS`, leave the rest defaulted.
pub trait Plugin {
    /// Hooks the host should call. Listing a hook you did not implement calls the default
    /// (a no-op pass); implementing one you did not list means it is never called.
    const HOOKS: &'static [Hook];

    /// JSON Schema for the plugin's `config` (validated by the host before `init`).
    fn config_schema() -> String {
        r#"{"type":"object"}"#.into()
    }
    /// Called once per instance with `config` as JSON. Return the hot-hook filters.
    fn init(config: String) -> Result<Filters, String>;

    fn refresh() -> Result<Vec<Rule>, String> {
        Ok(vec![])
    }
    fn filter(_q: Query) -> FilterAction {
        FilterAction::Allow
    }
    fn resolve(_q: Query) -> ResolveAction {
        ResolveAction::Pass
    }
    fn block(_q: Query) -> BlockAction {
        BlockAction::Pass
    }
    fn post(_q: Query, _r: Response) -> Option<Response> {
        None
    }
    fn log_batch(_events: Vec<QueryEvent>) -> Result<(), String> {
        Ok(())
    }
    /// `Hook::QueryLogExt`: events with tag bits (`TAG_SYSTEM`, ...). Default: drop the tags and
    /// call `log_batch`.
    fn log_batch_tagged(events: Vec<TaggedEvent>) -> Result<(), String> {
        Self::log_batch(events.into_iter().map(|e| e.event).collect())
    }
    fn on_event(_e: Event) {}
    /// Entries and/or raw list text for the plugin's blocklist (`Hook::BlocklistSource`).
    fn fetch_blocklist() -> Result<ListData, String> {
        Ok(ListData::default())
    }
    /// `warren plugin call <name> <method> [json]`. `params` and the result are JSON text.
    fn control(method: String, _params: String) -> Result<String, String> {
        Err(format!("unknown method {method}"))
    }
}

/// Export a [`Plugin`] implementation as the component's hooks.
#[macro_export]
macro_rules! export {
    ($t:ty) => {
        const _: () = {
            use $crate::bindings::exports::warren::plugin as __ex;
            use $crate::Plugin as __P;
            struct __Shim;
            impl __ex::manifest::Guest for __Shim {
                fn hooks() -> ::std::vec::Vec<::std::string::String> {
                    <$t as __P>::HOOKS.iter().map(|h| h.interface().to_string()).collect()
                }
            }
            impl __ex::lifecycle::Guest for __Shim {
                fn config_schema() -> ::std::string::String {
                    <$t as __P>::config_schema()
                }
                fn init(c: ::std::string::String) -> ::std::result::Result<$crate::Filters, ::std::string::String> {
                    <$t as __P>::init(c)
                }
            }
            impl __ex::rules::Guest for __Shim {
                fn refresh() -> ::std::result::Result<::std::vec::Vec<$crate::Rule>, ::std::string::String> {
                    <$t as __P>::refresh()
                }
            }
            impl __ex::request_filter::Guest for __Shim {
                fn filter(q: $crate::Query) -> $crate::FilterAction {
                    <$t as __P>::filter(q)
                }
            }
            impl __ex::request_resolve::Guest for __Shim {
                fn resolve(q: $crate::Query) -> $crate::ResolveAction {
                    <$t as __P>::resolve(q)
                }
            }
            impl __ex::request_block::Guest for __Shim {
                fn block(q: $crate::Query) -> $crate::BlockAction {
                    <$t as __P>::block(q)
                }
            }
            impl __ex::response_post::Guest for __Shim {
                fn post(q: $crate::Query, r: $crate::Response) -> ::std::option::Option<$crate::Response> {
                    <$t as __P>::post(q, r)
                }
            }
            impl __ex::query_log::Guest for __Shim {
                fn batch(e: ::std::vec::Vec<$crate::QueryEvent>) -> ::std::result::Result<(), ::std::string::String> {
                    <$t as __P>::log_batch(e)
                }
            }
            impl __ex::query_log_ext::Guest for __Shim {
                fn batch(e: ::std::vec::Vec<$crate::TaggedEvent>) -> ::std::result::Result<(), ::std::string::String> {
                    <$t as __P>::log_batch_tagged(e)
                }
            }
            impl __ex::events::Guest for __Shim {
                fn on(e: $crate::Event) {
                    <$t as __P>::on_event(e)
                }
            }
            impl __ex::control::Guest for __Shim {
                fn call(m: ::std::string::String, p: ::std::string::String) -> ::std::result::Result<::std::string::String, ::std::string::String> {
                    <$t as __P>::control(m, p)
                }
            }
            impl __ex::blocklist_source::Guest for __Shim {
                fn fetch() -> ::std::result::Result<$crate::ListData, ::std::string::String> {
                    <$t as __P>::fetch_blocklist()
                }
            }
            $crate::bindings::__export_full!(__Shim with_types_in $crate::bindings);
        };
    };
}

/// Lowercase, strip trailing dot.
pub fn norm(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// `name` equals `zone` or is below it (both normalized).
pub fn in_zone(name: &str, zone: &str) -> bool {
    name == zone || (name.len() > zone.len() && name.ends_with(zone) && name.as_bytes()[name.len() - zone.len() - 1] == b'.')
}

/// Parse the plugin `config` JSON into `T` with a readable error.
pub fn parse_config<T: serde::de::DeserializeOwned>(config: &str) -> Result<T, String> {
    serde_json::from_str(config).map_err(|e| format!("config: {e}"))
}

/// `host::call_plugin` with JSON in/out: call another plugin's control method.
/// Needs `capabilities.call_plugins` in the caller's config and only works from background
/// hooks (`refresh`, `log_batch`, `on_event`, `control`, `fetch_blocklist`).
///
/// ```ignore
/// #[derive(serde::Deserialize)]
/// struct Name { name: Option<String> }
/// let n: Name = call_json("devices", "name", &serde_json::json!({"ip": "192.168.0.5"}))?;
/// ```
pub fn call_json<T: serde::de::DeserializeOwned>(plugin: &str, method: &str, params: &impl serde::Serialize) -> Result<T, String> {
    let p = serde_json::to_string(params).map_err(|e| format!("call-plugin params: {e}"))?;
    let out = host::call_plugin(plugin, method, &p)?;
    serde_json::from_str(&out).map_err(|e| format!("call-plugin {plugin}.{method} result: {e}"))
}

/// `host::log` shorthands.
pub mod log {
    use super::host::{Level, log};
    pub fn debug(m: impl AsRef<str>) {
        log(Level::Debug, m.as_ref())
    }
    pub fn info(m: impl AsRef<str>) {
        log(Level::Info, m.as_ref())
    }
    pub fn warn(m: impl AsRef<str>) {
        log(Level::Warn, m.as_ref())
    }
    pub fn error(m: impl AsRef<str>) {
        log(Level::Error, m.as_ref())
    }
}

pub mod prelude {
    pub use crate::{
        Answer, BlockAction, DnsRecord, EntryKind, Event, EventKind, FilterAction, Filters, Hook, ListData, ListEntry, MatchKind, Plugin, Query, QueryEvent, RawList, ResolveAction, Response, Rule,
        TAG_SEARCH_LEAK, TAG_SYSTEM, TaggedEvent, Target, call_json, dns, host, in_zone, kv, norm, parse_config, tls,
    };
}

/// Socket addresses for `host:port`. IP literals are returned as-is without a host call;
/// names go through the `net.resolve` import, which only resolves exact `host:port` entries
/// of `capabilities.allow_net` (host-side cache, 30 s TTL, last good kept on failure) and
/// only from background hooks. Call it before each (re)connect.
pub fn resolve_addrs(host: &str, port: u16) -> Result<Vec<std::net::SocketAddr>, String> {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return Ok(vec![std::net::SocketAddr::new(ip, port)]);
    }
    let out = net::resolve(host, port)?;
    let addrs: Vec<std::net::SocketAddr> = out.iter().filter_map(|a| a.parse().ok()).collect();
    if addrs.is_empty() {
        return Err(format!("{host}:{port}: no addresses"));
    }
    Ok(addrs)
}
