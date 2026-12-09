//! `plugins: [...]` config entries (re-exported from [`warren_config::plugins`]).

pub use warren_config::plugins::{
    BlocklistHook, CapabilitiesConfig, FailurePolicy, HooksConfig, KNOWN_HOOKS, LimitsConfig,
    LogHook, PluginConfig, RulesHook, SecretSource,
};
