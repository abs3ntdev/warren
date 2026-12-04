//! Build guest plugin crates for wasm32-wasip2 once per test binary.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Build (once per test binary) the plugin crate `dir` and return the .wasm path.
/// `WARREN_TEST_PLUGINS_DIR` (prebuilt `<name>.wasm` files) skips the nested cargo build.
pub fn build_plugin(name: &str) -> PathBuf {
    static BUILT: Mutex<Option<HashMap<String, PathBuf>>> = Mutex::new(None);
    let (dir, artifact) = match name {
        "pangolin" => ("plugins/pangolin", "warren_plugin_pangolin.wasm"),
        "rebinding" => ("plugins/rebinding", "warren_plugin_rebinding.wasm"),
        "failover-a" => ("plugins/failover-a", "warren_plugin_failover_a.wasm"),
        "misbehave" => ("tests/plugins/misbehave", "warren_plugin_misbehave.wasm"),
        "pg-querylog" => ("plugins/pg-querylog", "warren_plugin_pg_querylog.wasm"),
        "blocklist-http" => (
            "plugins/blocklist-http",
            "warren_plugin_blocklist_http.wasm",
        ),
        "insights" => ("plugins/insights", "warren_plugin_insights.wasm"),
        "tailscale" => ("plugins/tailscale", "warren_plugin_tailscale.wasm"),
        "devices" => ("plugins/devices", "warren_plugin_devices.wasm"),
        "config-history" => (
            "plugins/config-history",
            "warren_plugin_config_history.wasm",
        ),
        "example-leases" => (
            "plugins/example-leases",
            "warren_plugin_example_leases.wasm",
        ),
        "hotprobe" => ("tests/plugins/hotprobe", "warren_plugin_hotprobe.wasm"),
        _ => panic!("unknown plugin {name}"),
    };
    let mut g = BUILT.lock().unwrap();
    if let Some(p) = g.get_or_insert_with(HashMap::new).get(name) {
        return p.clone();
    }
    let path = if let Ok(d) = std::env::var("WARREN_TEST_PLUGINS_DIR") {
        Path::new(&d).join(format!("{name}.wasm"))
    } else {
        let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(dir);
        let status =
            std::process::Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
                .args([
                    "build",
                    "--release",
                    "--locked",
                    "--target",
                    "wasm32-wasip2",
                    "--quiet",
                ])
                .current_dir(&crate_dir)
                // Don't inherit the host test build's flags / target dir.
                .env_remove("RUSTFLAGS")
                .env_remove("CARGO_TARGET_DIR")
                .env_remove("CARGO_BUILD_TARGET")
                .status()
                .expect("running cargo for plugin");
        assert!(
            status.success(),
            "building {dir} for wasm32-wasip2 failed (rustup target add wasm32-wasip2?)"
        );
        crate_dir
            .join("target/wasm32-wasip2/release")
            .join(artifact)
    };
    g.as_mut().unwrap().insert(name.to_string(), path.clone());
    path
}
