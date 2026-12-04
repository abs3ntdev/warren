//! Bakes the git commit into the binary (`WARREN_GIT_SHA`, shown in `/status`, `/health` and
//! `warren --version`). Docker / CI builds without `.git` pass it through the environment
//! (`WARREN_GIT_SHA=$(git rev-parse --short=12 HEAD)`); otherwise `git` is asked, else "unknown".

use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let o = Command::new("git").args(args).output().ok()?;
    o.status
        .success()
        .then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
}

fn main() {
    println!("cargo:rerun-if-env-changed=WARREN_GIT_SHA");
    let sha = std::env::var("WARREN_GIT_SHA")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(12).collect::<String>())
        .or_else(|| {
            // Rebuild when HEAD moves (works in worktrees: ask git for the real paths).
            for p in ["HEAD", "packed-refs"] {
                if let Some(path) = git(&["rev-parse", "--git-path", p]) {
                    println!("cargo:rerun-if-changed={path}");
                }
            }
            if let Some(r) = git(&["symbolic-ref", "-q", "HEAD"])
                && let Some(path) = git(&["rev-parse", "--git-path", &r])
            {
                println!("cargo:rerun-if-changed={path}");
            }
            git(&["rev-parse", "--short=12", "HEAD"])
        });
    println!(
        "cargo:rustc-env=WARREN_GIT_SHA={}",
        sha.as_deref().unwrap_or("unknown")
    );
    ui_dir();
}

/// Directory embedded as the web UI (`src/ui.rs`, `WARREN_UI_DIR`): `ui/build` when it has been
/// built (`cd ui && pnpm build`), else a generated placeholder page so `cargo build/test` work without node.
fn ui_dir() {
    let manifest = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let built = manifest.join("ui/build");
    println!("cargo:rerun-if-changed=ui/build");
    println!("cargo:rerun-if-changed=ui/build/index.html");
    let dir = if built.join("index.html").is_file() {
        built
    } else {
        let out =
            std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("ui-placeholder");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(
            out.join("index.html"),
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>warren</title></head><body>\
             <h1>warren</h1><p>This binary was built without the web UI. Build it with \
             <code>cd ui &amp;&amp; pnpm install &amp;&amp; pnpm build</code>, then rebuild warren.</p>\
             <p>API: <a href=\"/api/v1/status\">/api/v1</a>, <a href=\"/health\">/health</a>, \
             <a href=\"/metrics\">/metrics</a></p></body></html>\n",
        )
        .unwrap();
        out
    };
    println!("cargo:rustc-env=WARREN_UI_DIR={}", dir.display());
}
