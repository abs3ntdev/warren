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
}
