//! `warren user add|passwd|remove|list` through the real binary: hash written into the config
//! with comments kept, password read from stdin and never printed.

use std::io::Write;
use std::process::{Command, Stdio};

mod common;

fn warren(cfg: &std::path::Path, args: &[&str], stdin: Option<&str>) -> (bool, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_warren"))
        .arg("-c")
        .arg(cfg)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(s) = stdin {
        c.stdin.take().unwrap().write_all(s.as_bytes()).unwrap();
    }
    let o = c.wait_with_output().unwrap();
    (
        o.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ),
    )
}

#[test]
fn user_cli_edits_config_without_echo() {
    let d = common::tmpdir("user-cli");
    let cfg = d.join("warren.jsonc");
    std::fs::write(
        &cfg,
        format!(
            "// keep me\n{{\n  \"server\": {{ \"listen\": [\"127.0.0.1:0\"], \"state_dir\": \"{0}\", \"control_socket\": \"{0}/c.sock\" }},\n  \"upstream\": {{ \"servers\": [\"udp://127.0.0.1:9\"] }}, // upstream note\n}}\n",
            d.display()
        ),
    )
    .unwrap();
    let pw = "Tr0ub4dor&3-horse";
    let (ok, out) = warren(
        &cfg,
        &[
            "user",
            "add",
            "alice",
            "--role",
            "admin",
            "--password-stdin",
        ],
        Some(&format!("{pw}\n")),
    );
    assert!(ok, "{out}");
    assert!(!out.contains(pw), "password echoed: {out}");
    let text = std::fs::read_to_string(&cfg).unwrap();
    assert!(
        text.starts_with("// keep me\n") && text.contains("// upstream note"),
        "{text}"
    );
    assert!(!text.contains(pw));
    let c = warren::config::Config::load(&cfg).unwrap();
    assert_eq!(c.api.users.len(), 1);
    assert_eq!(c.api.users[0].role, warren::config::ApiRole::Admin);
    assert!(warren::api::auth::verify_password(
        &c.api.users[0].password_hash,
        pw
    ));

    // Duplicates, short passwords and unknown users are refused without touching the file.
    assert!(
        !warren(
            &cfg,
            &["user", "add", "alice", "--password-stdin"],
            Some("another-pass\n")
        )
        .0
    );
    assert!(
        !warren(
            &cfg,
            &["user", "add", "bob", "--password-stdin"],
            Some("short\n")
        )
        .0
    );
    assert!(
        !warren(
            &cfg,
            &["user", "passwd", "nobody", "--password-stdin"],
            Some("whatever-123\n")
        )
        .0
    );
    assert_eq!(std::fs::read_to_string(&cfg).unwrap(), text);

    let (ok, out) = warren(
        &cfg,
        &[
            "user",
            "passwd",
            "alice",
            "--role",
            "read",
            "--password-stdin",
        ],
        Some("new-password-1\n"),
    );
    assert!(ok, "{out}");
    let c = warren::config::Config::load(&cfg).unwrap();
    assert!(warren::api::auth::verify_password(
        &c.api.users[0].password_hash,
        "new-password-1"
    ));
    assert_eq!(c.api.users[0].role, warren::config::ApiRole::Read);
    let (ok, out) = warren(&cfg, &["--json", "user", "list"], None);
    assert!(
        ok && out.contains("\"alice\"") && !out.contains("argon2"),
        "{out}"
    );

    assert!(warren(&cfg, &["user", "remove", "alice"], None).0);
    assert!(
        warren::config::Config::load(&cfg)
            .unwrap()
            .api
            .users
            .is_empty()
    );
    assert!(
        std::fs::read_to_string(&cfg)
            .unwrap()
            .contains("// upstream note")
    );
    std::fs::remove_dir_all(d).ok();
}
