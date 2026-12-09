//! Selects the embedded web UI directory (`WARREN_UI_DIR`): `ui/build` at the workspace root
//! when built (`cd ui && pnpm build`), else a generated placeholder page so `cargo build/test`
//! work without node.

fn main() {
    let manifest = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let built = manifest.join("../../ui/build");
    println!("cargo:rerun-if-changed=../../ui/build");
    println!("cargo:rerun-if-changed=../../ui/build/index.html");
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
