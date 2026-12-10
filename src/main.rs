#[tokio::main]
async fn main() -> std::process::ExitCode {
    warren_observability::build::init_commit(env!("WARREN_GIT_SHA"));
    // Both ring and aws-lc-rs end up enabled via deps (reqwest pulls aws-lc-rs),
    // so rustls can't pick a process default. Pin ring explicitly.
    // ring is kept for static musl cross-compilation
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    warren::cli::main().await
}
