#[tokio::main]
async fn main() -> std::process::ExitCode {
    // Both ring and aws-lc-rs end up enabled via deps (reqwest pulls aws-lc-rs),
    // so rustls can't pick a process default. Pin ring explicitly.
    let _ = rustls::crypto::ring::default_provider().install_default();
    warren::cli::main().await
}
