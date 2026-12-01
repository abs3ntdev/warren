#[tokio::main]
async fn main() -> std::process::ExitCode {
    splitdns::cli::main().await
}
