use std::path::PathBuf;

use nfsserve::mirror_fs::MirrorFS;
use nfsserve::tcp::{NFSTcp, NFSTcpListener};

const DEFAULT_HOSTPORT: u16 = 11111;

#[tokio::main]
async fn main() {
    let max_level = match std::env::var("RUST_LOG").as_deref() {
        Ok("trace") => tracing::Level::TRACE,
        Ok("debug") => tracing::Level::DEBUG,
        Ok("info") => tracing::Level::INFO,
        _ => tracing::Level::WARN,
    };
    tracing_subscriber::fmt()
        .with_max_level(max_level)
        .with_writer(std::io::stderr)
        .init();

    let path = std::env::args().nth(1).expect("must supply directory to mirror");
    let port: u16 = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_HOSTPORT);

    let fs = MirrorFS::new(PathBuf::from(path));
    let listener = NFSTcpListener::bind(&format!("127.0.0.1:{port}"), fs)
        .await
        .unwrap();
    listener.handle_forever().await.unwrap();
}
