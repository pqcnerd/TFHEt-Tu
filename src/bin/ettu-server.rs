//! The server. Holds evaluation keys, cracks what it is sent, sees nothing.

use std::net::SocketAddr;

use clap::Parser;

/// Crack Caesar ciphers you cannot read.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Address to listen on.
    #[arg(long, default_value = "127.0.0.1:4403")]
    listen: SocketAddr,

    /// Evaluation keys to keep in memory, at about 120 MB each.
    #[arg(long, default_value_t = 8)]
    max_keys: usize,
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let args = Args::parse();
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    eprintln!(
        "et tu, server? listening on http://{}",
        listener.local_addr()?
    );
    eprintln!("protocol: {}", et_tu::wire::PROTOCOL);
    axum::serve(listener, et_tu::service::router(args.max_keys))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
}
