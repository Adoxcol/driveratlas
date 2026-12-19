mod api;
mod store;

use api::build_router;
use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use store::ServerStore;
use tracing::info;

#[derive(Parser)]
#[command(name = "driveratlas-server", version, about = "DriverAtlas Central Intelligence Server")]
struct ServerArgs {
    /// Address and port to listen on
    #[arg(long, default_value = "127.0.0.1:8787")]
    bind: SocketAddr,
    /// SQLite database path
    #[arg(long, default_value = "driveratlas-server.db")]
    db: PathBuf,
    /// Accept opt-in, unverified user outcomes into the private feedback inbox.
    #[arg(long)]
    enable_feedback: bool,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "driveratlas_server=info".into()),
        )
        .init();

    let args = ServerArgs::parse();
    let write_token = match std::env::var("DRIVERATLAS_REPORT_WRITE_TOKEN") {
        Ok(token) => {
            assert!(
                token.len() >= 32
                    && token
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
                "DRIVERATLAS_REPORT_WRITE_TOKEN must have at least 32 URL-safe characters"
            );
            Some(token)
        }
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            panic!("DRIVERATLAS_REPORT_WRITE_TOKEN must contain only URL-safe ASCII characters")
        }
    };
    let store = ServerStore::open(&args.db).expect("failed to open server SQLite store");
    let shared = Arc::new(Mutex::new(store));
    let app = build_router(shared, write_token.as_deref(), args.enable_feedback);
    drop(write_token);

    let listener = tokio::net::TcpListener::bind(args.bind)
        .await
        .expect("failed to bind TCP listener");
    info!(
        "DriverAtlas Intelligence Server listening on http://{} (db: {})",
        args.bind,
        args.db.display()
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("server failed");
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    info!("Shutdown signal received");
}
