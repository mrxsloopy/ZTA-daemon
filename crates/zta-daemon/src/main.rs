#![warn(clippy::pedantic)]
mod config;
mod identity;
mod api;
mod session;
use axum::serve;
use clap::Parser;
use tokio::net::TcpListener;
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
use crate::{api::AppState, config::load_policy, identity::CrlSet, session::SessionStore};

#[derive(Parser, Debug)]
#[command(name = "ZTA PDP daemon")]
#[command(version = "1.0")]
#[command(about = "Zero trust", long_about = None)]
struct Args {
    /// Path to the TOML file with access policies
    #[arg(short, long, value_name = "daemon.toml")]
    config: PathBuf,  // no Option<>

    /// Path to the CRL file with revoked fingerprints
    #[arg(long, value_name = "crl.txt")]
    crl: PathBuf,

    /// The address and port on which the daemon will run
    #[arg(short, long, value_name = "IP:PORT", default_value = "127.0.0.1:9443")]
    bind: SocketAddr,
}
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    // NOTE: clap treats non-Option fields as required arguments
    // If '--config' is missing, clap exits before main() runs (prints usage + error)

    // --- Load policy ---
    let policy = match load_policy(&args.config) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("config error: {e}");
            std::process::exit(1);
        },
    };
    println!("policy loaded: {policy:?}");

    // --- Load CRL ---
    let crl = match CrlSet::load(&args.crl) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("crl load error: {e}");
            std::process::exit(1);
        }
    };
    
    // --- Assembling AppState ---
    let appstate = AppState {
        policy: Arc::new(policy),
        crl: Arc::new(crl),
        sessions: Arc::new(SessionStore::new()),
    };

    // Assembling Router
    let app = api::router(appstate);

    // TCP Listener (only localhost, for MVP)
    let listener = TcpListener::bind(args.bind).await?;
    println!("PDP daemon listening on {}", args.bind);

    // Start server
    serve(listener, app).await?;

    Ok(())
}
