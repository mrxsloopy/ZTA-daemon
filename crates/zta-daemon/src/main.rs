#![warn(clippy::pedantic)]
mod config;
mod identity;
mod api;
use axum::serve;
use clap::Parser;
use tokio::net::TcpListener;
use std::{path::PathBuf, sync::Arc};
use crate::{api::AppState, config::load_policy};

#[derive(Parser, Debug)]
#[command(name = "ZTA PDP daemon")]
#[command(version = "1.0")]
#[command(about = "Zero trust", long_about = None)]
struct Args {
    /// Path to the TOML file with access policies
    #[arg(short, long, value_name = "daemon.toml")]
    config: PathBuf,  // no Option<>

    /// The address and port on which the daemon will run
    #[arg(short, long, value_name = "127.0.0.1:8080")]
    bind: Option<String>,
}
#[tokio::main]
async fn main() {
    let args = Args::parse();
    // NOTE: clap treats non-Option fields as required arguments
    // If '--config' is missing, clap exits before main() runs (prints usage + error)

    /*let config_path = match &args.config {
        Some(path) => path,
        None => {
            eprintln!("config is required");
            std::process::exit(1);
        } 
    };*/

    let policy = match load_policy(&args.config) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("config error: {e}");
            std::process::exit(1);
        },
    };
    println!("policy loaded: {policy:?}");

    // --- Assembling AppState ---
    let appstate = AppState { policy: Arc::new(policy), };

    // Assembling Router
    let app = api::router(appstate);

    // TODO: replace '.unwrap' with error handling using 'Result'

    // TCP Listener (only localhost, for MVP)
    let listener = TcpListener::bind("127.0.0.1:9443").await.unwrap();
    println!("PDP daemon listening on 127.0.0.1:9443");

    // Start server
    serve(listener, app).await.unwrap();
}
