#![warn(clippy::pedantic)]
use std::{error::Error, net::SocketAddr, path::PathBuf};
use clap::Parser;
use serde_json::Value;

#[derive(Parser, Debug)]
#[command(name = "ZTA SIEM node")]
#[command(version = "1.0")]
#[command(about = "Zero trust", long_about = None)]
struct Args {
    /// The address and port on which the SIEM UI will run
    #[arg(short, long, value_name = "IP:PORT", default_value = "127.0.0.1:8081")]
    bind: SocketAddr,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {todo!()}
