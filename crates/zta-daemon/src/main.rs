#![warn(clippy::pedantic)]
mod api;
mod config;
mod identity;
mod session;
use crate::identity::CrlCache;
use crate::{api::AppState, config::load_policy, session::SessionStore};
use axum::extract::Request;
use clap::Parser;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower_service::Service;
use zta_common::tls::{PeerCerts, server_config};

#[derive(Parser, Debug)]
#[command(name = "ZTA PDP daemon")]
#[command(version = "1.0")]
#[command(about = "Zero trust", long_about = None)]
struct Args {
    /// Path to the TOML file with access policies
    #[arg(short, long, value_name = "daemon.toml")]
    config: PathBuf, // no Option<>

    /// Path to the CRL file with revoked fingerprints
    #[arg(long, value_name = "crl.txt")]
    crl: PathBuf,

    /// The address and port on which the daemon will run
    #[arg(short, long, value_name = "IP:PORT", default_value = "127.0.0.1:9443")]
    bind: SocketAddr,

    /// Daemon identity (cert + key)
    #[arg(long, value_name = "daemon.pem", default_value = "lab/certs/daemon.pem")]
    tls_cert: PathBuf,
    
    #[arg(long, value_name = "daemon.key", default_value = "lab/certs/daemon.key")]
    tls_key: PathBuf,

    /// Trust Anchor (CA)
    #[arg(long, value_name = "ca-cert.pem", default_value = "lab/certs/ca-cert.pem")]
    ca: PathBuf,

    /// SHA256 fingerprint from a trusted PEP
    #[arg(long, value_name = "sha256 fingerprint")]
    trusted_pep: Option<String>,

    /// Path to JSONL audit log for SIEM
    #[arg(long, value_name = "events.jsonl", default_value = "lab/siem/events.jsonl")]
    events: PathBuf,

    /// How long a stale CRL may be served before requests are refused
    #[arg(long, value_name = "SECONDS", default_value = "300")]
    crl_max_stale: u64,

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
        }
    };
    //println!("policy loaded: {policy:?}");

    let max_stale = Duration::from_secs(args.crl_max_stale);

    // --- Load CRL ---
    let crl = match CrlCache::load(&args.crl, max_stale) {
        Ok(crl) => crl,
        Err(e) => {
            eprintln!("crl load error: {e}");
            std::process::exit(1);
        }
    };

    // --- Assemble shared state & router ---
    let appstate = AppState {
        policy: Arc::new(policy),
        crl: Arc::new(std::sync::RwLock::new(crl)),
        sessions: Arc::new(SessionStore::new()),
        trusted_pep: args.trusted_pep.map(|s| s.replace(':', "").to_lowercase()),
        events: args.events,
    };
    let app = api::router(appstate);

    // Bind TCP (default: localhost only, for MVP)
    let listener = TcpListener::bind(args.bind).await?;
    println!("PDP daemon listening on {}", args.bind);

    // mTLS config: daemon identity + trust anchor; client certificate is mandatory
    let acceptor = TlsAcceptor::from(server_config(
        args.tls_cert, args.tls_key, args.ca)?);

    loop {
        let tower_service = app.clone();
        let acceptor = acceptor.clone();

        // Accept TCP connection (tuple: stream + peer addr)
        let (cnx, addr) = match listener.accept().await {
            Ok(conn) => conn,
            Err(err) => {
                eprintln!("failed to accept tcp connection: {err}");
                continue;
            }
        };

        // --- Async task ---
        // Wrapping a TLS-stream in an HTTP service: IO and Service adapters + the hyper engine
        tokio::spawn(async move {
            // Wait for tls handshake to happen
            let Ok(stream) = acceptor.accept(cnx).await else {
                eprintln!("error during tls handshake connection from {addr}");
                return;
            };

            // The chain that the client presented during the handshake
            let peer_certs = stream.get_ref().1.peer_certificates().map(<[_]>::to_vec);

            // If everything is okay, we’ve obtained a `TlsStream`
            // A wrapper that allows `hyper` to read and write bytes to a `TlsStream`
            let stream = TokioIo::new(stream);

            // Wrap Router so we can stuff peer_certs into request extensions
            // NOTE: We do not use TowerToHyperService - peer_certs must be included in the extensions
            let hyper_service = hyper::service::service_fn(move |mut request: Request<Incoming>| {
                request.extensions_mut().insert(PeerCerts(peer_certs.clone()));
                tower_service.clone().call(request)
            });

            // HTTP engine, serves each connection with service
            let ret = Builder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(stream, hyper_service)
                .await;
            // Error - log it and forget it
            if let Err(err) = ret {
                eprintln!("error serving connection from {addr}: {err}");
            }
        });
    }
}
