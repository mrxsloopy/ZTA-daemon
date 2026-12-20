#![warn(clippy::pedantic)]
use axum::Router;
use axum::routing::get;
use hyper::StatusCode;
use zta_common::tls::{PeerCerts, server_config};
use axum::extract::Request;
use clap::Parser;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower_service::Service;
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "ZTA PEP node")]
#[command(version = "1.0")]
#[command(about = "Zero trust", long_about = None)]
struct Args {
    /// The address and port on which the PEP will run
    #[arg(short, long, value_name = "IP:PORT", default_value = "127.0.0.1:8443")]
    bind: SocketAddr,

    /// PEP identity (cert + key)
    #[arg(long, value_name = "pep.pem", default_value = "lab/certs/pep.pem")]
    tls_cert: PathBuf,
    #[arg(long, value_name = "pep.key", default_value = "lab/certs/pep.key")]
    tls_key: PathBuf,

    /// Trust Anchor (CA)
    #[arg(long, value_name = "ca-cert.pem", default_value = "lab/certs/ca-cert.pem")]
    ca: PathBuf,
}

// --- Placeholder (handler like) ---
async fn healthz() -> StatusCode {
    StatusCode::OK
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();

    // Assembling Router
    let app = Router::new().route("/healthz", get(healthz));

    // Bind TCP (default: localhost only, for MVP)
    let listener = TcpListener::bind(args.bind).await?;
    println!("PEP node listening on {}", args.bind);

    // mTLS config: PEP identity + trust anchor; client certificate is mandatory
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
