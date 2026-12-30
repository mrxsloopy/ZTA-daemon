#![warn(clippy::pedantic)]
use axum::extract::Path as UrlPath;
use axum::{Json, Router, extract::{ConnectInfo, State}, http::{Method, StatusCode, Uri}, response::{Html, IntoResponse, Response}, routing::{get, post}};
use clap::Parser;
use serde_json::json;
use std::fs::File;
use std::io::Write;
use std::{error::Error, fs::OpenOptions, net::SocketAddr, path::{Path, PathBuf}};

#[derive(Parser, Debug)]
#[command(name = "ZTA Honeypot node")]
#[command(version = "1.0")]
#[command(about = "Zero trust", long_about = None)]
struct Args {
    /// The address and port on which the Honeypot will run
    #[arg(short, long, value_name = "IP:PORT", default_value = "127.0.0.1:8444")]
    bind: SocketAddr,

    /// The address of canary files for a honeypot
    #[arg(long, value_name = "BAIT_DIR", default_value = "lab/honeypot")]
    bait_dir: PathBuf,

    /// The address for logging attacks
    #[arg(long, value_name = "honeypot.jsonl", default_value = "lab/honeypot/log/honeypot.jsonl")]
    log: PathBuf,
}

// --- Stage props for the decoy ---
#[derive(Clone)]
struct AppState {
    bait_dir: PathBuf,
    log: PathBuf,
}

// --- Helpers ---

/// Atomic JSONL write
fn write_jsonl(file: &mut File, value: &serde_json::Value) -> std::io::Result<()> {
    let mut buf = value.to_string();
    buf.push('\n');
    file.write_all(buf.as_bytes())?;
    Ok(())
}

/// Appends a single JSONL event record
fn log_event(log: &Path, ip: &str, method: &str, path: &str, note: &str) -> std::io::Result<()> {
    // Get current time
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let line = json!({
        "ts": now,
        "ip": ip,
        "method": method,
        "path": path,
        "note": note,
    });

    let mut file = OpenOptions::new().create(true).append(true).open(log)?;
    write_jsonl(&mut file, &line)
}

/// Logs an error to stderr only if writing to the JSONL log failed
fn record(state: &AppState, addr: SocketAddr, method: &str, path: &str, note: &str) {
    let ip = addr.ip().to_string();
    if let Err(e) = log_event(&state.log, &ip, method, path, note) {
        eprintln!("honeypot log write failed: {e}");
    }
}

// --- Handlers ---
/// Decoy landing page pointing attackers toward `/admin`.
async fn index(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
) -> Html<&'static str> {
    record(&state, addr, "GET", "/", "index page");
    Html(
        r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>ADM1N P4NEL</title></head>
<body>
  <h1>ADM1N P4NEL v2.4</h1>
  <p>Restricted Management Interface. <a href="/admin">Sign in</a></p>
</body>
</html>"#,
    )
}

/// Fake admin login page exposing links to canary backup files
async fn admin(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
) -> Html<&'static str> {
    record(&state, addr, "GET", "/admin", "admin panel");
    Html(
        r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>ADM1N P4NEL - Login</title></head>
<body>
  <h1>ADM1N P4NEL</h1>
  <form method="post" action="/login">
    <input name="username" placeholder="username">
    <input name="password" type="password" placeholder="password">
    <button type="submit">Login</button>
  </form>
  <h3>Maintenance Backups</h3>
  <ul>
    <li><a href="/files/admin_notes.txt">admin_notes.txt</a></li>
    <li><a href="/files/id_rsa">id_rsa</a></li>
    <li><a href="/files/passwords.txt">passwords.txt</a></li>
  </ul>
</body>
</html>"#,
    )
}

/// Captures raw login payloads, logs attempted creds, and always returns 401
async fn login(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    body: String,
) -> impl IntoResponse {
    let note = format!("creds: {body}");
    record(&state, addr, "POST", "/login", &note);
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "invalid credentials" })),
    )
}

/// Serves allowlisted canary files from `bait_dir` and logs download attempts
async fn files(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    UrlPath(name): UrlPath<String>,
) -> Response {
    // Allowlist
    const BAIT: [&str; 3] = ["passwords.txt", "id_rsa", "admin_notes.txt"];
    let req_path = format!("/files/{name}");

    if !BAIT.contains(&name.as_str()) {
        record(&state, addr, "GET", &req_path, "canary miss");
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "unknown bait file" })),
        )
            .into_response();
    }

    let path = state.bait_dir.join(&name);
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            record(&state, addr, "GET", &req_path, &format!("canary download: {name}"));
            (StatusCode::OK, text).into_response()
        }
        Err(err) => {
            eprintln!("failed to read bait file {}: {err}", path.display());
            record(&state, addr, "GET", &req_path, &format!("bait read error: {name}"));
            (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" }))).into_response()
        }
    }
}

/// Catch-all fallback: records probes against unmapped paths
async fn not_found(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    method: Method,
    uri: Uri,
) -> impl IntoResponse {
    record(&state, addr, method.as_str(), uri.path(), "catch-all");
    (StatusCode::NOT_FOUND, Json(json!({ "error": "not found" })))
}

// --- Router builder ---
fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/login", post(login))
        .route("/admin", get(admin))
        .route("/files/{name}", get(files))
        .fallback(not_found)
        .with_state(state)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse();
    let listener = tokio::net::TcpListener::bind(args.bind).await?;
    println!("Honeypot listening on http://{}", args.bind);

    // Enable <SocketAddr> so handlers can log peer ip
    axum::serve(
        listener,
        build_router(AppState {
            bait_dir: args.bait_dir,
            log: args.log,
        })
        .into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
